"""Isolamento de rede: corta o computador da rede (exceto loopback e IPs liberados)
e restaura sozinho depois de um tempo.

Segurança do próprio recurso (isolar errado pode trancar o dono para fora):
  - Sempre há tempo limite: sem ``timeout`` explícito, vale 15 min. Passado o prazo a rede volta
    sozinha (verificação no loop do agente + um processo "failsafe" separado, para o caso do
    agente travar).
  - As regras ficam em estruturas próprias (tabela nft / cadeias iptables / regras com prefixo),
    então restaurar remove só o que o ORCS criou, sem tocar no firewall do usuário.
  - Se qualquer passo falhar, tudo é desfeito na hora (nunca fica isolamento pela metade).
  - Endereços liberados são validados (ipaddress); nada é interpretado por shell.

Backends: Linux (nft, ou iptables como alternativa), Windows (netsh advfirewall) e macOS (pf).
Linux é testado de verdade em namespace de rede descartável; Windows e macOS têm os comandos
gerados e testados em modo simulado (dry-run), mas não foram executados em máquinas reais.

Estado × firewall (a regra de ouro deste módulo e de ``ipblock``): o arquivo de estado tem de
refletir o firewall, nunca o contrário. Toda operação que mexe nos dois roda sob um lock por
diretório de estado (agente e CLI disputam o mesmo lock), grava com escrita atômica + fsync e
valida o esquema ao ler. Se uma reversão/restauração falhar, o estado continua ATIVO
(``restore_failed``) para nova tentativa — jamais "inativo" com regras possivelmente vivas.
Estado corrompido vai para quarentena e dispara limpeza das regras próprias. ``reconcile()``
na subida remove regra nossa sem estado, restaura estado vencido e reaplica o que sumiu.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

try:  # POSIX
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

log = logging.getLogger(__name__)

NFT_TABLE = "orcs_isolation"
IPT_IN = "ORCS_ISO_IN"
IPT_OUT = "ORCS_ISO_OUT"
IPT_COMMENT = "orcs_isolation"
WIN_PREFIX = "ORCS_ISOLATION"
FW_BACKUP_NAME = "fw_backup.wfw"
MAC_RULES = "pf_isolation.conf"

DEFAULT_TIMEOUT_S = 900
MIN_TIMEOUT_S = 30
MAX_TIMEOUT_S = 24 * 3600

LOCK_NAME = ".firewall.lock"
DEFAULT_LOCK_TIMEOUT_S = 120.0
RESTORE_RETRY_S = 60.0          # espera mínima entre tentativas automáticas de restauração
_BACKENDS = ("nft", "iptables", "netsh", "pf")
_STATES = ("active", "inactive", "restore_failed")


# ---------------------------------------------------------------- lock e escrita atômica
class FirewallLockTimeout(TimeoutError):
    """Outro processo (agente ou CLI) está mexendo no firewall e não soltou o lock a tempo."""


_LOCK_REGISTRY: dict = {}
_LOCK_REGISTRY_GUARD = threading.Lock()


class StateLock:
    """Lock exclusivo por diretório de estado, compartilhado por isolamento e bloqueio de IPs.

    É o mesmo arquivo para os dois recursos: agente e CLI nunca aplicam regras ao mesmo tempo
    sobre o mesmo estado. Reentrante na mesma thread (``reconcile`` chamando ``restore``);
    entre processos usa ``flock`` (POSIX) ou ``msvcrt.locking`` (Windows), com timeout —
    esperar para sempre seguraria a rede do dono refém de um processo travado.
    """

    def __init__(self, directory, timeout_s: float = DEFAULT_LOCK_TIMEOUT_S):
        self.dir = Path(directory)
        self.path = self.dir / LOCK_NAME
        self.timeout_s = float(timeout_s)

    @contextmanager
    def acquire(self):
        key = str(self.path.resolve()) if self.dir.exists() else str(self.path.absolute())
        tid = threading.get_ident()
        with _LOCK_REGISTRY_GUARD:
            entry = _LOCK_REGISTRY.get(key)
            if entry is not None and entry[0] == tid:
                entry[1] += 1
                nested = True
            else:
                nested = False
        if nested:
            try:
                yield
            finally:
                with _LOCK_REGISTRY_GUARD:
                    _LOCK_REGISTRY[key][1] -= 1
            return
        self.dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            self._lock_fd(fd)
        except BaseException:
            os.close(fd)
            raise
        with _LOCK_REGISTRY_GUARD:
            _LOCK_REGISTRY[key] = [tid, 1, fd]
        try:
            yield
        finally:
            with _LOCK_REGISTRY_GUARD:
                _LOCK_REGISTRY.pop(key, None)
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:  # pragma: no cover - Windows
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)

    def _lock_fd(self, fd: int):
        deadline = time.monotonic() + max(0.0, self.timeout_s)
        while True:
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:  # pragma: no cover - Windows
                    if os.fstat(fd).st_size == 0:
                        os.write(fd, b"\0")
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise FirewallLockTimeout(
                        f"outro processo está alterando o firewall (lock {self.path} ocupado "
                        f"por mais de {self.timeout_s:g} s)") from None
                time.sleep(0.05)


def atomic_write(path, data: bytes, mode: int = 0o600) -> None:
    """Tmp único + fsync + ``os.replace`` (+ fsync do diretório no POSIX).

    Espelha ``signing.atomic_write`` sem importar ``signing``: aquele módulo exige
    ``cryptography``, e o caminho do firewall/failsafe tem de funcionar sem ela.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if os.name == "posix":
        try:
            dfd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def quarantine_file(path) -> Path | None:
    """Move um arquivo de estado corrompido para ``<nome>.corrupt-<ts>-<rand>`` (nunca apaga:
    é a evidência do que havia). Devolve o destino, ou None se não deu para mover."""
    path = Path(path)
    dest = path.with_name(f"{path.name}.corrupt-{int(time.time())}-{secrets.token_hex(3)}")
    try:
        os.replace(path, dest)
        return dest
    except OSError:
        return None


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def validate_isolation_state(raw) -> tuple[dict | None, str | None]:
    """Valida o esquema do estado de isolamento. Devolve (estado normalizado, erro).

    Campo opcional ausente ganha padrão seguro; tipo errado, backend desconhecido ou prazo
    ausente num isolamento ativo é corrupção — quem chama põe em quarentena e limpa as regras
    próprias, em vez de quebrar com KeyError e deixar a rede cortada sem dono.
    """
    if not isinstance(raw, dict):
        return None, "estado não é um objeto JSON"
    state = raw.get("state")
    active = raw.get("active")
    if state is not None and state not in _STATES:
        return None, f"state desconhecido: {state!r}"
    if active is not None and not isinstance(active, bool):
        return None, "active não é booleano"
    if state is None and active is None:
        return None, "sem campo active/state"
    if state is None:
        state = "active" if active else "inactive"
    elif active is not None and active != (state != "inactive"):
        return None, "active e state se contradizem"
    is_on = state != "inactive"
    backend = raw.get("backend")
    if is_on and backend not in _BACKENDS:
        return None, f"backend ausente/desconhecido num isolamento ativo: {backend!r}"
    if not is_on and backend not in _BACKENDS:
        backend = "nft"
    allow_raw = raw.get("allow", [])
    if not isinstance(allow_raw, list) or not all(isinstance(a, str) for a in allow_raw):
        return None, "allow não é uma lista de endereços"
    try:
        allow = [str(ipaddress.ip_network(a.strip(), strict=False)) for a in allow_raw]
    except ValueError:
        return None, "allow contém endereço inválido"
    started = raw.get("started", 0)
    expires = raw.get("expires_at", 0 if not is_on else None)
    if not _is_number(started) or started < 0:
        return None, "started inválido"
    if not _is_number(expires):
        return None, "expires_at ausente/inválido num isolamento ativo"
    token, reason = raw.get("token", ""), raw.get("reason", "")
    if not isinstance(token, str) or not isinstance(reason, str):
        return None, "token/reason não são texto"
    pf_was = raw.get("pf_was_enabled", True)
    if not isinstance(pf_was, bool):
        return None, "pf_was_enabled não é booleano"
    last_error = raw.get("last_error", "")
    attempts = raw.get("restore_attempts", 0)
    last_attempt = raw.get("last_restore_attempt", 0)
    if not isinstance(last_error, str) or not isinstance(attempts, int) \
            or isinstance(attempts, bool) or attempts < 0 or not _is_number(last_attempt):
        return None, "campos de erro/tentativas inválidos"
    st = {"state": state, "active": is_on, "backend": backend,
          "os": raw.get("os") if isinstance(raw.get("os"), str) else "",
          "reason": reason[:500], "allow": allow, "started": float(started),
          "expires_at": float(expires), "token": token, "pf_was_enabled": pf_was,
          "last_error": last_error[:500], "restore_attempts": attempts,
          "last_restore_attempt": float(last_attempt)}
    if _is_number(raw.get("restored_at")):
        st["restored_at"] = float(raw["restored_at"])
    if isinstance(raw.get("recovered_from_corrupt"), str):
        st["recovered_from_corrupt"] = raw["recovered_from_corrupt"][:200]
    if isinstance(raw.get("cleanup_unknown"), bool):
        st["cleanup_unknown"] = raw["cleanup_unknown"]
    return st, None


def load_isolation_state(path) -> tuple[dict | None, str | None]:
    """(estado, erro): arquivo ausente é (None, None); presente e inválido é (None, motivo)."""
    path = Path(path)
    if not path.exists():
        return None, None
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        return None, f"estado ilegível: {e}"
    return validate_isolation_state(raw)


# ---------------------------------------------------------------- execução de comandos
class CommandRunner:
    """Executa comandos de verdade (sem shell)."""

    def run(self, cmd: list[str]) -> tuple[int, str]:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return r.returncode, (r.stdout + r.stderr).strip()
        except FileNotFoundError:
            return 127, f"comando não encontrado: {cmd[0]}"
        except subprocess.TimeoutExpired:
            return 124, f"tempo esgotado: {' '.join(cmd)}"


class DryRunner:
    """Só registra os comandos (para mostrar ao usuário e para testes)."""

    def __init__(self):
        self.commands: list[list[str]] = []

    def run(self, cmd: list[str]) -> tuple[int, str]:
        self.commands.append(list(cmd))
        return 0, ""


# ---------------------------------------------------------------- utilidades
def is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def validate_allow(allow) -> tuple[list[str], list[str]]:
    """Valida IPs/redes liberados. Devolve (v4, v6) normalizados. Levanta ValueError se inválido."""
    v4: list[str] = []
    v6: list[str] = []
    for item in allow or []:
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError as e:
            raise ValueError(f"endereço inválido para liberar: {item!r}") from e
        (v4 if net.version == 4 else v6).append(str(net))
    return v4, v6


def detect_remote_sessions() -> list[str]:
    """IPs remotos conectados por SSH/RDP agora. Isolar sem liberá-los derruba essas sessões."""
    peers: set[str] = set()
    try:
        import psutil
        for c in psutil.net_connections(kind="inet"):
            if c.status == "ESTABLISHED" and c.laddr and c.raddr and c.laddr.port in (22, 3389):
                peers.add(c.raddr.ip)
    except Exception:
        pass
    return sorted(peers)


def detect_platform() -> str:
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "desconhecido"


# ---------------------------------------------------------------- planos de comandos
def _linux_nft_isolate(v4: list[str], v6: list[str]) -> list[list[str]]:
    T = NFT_TABLE
    hook = "{{ type filter hook {h} priority -100 ; policy accept ; }}"
    cmds = [["nft", "add", "table", "inet", T]]
    for chain in ("input", "output", "forward"):
        cmds.append(["nft", "add", "chain", "inet", T, chain, hook.format(h=chain)])
    for chain in ("input", "output"):
        # loopback por endereço (não por interface): um IP local qualquer NÃO é isento
        cmds.append(["nft", "add", "rule", "inet", T, chain,
                     "ip", "saddr", "127.0.0.0/8", "ip", "daddr", "127.0.0.0/8", "accept"])
        cmds.append(["nft", "add", "rule", "inet", T, chain,
                     "ip6", "saddr", "::1", "ip6", "daddr", "::1", "accept"])
        peer = "saddr" if chain == "input" else "daddr"
        for n in v4:
            cmds.append(["nft", "add", "rule", "inet", T, chain, "ip", peer, n, "accept"])
        for n in v6:
            cmds.append(["nft", "add", "rule", "inet", T, chain, "ip6", peer, n, "accept"])
        cmds.append(["nft", "add", "rule", "inet", T, chain, "counter", "drop"])
    cmds.append(["nft", "add", "rule", "inet", T, "forward", "counter", "drop"])
    return cmds


def _linux_nft_verify() -> list[list[str]]:
    return [["nft", "list", "table", "inet", NFT_TABLE]]


def _linux_nft_restore() -> list[list[str]]:
    return [["nft", "delete", "table", "inet", NFT_TABLE]]


def _linux_ipt_isolate(v4: list[str], v6: list[str]) -> list[list[str]]:
    cmds: list[list[str]] = []
    for binary, nets, loop in (("iptables", v4, "127.0.0.0/8"), ("ip6tables", v6, "::1/128")):
        for chain, flag in ((IPT_IN, "-s"), (IPT_OUT, "-d")):
            cmds.append([binary, "-N", chain])
            cmds.append([binary, "-A", chain, "-s", loop, "-d", loop, "-j", "ACCEPT"])
            for n in nets:
                cmds.append([binary, "-A", chain, flag, n, "-j", "ACCEPT"])
            cmds.append([binary, "-A", chain, "-j", "DROP"])
        cmds.append([binary, "-I", "INPUT", "1", "-j", IPT_IN])
        cmds.append([binary, "-I", "OUTPUT", "1", "-j", IPT_OUT])
        cmds.append([binary, "-I", "FORWARD", "1", "-m", "comment", "--comment", IPT_COMMENT,
                     "-j", "DROP"])
    return cmds


def _linux_ipt_verify() -> list[list[str]]:
    return [["iptables", "-C", "INPUT", "-j", IPT_IN],
            ["iptables", "-C", "OUTPUT", "-j", IPT_OUT]]


def _linux_ipt_restore() -> list[list[str]]:
    cmds: list[list[str]] = []
    for binary in ("iptables", "ip6tables"):
        cmds += [
            [binary, "-D", "INPUT", "-j", IPT_IN],
            [binary, "-D", "OUTPUT", "-j", IPT_OUT],
            [binary, "-D", "FORWARD", "-m", "comment", "--comment", IPT_COMMENT, "-j", "DROP"],
            [binary, "-F", IPT_IN], [binary, "-X", IPT_IN],
            [binary, "-F", IPT_OUT], [binary, "-X", IPT_OUT],
        ]
    return cmds


def _complement_ranges(nets: list[str], version: int) -> list[str]:
    """Faixas ``inicio-fim`` de tudo que NÃO está em ``nets`` (loopback sempre fora).

    No Windows, ``blockoutbound`` é só a ação PADRÃO: qualquer regra allow
    pré-existente de um programa comum fura o isolamento. Regra block, por
    outro lado, vence allow — então o isolamento de verdade é bloquear
    explicitamente o complemento da allowlist, e liberar só o que foi pedido.
    """
    loopback = "127.0.0.0/8" if version == 4 else "::1/128"
    allowed = [ipaddress.ip_network(n) for n in nets] + [ipaddress.ip_network(loopback)]
    collapsed = sorted(ipaddress.collapse_addresses(allowed),
                       key=lambda n: int(n.network_address))
    max_addr = (1 << (32 if version == 4 else 128)) - 1
    ranges, cursor = [], 0
    for net in collapsed:
        start, end = int(net.network_address), int(net.broadcast_address)
        if cursor < start:
            ranges.append((cursor, start - 1))
        cursor = max(cursor, end + 1)
    if cursor <= max_addr:
        ranges.append((cursor, max_addr))
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return [f"{cls(a)}-{cls(b)}" for a, b in ranges]


def _windows_block_ranges(v4: list[str], v6: list[str]) -> list[str]:
    return _complement_ranges(v4, 4) + _complement_ranges(v6, 6)


def _windows_isolate(v4: list[str], v6: list[str], backup: str) -> list[list[str]]:
    cmds = [
        ["netsh", "advfirewall", "export", backup],
        ["netsh", "advfirewall", "set", "allprofiles", "state", "on"],
        ["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy",
         "blockinbound,blockoutbound"],
    ]
    for i, net in enumerate(v4 + v6):
        for d in ("out", "in"):
            cmds.append(["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={WIN_PREFIX}_ALLOW_{d.upper()}_{i}", f"dir={d}",
                         "action=allow", f"remoteip={net}"])
    # Block explícito do complemento: sem isto, allow pré-existente fura o isolamento.
    for i, rng in enumerate(_windows_block_ranges(v4, v6)):
        for d in ("out", "in"):
            cmds.append(["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={WIN_PREFIX}_BLOCK_{d.upper()}_{i}", f"dir={d}",
                         "action=block", f"remoteip={rng}"])
    return cmds


def _windows_delete_own(allow_count: int) -> list[list[str]]:
    """Apaga regras ALLOW/BLOCK nossas. Índices BLOCK vão até allow_count+1
    (complemento de n redes tem no máximo n+2 faixas); apagar o que não existe
    é erro benigno ("no rules match") para quem chama."""
    cmds = []
    for i in range(allow_count):
        for d in ("OUT", "IN"):
            cmds.append(["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={WIN_PREFIX}_ALLOW_{d}_{i}"])
    for i in range(allow_count + 2):
        for d in ("OUT", "IN"):
            cmds.append(["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={WIN_PREFIX}_BLOCK_{d}_{i}"])
    return cmds


def _windows_restore(allow_count: int, backup: str) -> list[list[str]]:
    # "import" devolve o firewall exatamente ao estado salvo antes do isolamento.
    return [["netsh", "advfirewall", "import", backup]] + _windows_delete_own(allow_count)


def _mac_rules_text(v4: list[str], v6: list[str]) -> str:
    lines = ["block drop all", "pass quick on lo0 all"]
    for n in v4 + v6:
        lines.append(f"pass quick from any to {n}")
        lines.append(f"pass quick from {n} to any")
    return "\n".join(lines) + "\n"


def _mac_isolate(rules_path: str) -> list[list[str]]:
    return [["pfctl", "-E"], ["pfctl", "-f", rules_path]]


def _mac_restore(pf_was_enabled: bool) -> list[list[str]]:
    cmds = [["pfctl", "-f", "/etc/pf.conf"]]
    if not pf_was_enabled:
        cmds.append(["pfctl", "-d"])
    return cmds


# ---------------------------------------------------------------- estado e resultado
@dataclass
class IsolationResult:
    ok: bool
    message: str
    commands: list = field(default_factory=list)
    errors: list = field(default_factory=list)


class NetworkIsolator:
    def __init__(self, state_dir: Path, os_name: str | None = None, runner=None,
                 backend: str | None = None, require_admin: bool = True,
                 spawn_failsafe: bool = True,
                 lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.os = os_name or detect_platform()
        self.runner = runner or CommandRunner()
        self.dry = isinstance(self.runner, DryRunner)
        self.require_admin = require_admin and not self.dry
        self.spawn_failsafe = spawn_failsafe and not self.dry
        self.backend = backend or self._pick_backend()
        self.state_file = self.dir / "isolation.json"
        self._lock = StateLock(self.dir, lock_timeout_s)
        self._reconciled = False
        self.last_reconcile: dict | None = None

    # --- backend ---
    def _pick_backend(self) -> str:
        if self.os == "linux":
            if isinstance(self.runner, DryRunner) or shutil.which("nft"):
                return "nft"
            if shutil.which("iptables"):
                return "iptables"
            return "nft"
        return {"windows": "netsh", "macos": "pf"}.get(self.os, "nenhum")

    # --- estado (leitura sem lock: a troca atômica garante arquivo inteiro ou o anterior) ---
    def _load_checked(self) -> tuple[dict | None, str | None]:
        return load_isolation_state(self.state_file)

    def _load(self) -> dict | None:
        return self._load_checked()[0]

    def _save(self, st: dict):
        st = dict(st)
        if st.get("state") not in _STATES:
            st["state"] = "active" if st.get("active") else "inactive"
        st["active"] = st["state"] != "inactive"
        atomic_write(self.state_file, (json.dumps(st, indent=2) + "\n").encode(), 0o600)

    # --- backup do firewall do Windows (fw_backup.wfw) ---
    @property
    def _fw_backup(self) -> Path:
        return self.dir / FW_BACKUP_NAME

    def _discard_fw_backup(self):
        """Apaga o backup e temporários de export. Só chamar quando NÃO há
        isolamento ativo/restore pendente: com blockoutbound vivo, o backup é
        a única forma de devolver a política anterior do usuário."""
        for path in [self._fw_backup, *self.dir.glob("fw_backup.*.tmp.wfw")]:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as e:
                log.warning("não consegui apagar %s: %s", path, e)

    def _discard_fw_backup_temps(self):
        for path in self.dir.glob("fw_backup.*.tmp.wfw"):
            try:
                path.unlink()
            except OSError:
                pass

    def is_active(self) -> bool:
        st, err = self._load_checked()
        if err:
            return True      # corrompido: nunca presumir rede normal (regras podem estar vivas)
        return bool(st and st["active"])

    def status(self) -> dict:
        st, err = self._load_checked()
        if err:
            return {"active": True, "state": "corrupt", "unknown": True, "error": err,
                    "backend": self.backend, "reason": "", "allow": [], "since": 0,
                    "remaining_s": 0}
        if not st or not st["active"]:
            return {"active": False, "state": "inactive"}
        out = {"active": True, "state": st["state"], "backend": st["backend"],
               "reason": st["reason"], "allow": st["allow"], "since": st["started"],
               "remaining_s": max(0, int(st["expires_at"] - time.time()))}
        if st["last_error"]:
            out["last_error"] = st["last_error"]
        return out

    # --- planos ---
    def plan_isolate(self, allow=(), timeout_s: int | None = None) -> list[list[str]]:
        v4, v6 = validate_allow(allow)
        if self.backend == "nft":
            return _linux_nft_isolate(v4, v6)
        if self.backend == "iptables":
            return _linux_ipt_isolate(v4, v6)
        if self.backend == "netsh":
            return _windows_isolate(v4, v6, str(self._fw_backup))
        if self.backend == "pf":
            return _mac_isolate(str(self.dir / MAC_RULES))
        raise RuntimeError(f"isolamento não suportado neste sistema ({self.os})")

    def plan_restore(self, allow_count: int = 0, pf_was_enabled: bool = True,
                     backend: str | None = None) -> list[list[str]]:
        backend = backend or self.backend
        if backend == "nft":
            return _linux_nft_restore()
        if backend == "iptables":
            return _linux_ipt_restore()
        if backend == "netsh":
            return _windows_restore(allow_count, str(self._fw_backup))
        if backend == "pf":
            return _mac_restore(pf_was_enabled)
        raise RuntimeError(f"isolamento não suportado neste sistema ({self.os})")

    def plan_cleanup(self, allow_count: int = 0,
                     backend: str | None = None) -> list[list[str]]:
        """Limpeza ANTES de isolar (sobras de uma tentativa que morreu no meio).

        Tem de ser não destrutiva. No Windows, "restore" importa o backup do firewall, e um
        backup velho sobrescreveria as configurações atuais do usuário: por isso aqui só se
        apagam as regras com o nosso prefixo. No macOS não há o que limpar (o isolamento
        sobrescreve as regras do pf, e o restore recarrega o /etc/pf.conf).
        """
        backend = backend or self.backend
        if backend in ("nft", "iptables"):
            return self.plan_restore(allow_count, backend=backend)
        if backend == "netsh":
            return _windows_delete_own(allow_count)
        return []

    # --- execução ---
    def _run_all(self, cmds, ignore_errors=False) -> tuple[list, list]:
        done, errors = [], []
        for c in cmds:
            rc, out = self.runner.run(c)
            done.append(c)
            if rc != 0:
                errors.append((c, rc, out))
                if not ignore_errors:
                    break
        return done, errors

    # --- limpeza das regras próprias (órfãs ou de estado corrompido) ---
    def _windows_policy_blocked(self) -> tuple[bool, list]:
        """(blockoutbound ativo?, comandos executados) — só leitura."""
        cmd = ["netsh", "advfirewall", "show", "allprofiles", "firewallpolicy"]
        rc, out = self.runner.run(cmd)
        return rc == 0 and "blockoutbound" in (out or "").lower(), [cmd]

    def _cleanup_own_rules(self, backend: str, allow_count: int | None = None,
                           pf_was_enabled: bool = True) -> tuple[list, list]:
        """Remove SÓ o que é nosso, sem estado confiável. Devolve (executados, erros reais).

        No Windows, sem saber quantas regras de liberação existiam, procura os índices em
        sequência até o primeiro ausente. Se a política ``blockoutbound`` estiver ativa (o
        isolamento pode ter morrido no meio), o backup nosso é importado — neste contexto de
        recuperação ele é a única forma de devolver a saída; sem backup, é erro real e o
        estado fica ``restore_failed`` em vez de fingir rede normal.
        """
        if backend in ("nft", "iptables"):
            done, errors = self._run_all(self.plan_restore(0, backend=backend),
                                         ignore_errors=True)
            return done, [e for e in errors if not _benign_restore_error(backend, e[2])]
        if backend == "pf":
            done, errors = self._run_all(self.plan_restore(0, pf_was_enabled, backend="pf"),
                                         ignore_errors=True)
            return done, list(errors)
        if backend == "netsh":
            done, real = [], []
            blocked, probe = self._windows_policy_blocked()
            done += probe
            if blocked:
                backup = self._fw_backup
                if backup.exists():
                    cmd = ["netsh", "advfirewall", "import", str(backup)]
                    rc, out = self.runner.run(cmd)
                    done.append(cmd)
                    if rc != 0:
                        real.append((cmd, rc, out))
                else:
                    real.append((["netsh", "advfirewall", "show", "allprofiles",
                                  "firewallpolicy"], 1,
                                 "blockoutbound ativo e sem fw_backup.wfw para importar; "
                                 "restaure a política do firewall manualmente"))
            if allow_count is not None:
                cmds = self.plan_cleanup(allow_count, backend="netsh")
                d, errors = self._run_all(cmds, ignore_errors=True)
                done += d
                real += [e for e in errors if not _benign_restore_error("netsh", e[2])]
            else:
                # sem estado confiável: sonda e apaga ALLOW e BLOCK em sequência
                for kind in ("ALLOW", "BLOCK"):
                    for i in range(64):
                        probe = ["netsh", "advfirewall", "firewall", "show", "rule",
                                 f"name={WIN_PREFIX}_{kind}_OUT_{i}"]
                        rc, out = self.runner.run(probe)
                        done.append(probe)
                        if rc != 0:
                            break
                        cmds = [["netsh", "advfirewall", "firewall", "delete", "rule",
                                 f"name={WIN_PREFIX}_{kind}_{d}_{i}"] for d in ("OUT", "IN")]
                        d, errors = self._run_all(cmds, ignore_errors=True)
                        done += d
                        real += [e for e in errors
                                 if not _benign_restore_error("netsh", e[2])]
            return done, real
        return [], [([], 1, f"backend desconhecido: {backend}")]

    def _mark_restore_failed(self, st: dict, error: str):
        st["state"] = "restore_failed"
        st["active"] = True
        st["last_error"] = error[:500]
        st["restore_attempts"] = int(st.get("restore_attempts", 0)) + 1
        st["last_restore_attempt"] = time.time()
        self._save(st)

    def _recover_corrupt(self, err: str) -> IsolationResult:
        """Estado corrompido (sob lock): quarentena + limpeza das regras próprias.

        Sucesso vira estado inativo com o registro da recuperação; falha vira
        ``restore_failed`` ativo, para ``restore()``/``reconcile()`` tentarem de novo.
        """
        dest = quarantine_file(self.state_file)
        log.warning("estado de isolamento corrompido (%s); quarentena: %s", err, dest)
        base = {"backend": self.backend, "os": self.os, "reason": "", "allow": [],
                "started": 0.0, "expires_at": time.time(), "token": "",
                "pf_was_enabled": True, "restore_attempts": 0, "last_restore_attempt": 0.0,
                "recovered_from_corrupt": dest.name if dest else ""}
        if self.require_admin and not is_admin():
            msg = (f"estado corrompido posto em quarentena ({err}), mas falta "
                   "administrador/root para limpar as regras do firewall")
            self._mark_restore_failed({**base, "state": "restore_failed", "active": True,
                                       "cleanup_unknown": True}, msg)
            return IsolationResult(False, msg)
        done, real = self._cleanup_own_rules(self.backend)
        if real:
            msg = ("estado corrompido posto em quarentena, mas a limpeza das regras falhou: "
                   + "; ".join(f"{' '.join(c)} -> {o or rc}" for c, rc, o in real))
            self._mark_restore_failed({**base, "state": "restore_failed", "active": True,
                                       "cleanup_unknown": True}, msg)
            return IsolationResult(False, msg, done, [e[2] for e in real])
        if self.backend == "netsh":
            self._discard_fw_backup()   # limpeza ok: backup órfão não serve mais
        self._save({**base, "state": "inactive", "active": False, "expires_at": 0.0,
                    "last_error": f"recuperado de estado corrompido: {err}"[:500],
                    "restored_at": time.time()})
        return IsolationResult(True, "estado corrompido posto em quarentena e regras "
                                     "próprias removidas", done)

    def isolate(self, allow=(), timeout_s: int | None = DEFAULT_TIMEOUT_S,
                reason: str = "") -> IsolationResult:
        try:
            v4, v6 = validate_allow(allow)
            plan = self.plan_isolate(allow)
        except (ValueError, RuntimeError) as e:
            return IsolationResult(False, str(e))
        try:
            with self._lock.acquire():
                return self._isolate_locked(v4, v6, plan, timeout_s, reason)
        except FirewallLockTimeout as e:
            return IsolationResult(False, str(e))

    def _isolate_locked(self, v4, v6, plan, timeout_s, reason) -> IsolationResult:
        if self.require_admin and not is_admin():
            return IsolationResult(False, "precisa de administrador/root para alterar o firewall")
        st, err = self._load_checked()
        if err:
            rec = self._recover_corrupt(err)
            if not rec.ok:
                return IsolationResult(False, "não isolei: " + rec.message, rec.commands,
                                       rec.errors)
            st = None
        if st and st["active"]:
            if st["state"] == "restore_failed":
                return IsolationResult(False, "há uma restauração pendente do isolamento "
                                              "anterior (use restore para tentar de novo)")
            return IsolationResult(False, "já está isolado (use restore para voltar)")

        timeout = DEFAULT_TIMEOUT_S if not timeout_s else int(timeout_s)
        timeout = max(MIN_TIMEOUT_S, min(MAX_TIMEOUT_S, timeout))
        allow_all = v4 + v6

        # limpa sobras de uma tentativa anterior que tenha morrido no meio (sem destruir nada)
        self._run_all(self.plan_cleanup(len(allow_all)), ignore_errors=True)

        pf_was_enabled = True
        if self.backend == "pf":
            if not self.dry:
                rc, out = self.runner.run(["pfctl", "-s", "info"])
                pf_was_enabled = rc == 0 and "Status: Enabled" in out
            else:
                pf_was_enabled = False
            atomic_write(self.dir / MAC_RULES, _mac_rules_text(v4, v6).encode(), 0o600)

        token = secrets.token_hex(8)
        now = time.time()
        st = {"state": "active", "active": True, "backend": self.backend, "os": self.os,
              "reason": reason, "allow": allow_all, "started": now,
              "expires_at": now + timeout, "token": token,
              "pf_was_enabled": pf_was_enabled, "last_error": "",
              "restore_attempts": 0, "last_restore_attempt": 0.0}
        # grava o estado ANTES de mexer no firewall: se algo morrer no meio, o restore sabe o que fazer
        self._save(st)

        done, errors = [], []
        if self.backend == "netsh" and plan and plan[0][:3] == ["netsh", "advfirewall", "export"]:
            # netsh export NÃO sobrescreve arquivo existente: exportar direto para
            # fw_backup.wfw quebra o segundo isolamento se um backup anterior
            # sobrou. Exporta para temporário único e renomeia atomicamente por
            # cima do antigo (os.replace sobrescreve também no Windows).
            tmp_backup = self.dir / f"fw_backup.{secrets.token_hex(6)}.tmp.wfw"
            export_cmd = [*plan[0][:3], str(tmp_backup)]
            rc, out = self.runner.run(export_cmd)
            done.append(export_cmd)
            if rc != 0:
                errors = [(export_cmd, rc, out)]
                self._discard_fw_backup_temps()
            elif tmp_backup.exists():
                os.replace(tmp_backup, self._fw_backup)
            elif isinstance(self.runner, CommandRunner):
                errors = [(export_cmd, 1, "netsh export não criou o arquivo de backup")]
            # DryRunner/roteirizado não cria arquivo: segue sem backup físico.
            if not errors:
                rest_done, errors = self._run_all(plan[1:])
                done += rest_done
        else:
            done, errors = self._run_all(plan)
        if not errors:
            verify = _linux_nft_verify() if self.backend == "nft" else (
                _linux_ipt_verify() if self.backend == "iptables" else [])
            vdone, errors = self._run_all(verify)
            done += vdone

        if errors:
            rb_done, rb_errors = self._run_all(
                self.plan_restore(len(allow_all), pf_was_enabled), ignore_errors=True)
            done += rb_done
            real_rb = [e for e in rb_errors
                       if not _benign_restore_error(self.backend, e[2])]
            c, rc, out = errors[0]
            if real_rb:
                # A reversão falhou: regras podem estar vivas. O estado continua ATIVO
                # (restore_failed, vencido já) para o failsafe/housekeeping tentarem de novo.
                msg = (f"falhou ({' '.join(c)} -> {out or rc}) e a reversão também falhou; "
                       "estado mantido ativo para nova tentativa de restauração")
                st["expires_at"] = time.time()
                self._mark_restore_failed(st, msg + ": " + "; ".join(
                    f"{' '.join(c2)} -> {o2 or rc2}" for c2, rc2, o2 in real_rb))
                if self.spawn_failsafe:
                    self._spawn_failsafe(token, MIN_TIMEOUT_S)
                return IsolationResult(False, msg, done,
                                       [e[2] for e in errors] + [e[2] for e in real_rb])
            if self.backend == "netsh":
                self._discard_fw_backup()
            st["state"] = "inactive"
            st["active"] = False
            st["last_error"] = f"isolamento falhou e foi desfeito: {' '.join(c)} -> {out or rc}"
            self._save(st)
            return IsolationResult(False, f"falhou e foi desfeito: {' '.join(c)} -> {out or rc}",
                                   done, [e[2] for e in errors])

        if self.spawn_failsafe:
            self._spawn_failsafe(token, timeout)
        return IsolationResult(True, f"rede isolada por {timeout // 60} min {timeout % 60} s", done)

    def restore(self, token: str | None = None) -> IsolationResult:
        try:
            with self._lock.acquire():
                return self._restore_locked(token)
        except FirewallLockTimeout as e:
            return IsolationResult(False, str(e))

    def _restore_locked(self, token: str | None = None) -> IsolationResult:
        st, err = self._load_checked()
        if err:
            return self._recover_corrupt(err)
        if not st or not st["active"]:
            return IsolationResult(True, "rede já estava normal")
        if token is not None and st["token"] != token:
            return IsolationResult(True, "estado mudou desde o agendamento; nada a fazer")
        if self.require_admin and not is_admin():
            return IsolationResult(False, "precisa de administrador/root para restaurar o firewall")
        if st.get("cleanup_unknown"):
            # recuperação de corrompido/órfã que falhou: não sabemos quantas regras existem
            done, real = self._cleanup_own_rules(st["backend"], allow_count=None,
                                                 pf_was_enabled=st["pf_was_enabled"])
        else:
            # restaura pelo backend que ISOLOU (gravado no estado), não pelo detectado hoje
            cmds = self.plan_restore(len(st["allow"]), st["pf_was_enabled"],
                                     backend=st["backend"])
            done, errors = self._run_all(cmds, ignore_errors=True)
            # no Linux, "tabela/cadeia não existe" na remoção é esperado (idempotente)
            real = [e for e in errors if not _benign_restore_error(st["backend"], e[2])]
        if real:
            msg = "restauração com erros: " + "; ".join(
                f"{' '.join(c)} -> {o or rc}" for c, rc, o in real)
            self._mark_restore_failed(st, msg)   # continua ativo: restore() pode tentar de novo
            return IsolationResult(False, msg, done, [e[2] for e in real])
        if st["backend"] == "netsh":
            self._discard_fw_backup()   # import feito: backup não pode sobrar p/ próximo export
        st["state"] = "inactive"
        st["active"] = False
        st["last_error"] = ""
        st.pop("cleanup_unknown", None)
        st["restored_at"] = time.time()
        self._save(st)
        return IsolationResult(True, "rede restaurada", done)

    def restore_if_expired(self) -> bool:
        if not self._reconciled and not self.dry:
            self.reconcile()          # subida do agente: estado × firewall antes do ciclo normal
        try:
            with self._lock.acquire():
                st, err = self._load_checked()
                if err:
                    return self._recover_corrupt(err).ok
                if not st or not st["active"]:
                    return False
                now = time.time()
                if now < st["expires_at"] and st["state"] != "restore_failed":
                    return False
                if st["last_restore_attempt"] and \
                        now - st["last_restore_attempt"] < RESTORE_RETRY_S:
                    return False      # backoff: não martelar o firewall a cada ciclo
                return self._restore_locked().ok
        except FirewallLockTimeout:
            return False

    def extend(self, extra_s: int) -> bool:
        try:
            with self._lock.acquire():
                st, err = self._load_checked()
                if err or not st or not st["active"] or st["state"] == "restore_failed":
                    return False
                st["expires_at"] = min(time.time() + MAX_TIMEOUT_S,
                                       st["expires_at"] + extra_s)
                self._save(st)
                return True
        except FirewallLockTimeout:
            return False

    # --- reconciliação na subida: estado e firewall têm de contar a mesma história ---
    def _probe_own_rules(self, backend: str) -> tuple[bool | None, list]:
        """(regras nossas existem?, comandos). None = não dá para saber neste backend."""
        if backend == "nft":
            cmd = ["nft", "list", "table", "inet", NFT_TABLE]
            rc, _out = self.runner.run(cmd)
            return rc == 0, [cmd]
        if backend == "iptables":
            cmds = [["iptables", "-C", "INPUT", "-j", IPT_IN],
                    ["iptables", "-C", "OUTPUT", "-j", IPT_OUT]]
            found = False
            for cmd in cmds:
                rc, _out = self.runner.run(cmd)
                found = found or rc == 0
            return found, cmds
        if backend == "netsh":
            # ALLOW pode não existir (isolamento sem allowlist); BLOCK sempre existe.
            cmds = [["netsh", "advfirewall", "firewall", "show", "rule",
                     f"name={WIN_PREFIX}_{kind}_OUT_0"] for kind in ("ALLOW", "BLOCK")]
            found = False
            for cmd in cmds:
                rc, _out = self.runner.run(cmd)
                found = found or rc == 0
            blocked, probe = self._windows_policy_blocked()
            if found:
                return True, [*cmds, *probe]
            if blocked and self._fw_backup.exists():
                return True, [*cmds, *probe]   # política cortada + backup nosso: órfã provável
            if blocked:
                # blockoutbound sem regra nossa e sem backup pode ser escolha do usuário:
                # não inventar órfã nem marcar estado por isso.
                return None, [*cmds, *probe]
            return False, [*cmds, *probe]
        return None, []               # pf: sem marca própria confiável para sondar

    def reconcile(self) -> dict:
        """Confere estado × firewall e corrige divergências. Seguro chamar a cada subida.

        - estado corrompido → quarentena + limpeza das regras próprias;
        - estado ativo vencido (ou ``restore_failed``) → restaura (tentativa forçada);
        - estado ativo mas regras sumiram (ex.: reboot limpou o nft) → marca inativo;
        - regra nossa sem estado ativo (órfã) → remove e registra em log;
        - Windows/macOS sem sonda confiável → reporta ``unverified``, sem inventar certeza.
        Devolve um relatório ``{ok, action, message, commands}`` para log/auditoria do chamador.
        """
        try:
            with self._lock.acquire():
                report = self._reconcile_locked()
        except FirewallLockTimeout as e:
            report = {"ok": False, "action": "lock_timeout", "message": str(e), "commands": []}
        self._reconciled = True
        self.last_reconcile = report
        if report["action"] not in ("none", "active", "active_unverified"):
            log.warning("reconciliação do isolamento: %s — %s",
                        report["action"], report["message"])
        return report

    def _reconcile_locked(self) -> dict:
        st, err = self._load_checked()
        if err:
            res = self._recover_corrupt(err)
            return {"ok": res.ok, "action": "recovered_corrupt" if res.ok else "restore_failed",
                    "message": res.message, "commands": res.commands}
        if st and st["active"]:
            if st["state"] == "restore_failed" or time.time() >= st["expires_at"]:
                res = self._restore_locked()
                action = ("restored_expired" if res.ok and st["state"] != "restore_failed"
                          else "restore_retried" if res.ok else "restore_failed")
                return {"ok": res.ok, "action": action, "message": res.message,
                        "commands": res.commands}
            exists, cmds = self._probe_own_rules(st["backend"])
            if exists is False:
                if st["backend"] == "netsh":
                    self._discard_fw_backup()
                st["state"] = "inactive"
                st["active"] = False
                st["last_error"] = "regras de isolamento não existiam mais no firewall"
                st["restored_at"] = time.time()
                self._save(st)
                return {"ok": True, "action": "marked_inactive_rules_missing",
                        "message": "estado dizia isolado, mas as regras não existiam "
                                   "(reboot?); marcado inativo", "commands": cmds}
            return {"ok": True,
                    "action": "active" if exists else "active_unverified",
                    "message": "isolamento ativo dentro do prazo", "commands": cmds}
        # sem estado ativo: regra nossa presente é órfã e tem de sair
        exists, cmds = self._probe_own_rules(self.backend)
        if exists is None:
            return {"ok": True, "action": "unverified",
                    "message": "sem estado ativo; órfãs não sondáveis neste backend",
                    "commands": cmds}
        if not exists:
            if self.backend == "netsh":
                # sem regra nossa e sem blockoutbound nosso: backup é obsoleto e
                # quebraria o próximo export (netsh não sobrescreve).
                self._discard_fw_backup()
            return {"ok": True, "action": "none", "message": "estado e firewall de acordo",
                    "commands": cmds}
        if self.require_admin and not is_admin():
            msg = "regras de isolamento órfãs encontradas, mas falta administrador/root"
            base = {"backend": self.backend, "os": self.os, "reason": "", "allow": [],
                    "started": 0.0, "expires_at": time.time(), "token": "",
                    "pf_was_enabled": True, "restore_attempts": 0,
                    "last_restore_attempt": 0.0, "state": "restore_failed", "active": True,
                    "cleanup_unknown": True}
            self._mark_restore_failed(base, msg)
            return {"ok": False, "action": "orphan_found_no_admin", "message": msg,
                    "commands": cmds}
        allow_count = len(st["allow"]) if st else None
        done, real = self._cleanup_own_rules(self.backend, allow_count=allow_count,
                                             pf_was_enabled=st["pf_was_enabled"] if st else True)
        cmds += done
        if real:
            msg = "falha ao remover regras de isolamento órfãs: " + "; ".join(
                f"{' '.join(c)} -> {o or rc}" for c, rc, o in real)
            base = {"backend": self.backend, "os": self.os, "reason": "", "allow": [],
                    "started": 0.0, "expires_at": time.time(), "token": "",
                    "pf_was_enabled": True, "restore_attempts": 0,
                    "last_restore_attempt": 0.0, "state": "restore_failed", "active": True,
                    "cleanup_unknown": True}
            self._mark_restore_failed(base, msg)
            return {"ok": False, "action": "orphan_remove_failed", "message": msg,
                    "commands": cmds}
        if self.backend == "netsh":
            self._discard_fw_backup()
        return {"ok": True, "action": "orphan_removed",
                "message": "regras de isolamento sem estado ativo foram removidas",
                "commands": cmds}

    # --- failsafe: processo separado que restaura mesmo se o agente morrer ---
    def _spawn_failsafe(self, token: str, timeout_s: int):
        """Sobe o failsafe sem vazar o token: nada de argv (visível no ``ps`` para
        qualquer usuário) nem de ambiente herdado inteiro (``LD_PRELOAD``/``PYTHON*``
        de quem chamou não podem sequestrar o processo que destrava a rede).
        O token vai pelo stdin, lido na primeira linha; ``-I`` isola o interpretador
        e o caminho do pacote é o único argumento (não é segredo)."""
        pkg_root = str(Path(__file__).resolve().parent.parent)
        # Ambiente mínimo: só o que os comandos de firewall precisam para existir.
        keep = ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "ProgramData",
                "LANG", "LC_ALL", "TZ")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env["ORCS_HOME"] = str(self.dir)
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED | NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "from orcs.isolation import failsafe_wait_and_restore; "
                "failsafe_wait_and_restore(sys.argv[2], sys.stdin.readline().strip())")
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-c", code, pkg_root, str(self.dir)],
                cwd=pkg_root, env=env, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
            try:
                proc.stdin.write((token + "\n").encode())
                proc.stdin.close()
            except (OSError, ValueError):
                pass        # failsafe sem token sai sozinho; resta o loop do agente
        except OSError:
            pass  # ainda resta a verificação no loop do agente


def _benign_restore_error(backend: str, out: str) -> bool:
    o = (out or "").lower()
    if backend == "nft":
        return "no such file" in o or "does not exist" in o
    if backend == "iptables":
        return any(s in o for s in ("no chain", "does not exist", "bad rule", "no such file",
                                    "doesn't exist"))
    if backend == "netsh":
        return "no rules match" in o
    return False


def failsafe_wait_and_restore(state_dir: Path, token: str, poll_s: float = 2.0,
                              retry_window_s: float = 3600.0) -> bool:
    """Roda em processo separado: espera o prazo e restaura se o isolamento ainda for o mesmo.

    Se a restauração falhar, continua tentando (backoff até ``RESTORE_RETRY_S``) por até
    ``retry_window_s`` depois do prazo — desistir na primeira falha era deixar o dono offline
    com o estado dizendo o contrário. Estado corrompido também é recuperado aqui: o failsafe
    não pode morrer de KeyError justamente quando é a última linha de defesa.
    """
    iso = NetworkIsolator(state_dir, spawn_failsafe=False)
    deadline = None
    backoff = poll_s
    while True:
        st, err = iso._load_checked()
        if err:
            if iso.restore().ok:
                return True
            deadline = deadline or time.time() + retry_window_s
            if time.time() >= deadline:
                return False
            time.sleep(backoff)
            backoff = min(RESTORE_RETRY_S, backoff * 2)
            continue
        if not st or not st["active"] or st["token"] != token:
            return False  # já restaurado (ou substituído por outro isolamento)
        now = time.time()
        if now >= st["expires_at"] or st["state"] == "restore_failed":
            if iso.restore(token=token).ok:
                return True
            deadline = deadline or st["expires_at"] + retry_window_s
            if now >= deadline:
                return False
            time.sleep(backoff)
            backoff = min(RESTORE_RETRY_S, backoff * 2)
            continue
        time.sleep(min(poll_s, max(0.2, st["expires_at"] - now)))
