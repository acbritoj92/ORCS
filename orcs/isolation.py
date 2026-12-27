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
"""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

NFT_TABLE = "orcs_isolation"
IPT_IN = "ORCS_ISO_IN"
IPT_OUT = "ORCS_ISO_OUT"
IPT_COMMENT = "orcs_isolation"
WIN_PREFIX = "ORCS_ISOLATION"
MAC_RULES = "pf_isolation.conf"

DEFAULT_TIMEOUT_S = 900
MIN_TIMEOUT_S = 30
MAX_TIMEOUT_S = 24 * 3600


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
    return cmds


def _windows_restore(allow_count: int, backup: str) -> list[list[str]]:
    # "import" devolve o firewall exatamente ao estado salvo antes do isolamento.
    cmds = [["netsh", "advfirewall", "import", backup]]
    for i in range(allow_count):
        for d in ("OUT", "IN"):
            cmds.append(["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={WIN_PREFIX}_ALLOW_{d}_{i}"])
    return cmds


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
                 spawn_failsafe: bool = True):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.os = os_name or detect_platform()
        self.runner = runner or CommandRunner()
        self.dry = isinstance(self.runner, DryRunner)
        self.require_admin = require_admin and not self.dry
        self.spawn_failsafe = spawn_failsafe and not self.dry
        self.backend = backend or self._pick_backend()
        self.state_file = self.dir / "isolation.json"

    # --- backend ---
    def _pick_backend(self) -> str:
        if self.os == "linux":
            if isinstance(self.runner, DryRunner) or shutil.which("nft"):
                return "nft"
            if shutil.which("iptables"):
                return "iptables"
            return "nft"
        return {"windows": "netsh", "macos": "pf"}.get(self.os, "nenhum")

    # --- estado ---
    def _load(self) -> dict | None:
        if not self.state_file.exists():
            return None
        try:
            return json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return None

    def _save(self, st: dict):
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2))
        os.replace(tmp, self.state_file)

    def is_active(self) -> bool:
        st = self._load()
        return bool(st and st.get("active"))

    def status(self) -> dict:
        st = self._load()
        if not st or not st.get("active"):
            return {"active": False}
        return {"active": True, "backend": st["backend"], "reason": st.get("reason", ""),
                "allow": st.get("allow", []), "since": st["started"],
                "remaining_s": max(0, int(st["expires_at"] - time.time()))}

    # --- planos ---
    def plan_isolate(self, allow=(), timeout_s: int | None = None) -> list[list[str]]:
        v4, v6 = validate_allow(allow)
        if self.backend == "nft":
            return _linux_nft_isolate(v4, v6)
        if self.backend == "iptables":
            return _linux_ipt_isolate(v4, v6)
        if self.backend == "netsh":
            return _windows_isolate(v4, v6, str(self.dir / "fw_backup.wfw"))
        if self.backend == "pf":
            return _mac_isolate(str(self.dir / MAC_RULES))
        raise RuntimeError(f"isolamento não suportado neste sistema ({self.os})")

    def plan_restore(self, allow_count: int = 0, pf_was_enabled: bool = True) -> list[list[str]]:
        if self.backend == "nft":
            return _linux_nft_restore()
        if self.backend == "iptables":
            return _linux_ipt_restore()
        if self.backend == "netsh":
            return _windows_restore(allow_count, str(self.dir / "fw_backup.wfw"))
        if self.backend == "pf":
            return _mac_restore(pf_was_enabled)
        raise RuntimeError(f"isolamento não suportado neste sistema ({self.os})")

    def plan_cleanup(self, allow_count: int = 0) -> list[list[str]]:
        """Limpeza ANTES de isolar (sobras de uma tentativa que morreu no meio).

        Tem de ser não destrutiva. No Windows, "restore" importa o backup do firewall, e um
        backup velho sobrescreveria as configurações atuais do usuário: por isso aqui só se
        apagam as regras com o nosso prefixo. No macOS não há o que limpar (o isolamento
        sobrescreve as regras do pf, e o restore recarrega o /etc/pf.conf).
        """
        if self.backend in ("nft", "iptables"):
            return self.plan_restore(allow_count)
        if self.backend == "netsh":
            return [["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={WIN_PREFIX}_ALLOW_{d}_{i}"]
                    for i in range(allow_count) for d in ("OUT", "IN")]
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

    def isolate(self, allow=(), timeout_s: int | None = DEFAULT_TIMEOUT_S,
                reason: str = "") -> IsolationResult:
        try:
            v4, v6 = validate_allow(allow)
            plan = self.plan_isolate(allow)
        except (ValueError, RuntimeError) as e:
            return IsolationResult(False, str(e))

        if self.require_admin and not is_admin():
            return IsolationResult(False, "precisa de administrador/root para alterar o firewall")
        if self.is_active():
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
            (self.dir / MAC_RULES).write_text(_mac_rules_text(v4, v6))

        token = secrets.token_hex(8)
        st = {"active": True, "backend": self.backend, "os": self.os, "reason": reason,
              "allow": allow_all, "started": time.time(), "expires_at": time.time() + timeout,
              "token": token, "pf_was_enabled": pf_was_enabled}
        # grava o estado ANTES de mexer no firewall: se algo morrer no meio, o restore sabe o que fazer
        self._save(st)

        done, errors = self._run_all(plan)
        if not errors:
            verify = _linux_nft_verify() if self.backend == "nft" else (
                _linux_ipt_verify() if self.backend == "iptables" else [])
            vdone, errors = self._run_all(verify)
            done += vdone

        if errors:
            self._run_all(self.plan_restore(len(allow_all), pf_was_enabled), ignore_errors=True)
            st["active"] = False
            self._save(st)
            c, rc, out = errors[0]
            return IsolationResult(False, f"falhou e foi desfeito: {' '.join(c)} -> {out or rc}",
                                   done, [e[2] for e in errors])

        if self.spawn_failsafe:
            self._spawn_failsafe(token, timeout)
        return IsolationResult(True, f"rede isolada por {timeout // 60} min {timeout % 60} s", done)

    def restore(self, token: str | None = None) -> IsolationResult:
        st = self._load()
        if not st or not st.get("active"):
            return IsolationResult(True, "rede já estava normal")
        if token is not None and st.get("token") != token:
            return IsolationResult(True, "estado mudou desde o agendamento; nada a fazer")
        if self.require_admin and not is_admin():
            return IsolationResult(False, "precisa de administrador/root para restaurar o firewall")
        cmds = self.plan_restore(len(st.get("allow", [])), st.get("pf_was_enabled", True))
        done, errors = self._run_all(cmds, ignore_errors=True)
        # no Linux, "tabela/cadeia não existe" na remoção é esperado (idempotente)
        real = [e for e in errors if not _benign_restore_error(self.backend, e[2])]
        if real:
            return IsolationResult(False, "restauração com erros: " + "; ".join(
                f"{' '.join(c)} -> {o or rc}" for c, rc, o in real), done, [e[2] for e in real])
        st["active"] = False
        st["restored_at"] = time.time()
        self._save(st)
        return IsolationResult(True, "rede restaurada", done)

    def restore_if_expired(self) -> bool:
        st = self._load()
        if st and st.get("active") and time.time() >= st["expires_at"]:
            return self.restore().ok
        return False

    def extend(self, extra_s: int) -> bool:
        st = self._load()
        if not st or not st.get("active"):
            return False
        st["expires_at"] = min(time.time() + MAX_TIMEOUT_S, st["expires_at"] + extra_s)
        self._save(st)
        return True

    # --- failsafe: processo separado que restaura mesmo se o agente morrer ---
    def _spawn_failsafe(self, token: str, timeout_s: int):
        pkg_root = str(Path(__file__).resolve().parent.parent)
        env = dict(os.environ, ORCS_HOME=str(self.dir), PYTHONPATH=pkg_root)
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED | NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        try:
            subprocess.Popen(
                [sys.executable, "-m", "orcs", "failsafe-restore", token],
                cwd=pkg_root, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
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


def failsafe_wait_and_restore(state_dir: Path, token: str, poll_s: float = 2.0) -> bool:
    """Roda em processo separado: espera o prazo e restaura se o isolamento ainda for o mesmo."""
    iso = NetworkIsolator(state_dir, spawn_failsafe=False)
    while True:
        st = iso._load()
        if not st or not st.get("active") or st.get("token") != token:
            return False  # já restaurado (ou substituído por outro isolamento)
        if time.time() >= st["expires_at"]:
            return iso.restore(token=token).ok
        time.sleep(min(poll_s, max(0.2, st["expires_at"] - time.time())))
