"""Bloqueio direcionado de IPs: corta a conversa com o invasor sem derrubar o resto da rede.

É a primeira resposta da defesa de rede (isolar tudo é a segunda). Mesmos princípios do isolamento:
  - regras em estruturas PRÓPRIAS (tabela nft / cadeias iptables / regras com prefixo): desfazer
    remove só o que o ORCS criou;
  - todo bloqueio tem prazo (padrão 1 h; 30 s a 24 h) e é removido por ``expire()``;
  - se aplicar as regras falhar, tudo é desfeito;
  - nada passa por shell; os IPs são validados.

Trava contra uso como arma (provocar bloqueios para cortar a vítima da rede): só endereços
individuais; nunca loopback, endereço não especificado, multicast, os IPs protegidos (``protect``,
ex.: o roteador, o DNS e o que o dono liberou) nem os do próprio computador; no máximo 50 bloqueios
ao mesmo tempo.

Limites: o bloqueio impede novos pacotes de/para o IP; uma conexão já aberta morre por tempo
esgotado. No macOS (pf) as regras são anexadas ao /etc/pf.conf e isolar a rede depois substitui
essas regras. Windows e macOS: só comandos gerados e testados em modo simulado.

Estado × firewall: mesmo lock por diretório do isolamento (agente e CLI não disputam), escrita
atômica com fsync, esquema validado (corrompido → quarentena + limpeza das regras próprias),
reversão que falha marca ``pending`` em vez de fingir que vale o conjunto antigo, e um processo
failsafe separado expira os bloqueios mesmo se o agente morrer. Na subida, ``reconcile()``
remove órfãs, expira vencidos e reaplica o que o estado manda mas o firewall perdeu.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from .isolation import (DEFAULT_LOCK_TIMEOUT_S, CommandRunner, DryRunner, FirewallLockTimeout,
                        StateLock, _benign_restore_error, _is_number, atomic_write,
                        detect_platform, is_admin, quarantine_file)

log = logging.getLogger(__name__)

NFT_TABLE = "orcs_ipblock"
IPT_IN = "ORCS_BLK_IN"
IPT_OUT = "ORCS_BLK_OUT"
IPT_COMMENT = "orcs_ipblock"
WIN_PREFIX = "ORCS_BLOCK"
MAC_RULES = "pf_block.conf"
STATE = "ipblock.json"

DEFAULT_TIMEOUT_S = 3600
MIN_TIMEOUT_S = 30
MAX_TIMEOUT_S = 24 * 3600
MAX_BLOCKS = 50


@dataclass
class BlockResult:
    ok: bool
    message: str
    blocked: list = field(default_factory=list)
    refused: dict = field(default_factory=dict)      # ip -> motivo
    commands: list = field(default_factory=list)


# ---------------------------------------------------------------- planos de comandos
def _nft_apply(v4, v6):
    T = NFT_TABLE
    hook = "{{ type filter hook {h} priority -110 ; policy accept ; }}"
    cmds = [["nft", "add", "table", "inet", T]]
    for chain in ("input", "output", "forward"):
        cmds.append(["nft", "add", "chain", "inet", T, chain, hook.format(h=chain)])
    for ip in v4:
        for chain, peer in (("input", "saddr"), ("output", "daddr"), ("forward", "saddr"), ("forward", "daddr")):
            cmds.append(["nft", "add", "rule", "inet", T, chain, "ip", peer, ip, "counter", "drop"])
    for ip in v6:
        for chain, peer in (("input", "saddr"), ("output", "daddr"), ("forward", "saddr"), ("forward", "daddr")):
            cmds.append(["nft", "add", "rule", "inet", T, chain, "ip6", peer, ip, "counter", "drop"])
    return cmds


def _nft_clear():
    return [["nft", "delete", "table", "inet", NFT_TABLE]]


def _ipt_apply(v4, v6):
    cmds = []
    for binary, ips in (("iptables", v4), ("ip6tables", v6)):
        if not ips:
            continue
        for chain, flag in ((IPT_IN, "-s"), (IPT_OUT, "-d")):
            cmds.append([binary, "-N", chain])
            for ip in ips:
                cmds.append([binary, "-A", chain, flag, ip, "-j", "DROP"])
        cmds.append([binary, "-I", "INPUT", "1", "-j", IPT_IN])
        cmds.append([binary, "-I", "OUTPUT", "1", "-j", IPT_OUT])
    return cmds


def _ipt_clear():
    cmds = []
    for binary in ("iptables", "ip6tables"):
        cmds += [[binary, "-D", "INPUT", "-j", IPT_IN], [binary, "-D", "OUTPUT", "-j", IPT_OUT],
                 [binary, "-F", IPT_IN], [binary, "-X", IPT_IN],
                 [binary, "-F", IPT_OUT], [binary, "-X", IPT_OUT]]
    return cmds


def _win_apply(ips):
    cmds = []
    for i, ip in enumerate(ips):
        for d in ("out", "in"):
            cmds.append(["netsh", "advfirewall", "firewall", "add", "rule",
                         f"name={WIN_PREFIX}_{d.upper()}_{i}", f"dir={d}", "action=block", f"remoteip={ip}"])
    return cmds


def _win_clear(count):
    return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={WIN_PREFIX}_{d}_{i}"]
            for i in range(count) for d in ("OUT", "IN")]


def _mac_text(base: str, ips) -> str:
    lines = [base.rstrip("\n"), "", "# --- bloqueios do ORCS ---"]
    for ip in ips:
        lines.append(f"block drop quick from any to {ip}")
        lines.append(f"block drop quick from {ip} to any")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- IPs
def local_addresses() -> set[str]:
    out: set[str] = set()
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    out.add(a.address.split("%")[0])
    except Exception:  # noqa: BLE001
        pass
    return out


def critical_addresses() -> set[str]:
    """Roteador padrão e servidores DNS (melhor esforço, Linux): bloqueá-los é isolar sem dizer."""
    out: set[str] = set()
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            f = line.split()
            if len(f) > 2 and f[1] == "00000000":
                out.add(socket.inet_ntoa(int(f[2], 16).to_bytes(4, "little")))
    except (OSError, ValueError):
        pass
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            if line.startswith("nameserver"):
                out.add(line.split()[1])
    except (OSError, IndexError):
        pass
    return out


def validate_ips(ips, protect=(), own=()) -> tuple[list[str], dict]:
    """(aceitos normalizados, {ip: motivo da recusa})."""
    protected = set()
    for p in protect:
        try:
            protected.add(ipaddress.ip_network(str(p), strict=False))
        except ValueError:
            continue
    own_ips = set()
    for o in own:
        try:
            own_ips.add(ipaddress.ip_address(o))
        except ValueError:
            continue
    ok, refused = [], {}
    for raw in ips or []:
        try:
            a = ipaddress.ip_address(str(raw).strip().split("%")[0])
        except ValueError:
            refused[str(raw)[:60]] = "não é um endereço IP"
            continue
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_loopback or a.is_unspecified or a.is_multicast or (a.version == 4 and a == ipaddress.ip_address("255.255.255.255")):
            refused[str(a)] = "endereço que nunca deve ser bloqueado (loopback/multicast/não especificado)"
        elif a in own_ips:
            refused[str(a)] = "é um endereço deste computador"
        elif any(a in n for n in protected):
            refused[str(a)] = "endereço protegido (roteador, DNS ou liberado por você)"
        elif str(a) not in ok:
            ok.append(str(a))
    return ok, refused


# ---------------------------------------------------------------- estado validado
def _empty_state() -> dict:
    return {"blocks": {}, "rules": 0, "pf_was_enabled": True, "pending": False,
            "last_error": "", "generation": 0, "rules_unknown": False}


def validate_block_state(raw) -> tuple[dict | None, str | None]:
    """Valida o esquema de ``ipblock.json``. Devolve (estado normalizado, erro).

    Estrito de propósito: uma entrada inválida torna o arquivo inteiro suspeito, e o caminho
    seguro é quarentena + limpar as regras próprias — não adivinhar quais bloqueios valiam.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("blocks"), dict):
        return None, "estado sem objeto 'blocks'"
    if len(raw["blocks"]) > MAX_BLOCKS:
        return None, f"bloqueios demais no estado ({len(raw['blocks'])} > {MAX_BLOCKS})"
    blocks = {}
    for ip, b in raw["blocks"].items():
        try:
            addr = ipaddress.ip_address(str(ip).strip().split("%")[0])
        except ValueError:
            return None, f"IP inválido no estado: {ip!r}"
        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped
        if not isinstance(b, dict) or not _is_number(b.get("expires_at")):
            return None, f"bloqueio de {ip} sem expires_at válido"
        since, reason = b.get("since", 0), b.get("reason", "")
        if not _is_number(since) or not isinstance(reason, str):
            return None, f"bloqueio de {ip} com since/reason inválidos"
        blocks[str(addr)] = {"since": float(since), "expires_at": float(b["expires_at"]),
                             "reason": reason[:200]}
    rules = raw.get("rules", len(blocks))
    pf_was = raw.get("pf_was_enabled", True)
    pending = raw.get("pending", False)
    last_error = raw.get("last_error", "")
    generation = raw.get("generation", 0)
    if not isinstance(rules, int) or isinstance(rules, bool) or rules < 0 \
            or not isinstance(pf_was, bool) or not isinstance(pending, bool) \
            or not isinstance(last_error, str) \
            or not isinstance(generation, int) or isinstance(generation, bool) \
            or generation < 0:
        return None, "campos rules/pf_was_enabled/pending/last_error/generation inválidos"
    st = {"blocks": blocks, "rules": rules, "pf_was_enabled": pf_was, "pending": pending,
          "last_error": last_error[:500], "generation": generation}
    if isinstance(raw.get("recovered_from_corrupt"), str):
        st["recovered_from_corrupt"] = raw["recovered_from_corrupt"][:200]
    if isinstance(raw.get("rules_unknown"), bool):
        st["rules_unknown"] = raw["rules_unknown"]
    return st, None


def load_block_state(path) -> tuple[dict | None, str | None]:
    """(estado, erro): arquivo ausente é (None, None); presente e inválido é (None, motivo)."""
    path = Path(path)
    if not path.exists():
        return None, None
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as e:
        return None, f"estado ilegível: {e}"
    return validate_block_state(raw)


# ---------------------------------------------------------------- bloqueador
class IpBlocker:
    def __init__(self, state_dir, os_name=None, runner=None, backend=None, require_admin=True,
                 clock=time.time, check_system: bool = True, spawn_failsafe: bool = True,
                 lock_timeout_s: float = DEFAULT_LOCK_TIMEOUT_S):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.os = os_name or detect_platform()
        self.runner = runner or CommandRunner()
        self.dry = isinstance(self.runner, DryRunner)
        self.require_admin = require_admin and not self.dry
        self.clock = clock
        self.check_system = check_system
        self.spawn_failsafe = spawn_failsafe and not self.dry
        self.backend = backend or self._pick_backend()
        self.state_file = self.dir / STATE
        self._lock = StateLock(self.dir, lock_timeout_s)   # mesmo lock do isolamento
        self._reconciled = False
        self.last_reconcile: dict | None = None
        self.last_error = ""

    def _pick_backend(self) -> str:
        import shutil
        if self.os == "linux":
            if self.dry or shutil.which("nft"):
                return "nft"
            return "iptables" if shutil.which("iptables") else "nft"
        return {"windows": "netsh", "macos": "pf"}.get(self.os, "nenhum")

    # --- estado (leitura sem lock: a troca atômica garante arquivo inteiro ou o anterior) ---
    def _load_checked(self) -> tuple[dict | None, str | None]:
        return load_block_state(self.state_file)

    def _load(self) -> dict:
        st, _err = self._load_checked()
        return st if st is not None else _empty_state()

    def _save(self, st: dict):
        st = dict(st)
        st["generation"] = int(st.get("generation", 0)) + 1
        atomic_write(self.state_file, (json.dumps(st, indent=2) + "\n").encode(), 0o600)

    def status(self) -> dict:
        return read_status(self.dir, self.clock())

    def blocked_ips(self) -> list[str]:
        st, err = self._load_checked()
        return sorted(st["blocks"]) if st is not None and not err else []

    # --- execução ---
    def _run(self, cmds, ignore_errors=False):
        done, errors = [], []
        for c in cmds:
            rc, out = self.runner.run(c)
            done.append(c)
            if rc != 0:
                errors.append((c, rc, out))
                if not ignore_errors:
                    break
        return done, errors

    def _plan_clear(self, st: dict):
        if self.backend == "nft":
            return _nft_clear()
        if self.backend == "iptables":
            return _ipt_clear()
        if self.backend == "netsh":
            return _win_clear(int(st.get("rules", 0)))
        if self.backend == "pf":
            cmds = [["pfctl", "-f", "/etc/pf.conf"]]
            if not st.get("pf_was_enabled", True):
                cmds.append(["pfctl", "-d"])
            return cmds
        raise RuntimeError(f"bloqueio não suportado neste sistema ({self.os})")

    def _plan_apply(self, ips: list[str], st: dict):
        v4 = [i for i in ips if ":" not in i]
        v6 = [i for i in ips if ":" in i]
        if self.backend == "nft":
            return _nft_apply(v4, v6)
        if self.backend == "iptables":
            return _ipt_apply(v4, v6)
        if self.backend == "netsh":
            return _win_apply(ips)
        if self.backend == "pf":
            try:
                base = Path("/etc/pf.conf").read_text()
            except OSError:
                base = ""
            atomic_write(self.dir / MAC_RULES, _mac_text(base, ips).encode(), 0o600)
            return [["pfctl", "-E"], ["pfctl", "-f", str(self.dir / MAC_RULES)]]
        raise RuntimeError(f"bloqueio não suportado neste sistema ({self.os})")

    def _apply(self, st: dict) -> tuple[bool, str, list]:
        """Reaplica TODO o conjunto de bloqueios (limpa o que era nosso e recria)."""
        ips = sorted(st["blocks"])
        if self.backend == "netsh" and st.get("rules_unknown"):
            self._clear_own_rules(rules_count=None, pf_was_enabled=st.get("pf_was_enabled", True))
        else:
            self._run(self._plan_clear(st), ignore_errors=True)
        done = []
        if ips:
            if self.backend == "pf" and "pf_was_enabled" not in st:
                st["pf_was_enabled"] = True
            cmds = self._plan_apply(ips, st)
            done, errors = self._run(cmds)
            if errors:
                self._run(self._plan_clear(st), ignore_errors=True)
                c, rc, out = errors[0]
                return False, f"falhou e foi desfeito: {' '.join(c)} -> {out or rc}", done
            st["rules"] = len(ips)
        else:
            st["rules"] = 0
        st["pending"] = False
        st["last_error"] = ""
        st["rules_unknown"] = False
        return True, "ok", done

    # --- limpeza das regras próprias (órfãs ou de estado corrompido) ---
    def _clear_own_rules(self, rules_count: int | None = None,
                         pf_was_enabled: bool = True) -> tuple[list, list]:
        """Remove só as nossas estruturas sem estado confiável. (executados, erros reais)."""
        if self.backend == "netsh" and rules_count is None:
            done, real = [], []
            for i in range(MAX_BLOCKS):
                probe = ["netsh", "advfirewall", "firewall", "show", "rule",
                         f"name={WIN_PREFIX}_OUT_{i}"]
                rc, _out = self.runner.run(probe)
                done.append(probe)
                if rc != 0:
                    break
                cmds = [["netsh", "advfirewall", "firewall", "delete", "rule",
                         f"name={WIN_PREFIX}_{d}_{i}"] for d in ("OUT", "IN")]
                d, errors = self._run(cmds, ignore_errors=True)
                done += d
                real += [e for e in errors if not _benign_restore_error("netsh", e[2])]
            return done, real
        st = {"blocks": {}, "rules": rules_count or 0, "pf_was_enabled": pf_was_enabled}
        done, errors = self._run(self._plan_clear(st), ignore_errors=True)
        return done, [e for e in errors if not _benign_restore_error(self.backend, e[2])]

    def _recover_corrupt(self, err: str) -> tuple[bool, str, list]:
        """Estado corrompido (sob lock): quarentena + limpeza das regras próprias.

        Falha na limpeza não vira "nenhum bloqueio": fica ``pending`` para a próxima
        ``expire()``/``reconcile()`` tentar de novo.
        """
        dest = quarantine_file(self.state_file)
        log.warning("estado de bloqueio de IPs corrompido (%s); quarentena: %s", err, dest)
        st = _empty_state()
        st["recovered_from_corrupt"] = dest.name if dest else ""
        if self.require_admin and not is_admin():
            msg = (f"estado corrompido posto em quarentena ({err}), mas falta "
                   "administrador/root para limpar as regras do firewall")
            st.update(pending=True, last_error=msg, rules_unknown=True)
            self._save(st)
            return False, msg, []
        done, real = self._clear_own_rules()
        if real:
            msg = ("estado corrompido posto em quarentena, mas a limpeza das regras falhou: "
                   + "; ".join(f"{' '.join(c)} -> {o or rc}" for c, rc, o in real))
            st.update(pending=True, last_error=msg, rules_unknown=True)
            self._save(st)
            return False, msg, done
        st["last_error"] = f"recuperado de estado corrompido: {err}"[:500]
        self._save(st)
        return True, "estado corrompido posto em quarentena e regras próprias removidas", done

    def _load_or_recover(self) -> tuple[dict, str | None, list]:
        """(estado utilizável, erro de recuperação ou None, comandos da recuperação)."""
        st, err = self._load_checked()
        if not err:
            return (st if st is not None else _empty_state()), None, []
        ok, msg, done = self._recover_corrupt(err)
        return self._load(), (None if ok else msg), done

    # --- API (tudo sob o lock do diretório de estado) ---
    def block(self, ips, timeout_s: int | None = DEFAULT_TIMEOUT_S, reason: str = "", protect=(),
              check_system: bool | None = None) -> BlockResult:
        check_system = self.check_system if check_system is None else check_system
        own = local_addresses() if check_system else set()
        prot = list(protect) + (sorted(critical_addresses()) if check_system else [])
        ok, refused = validate_ips(ips, protect=prot, own=own)
        if not ok:
            return BlockResult(False, "nada a bloquear: " + (
                "; ".join(f"{k}: {v}" for k, v in refused.items()) or "lista vazia"), [], refused)
        if self.require_admin and not is_admin():
            return BlockResult(False, "precisa de administrador/root para alterar o firewall",
                               [], refused)
        timeout = max(MIN_TIMEOUT_S, min(MAX_TIMEOUT_S, int(timeout_s or DEFAULT_TIMEOUT_S)))
        try:
            with self._lock.acquire():
                result, spawn = self._block_locked(ok, refused, timeout, reason)
        except FirewallLockTimeout as e:
            return BlockResult(False, str(e), [], refused)
        if spawn and self.spawn_failsafe:
            self._spawn_failsafe()
        return result

    def _block_locked(self, ok, refused, timeout, reason) -> tuple[BlockResult, bool]:
        now = self.clock()
        st, rec_err, _done = self._load_or_recover()
        if rec_err and self.require_admin and not is_admin():
            return BlockResult(False, rec_err, [], refused), False
        # recuperação com limpeza pendente não impede bloquear: _apply limpa e recria o conjunto
        was_empty = not st["blocks"]
        new = [i for i in ok if i not in st["blocks"]]
        if len(st["blocks"]) + len(new) > MAX_BLOCKS:
            return BlockResult(False, f"limite de {MAX_BLOCKS} bloqueios simultâneos atingido "
                                      "(isolar a rede é mais adequado)", [], refused), False
        if self.backend == "pf" and not st["blocks"] and not self.dry:
            rc, out = self.runner.run(["pfctl", "-s", "info"])
            st["pf_was_enabled"] = rc == 0 and "Status: Enabled" in out
        previous = json.loads(json.dumps(st))
        for ip in ok:
            st["blocks"][ip] = {"since": st["blocks"].get(ip, {}).get("since", now),
                                "expires_at": now + timeout, "reason": reason[:200]}
        good, msg, done = self._apply(st)
        if not good:
            back, back_msg, back_done = self._apply(previous)
            done += back_done
            if back:
                self._save(previous)
                return BlockResult(False, msg, [], refused, done), False
            previous.update(pending=True,
                            last_error=f"{msg}; reversão também falhou: {back_msg}"[:500])
            self._save(previous)
            return BlockResult(False, msg + "; a reversão também falhou — estado marcado "
                                            "para reconciliação", [], refused, done), False
        self._save(st)
        return (BlockResult(True, f"{len(ok)} IP(s) bloqueado(s) por {timeout // 60} min: "
                                  + ", ".join(ok), ok, refused, done), was_empty)

    def unblock(self, ips=None) -> BlockResult:
        try:
            with self._lock.acquire():
                return self._unblock_locked(ips)
        except FirewallLockTimeout as e:
            return BlockResult(False, str(e))

    def _unblock_locked(self, ips) -> BlockResult:
        st, err = self._load_checked()
        if err:
            ok, msg, done = self._recover_corrupt(err)
            return BlockResult(ok, msg, [], {}, done)
        st = st if st is not None else _empty_state()
        if not st["blocks"] and not st["pending"]:
            return BlockResult(True, "nenhum bloqueio ativo")
        if self.require_admin and not is_admin():
            return BlockResult(False, "precisa de administrador/root para alterar o firewall")
        if not st["blocks"]:      # só a limpeza pendente restou: tenta concluir
            done, real = self._clear_own_rules(
                rules_count=None if st.get("rules_unknown") else st["rules"],
                pf_was_enabled=st["pf_was_enabled"])
            if real:
                msg = "limpeza de bloqueios continua falhando: " + "; ".join(
                    f"{' '.join(c)} -> {o or rc}" for c, rc, o in real)
                st.update(pending=True, last_error=msg)
                self._save(st)
                return BlockResult(False, msg, [], {}, done)
            st.update(pending=False, last_error="", rules=0, rules_unknown=False)
            self._save(st)
            return BlockResult(True, "limpeza pendente de bloqueios concluída", [], {}, done)
        previous = json.loads(json.dumps(st))
        targets = sorted(st["blocks"]) if ips is None else \
            [i for i in validate_ips(ips)[0] if i in st["blocks"]]
        for ip in targets:
            st["blocks"].pop(ip, None)
        good, msg, done = self._apply(st)
        if not good:
            back, back_msg, back_done = self._apply(previous)
            done += back_done
            if back:
                self._save(previous)
                return BlockResult(False, msg, [], {}, done)
            previous.update(pending=True,
                            last_error=f"{msg}; reversão também falhou: {back_msg}"[:500])
            self._save(previous)
            return BlockResult(False, msg + "; a reversão também falhou — estado marcado "
                                            "para reconciliação", [], {}, done)
        self._save(st)
        return BlockResult(True, f"{len(targets)} bloqueio(s) removido(s)", targets, {}, done)

    def expire(self) -> list[str]:
        """Remove os bloqueios vencidos. Chamado a cada ciclo do agente.

        Na primeira chamada do processo (subida), reconcilia estado × firewall antes:
        órfãs saem, vencidos expiram e ``pending`` é retentado mesmo sem o agente ter
        sobrevivido para chamar isto no prazo.
        """
        if not self._reconciled and not self.dry:
            report = self.reconcile()
            return list(report.get("expired", []))
        try:
            with self._lock.acquire():
                return self._expire_locked()
        except FirewallLockTimeout as e:
            self.last_error = str(e)
            return []

    def _expire_locked(self) -> list[str]:
        st, err = self._load_checked()
        if err:
            ok, msg, _done = self._recover_corrupt(err)
            self.last_error = "" if ok else msg
            return []
        st = st if st is not None else _empty_state()
        now = self.clock()
        gone = [ip for ip, b in st["blocks"].items() if now >= b["expires_at"]]
        if not gone and not st["pending"]:
            return []
        if self.require_admin and not is_admin():
            return []
        previous = json.loads(json.dumps(st))
        for ip in gone:
            st["blocks"].pop(ip, None)
        good, msg, _done = self._apply(st)
        if good:
            self._save(st)
            self.last_error = ""
            return gone
        previous.update(pending=True, last_error=msg)
        self._save(previous)      # vencidos continuam no estado: próximo ciclo tenta de novo
        self.last_error = msg
        return []

    # --- reconciliação na subida ---
    def _probe_own_rules(self) -> tuple[bool | None, list]:
        if self.backend == "nft":
            cmd = ["nft", "list", "table", "inet", NFT_TABLE]
            rc, _out = self.runner.run(cmd)
            return rc == 0, [cmd]
        if self.backend == "iptables":
            cmds = [["iptables", "-C", "INPUT", "-j", IPT_IN],
                    ["iptables", "-C", "OUTPUT", "-j", IPT_OUT]]
            found = False
            for cmd in cmds:
                rc, _out = self.runner.run(cmd)
                found = found or rc == 0
            return found, cmds
        if self.backend == "netsh":
            cmd = ["netsh", "advfirewall", "firewall", "show", "rule",
                   f"name={WIN_PREFIX}_OUT_0"]
            rc, _out = self.runner.run(cmd)
            return rc == 0, [cmd]
        return None, []               # pf: sem marca própria confiável para sondar

    def reconcile(self) -> dict:
        """Confere estado × firewall e corrige divergências. Seguro chamar a cada subida.

        Corrompido → quarentena + limpeza; vencidos/``pending`` → expira/retenta; estado com
        bloqueios mas sem regras (reboot) → reaplica; regras sem estado (órfãs) → remove e
        registra em log. Devolve ``{ok, action, message, commands, expired}``.
        """
        spawn = False
        try:
            with self._lock.acquire():
                report, spawn = self._reconcile_locked()
        except FirewallLockTimeout as e:
            report = {"ok": False, "action": "lock_timeout", "message": str(e),
                      "commands": [], "expired": []}
        self._reconciled = True
        self.last_reconcile = report
        if report["action"] not in ("none", "active", "active_unverified", "unverified"):
            log.warning("reconciliação de bloqueios de IP: %s — %s",
                        report["action"], report["message"])
        if spawn and self.spawn_failsafe:
            self._spawn_failsafe()
        return report

    def _reconcile_locked(self) -> tuple[dict, bool]:
        st, err = self._load_checked()
        if err:
            ok, msg, done = self._recover_corrupt(err)
            return ({"ok": ok, "action": "recovered_corrupt" if ok else "clear_failed",
                     "message": msg, "commands": done, "expired": []}, False)
        st = st if st is not None else _empty_state()
        now = self.clock()
        gone = [ip for ip, b in st["blocks"].items() if now >= b["expires_at"]]
        if gone or st["pending"]:
            if self.require_admin and not is_admin():
                return ({"ok": False, "action": "needs_admin",
                         "message": "bloqueios vencidos/pendentes, mas falta "
                                    "administrador/root", "commands": [], "expired": []},
                        bool(st["blocks"]))
            previous = json.loads(json.dumps(st))
            for ip in gone:
                st["blocks"].pop(ip, None)
            good, msg, done = self._apply(st)
            if good:
                self._save(st)
                return ({"ok": True,
                         "action": "expired_removed" if gone else "pending_retried",
                         "message": f"{len(gone)} bloqueio(s) vencido(s) removido(s)"
                                    if gone else "limpeza/aplicação pendente concluída",
                         "commands": done, "expired": gone}, bool(st["blocks"]))
            previous.update(pending=True, last_error=msg)
            self._save(previous)
            return ({"ok": False, "action": "apply_failed", "message": msg,
                     "commands": done, "expired": []}, bool(previous["blocks"]))
        if st["blocks"]:
            exists, cmds = self._probe_own_rules()
            if exists is False:
                if self.require_admin and not is_admin():
                    return ({"ok": False, "action": "needs_admin",
                             "message": "regras de bloqueio sumiram e falta "
                                        "administrador/root para reaplicar",
                             "commands": cmds, "expired": []}, True)
                good, msg, done = self._apply(st)
                if good:
                    self._save(st)
                    return ({"ok": True, "action": "rules_reapplied",
                             "message": "estado tinha bloqueios sem regras no firewall; "
                                        "reaplicados", "commands": cmds + done,
                             "expired": []}, True)
                st.update(pending=True, last_error=msg)
                self._save(st)
                return ({"ok": False, "action": "apply_failed", "message": msg,
                         "commands": cmds + done, "expired": []}, True)
            return ({"ok": True,
                     "action": "active" if exists else "active_unverified",
                     "message": "bloqueios ativos dentro do prazo", "commands": cmds,
                     "expired": []}, True)
        exists, cmds = self._probe_own_rules()
        if exists is None:
            return ({"ok": True, "action": "unverified",
                     "message": "sem bloqueios; órfãs não sondáveis neste backend",
                     "commands": cmds, "expired": []}, False)
        if not exists:
            return ({"ok": True, "action": "none",
                     "message": "estado e firewall de acordo", "commands": cmds,
                     "expired": []}, False)
        if self.require_admin and not is_admin():
            msg = "regras de bloqueio órfãs encontradas, mas falta administrador/root"
            st.update(pending=True, last_error=msg, rules_unknown=True)
            self._save(st)
            return ({"ok": False, "action": "orphan_found_no_admin", "message": msg,
                     "commands": cmds, "expired": []}, False)
        done, real = self._clear_own_rules(rules_count=st["rules"] or None,
                                           pf_was_enabled=st["pf_was_enabled"])
        cmds += done
        if real:
            msg = "falha ao remover regras de bloqueio órfãs: " + "; ".join(
                f"{' '.join(c)} -> {o or rc}" for c, rc, o in real)
            st.update(pending=True, last_error=msg, rules_unknown=True)
            self._save(st)
            return ({"ok": False, "action": "orphan_remove_failed", "message": msg,
                     "commands": cmds, "expired": []}, False)
        st.update(pending=False, last_error="", rules=0)
        self._save(st)
        return ({"ok": True, "action": "orphan_removed",
                 "message": "regras de bloqueio sem estado foram removidas",
                 "commands": cmds, "expired": []}, False)

    # --- failsafe: processo separado que expira mesmo se o agente morrer ---
    def _spawn_failsafe(self):
        pkg_root = str(Path(__file__).resolve().parent.parent)
        # Ambiente mínimo (igual ao failsafe do isolamento): LD_PRELOAD/PYTHON* de
        # quem chamou não podem sequestrar o processo que expira os bloqueios.
        keep = ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "ProgramData",
                "LANG", "LC_ALL", "TZ")
        env = {k: os.environ[k] for k in keep if k in os.environ}
        env["ORCS_HOME"] = str(self.dir)
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = 0x00000008 | 0x00000200  # DETACHED | NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        code = ("import sys; sys.path.insert(0, sys.argv[2]); "
                "from orcs.ipblock import failsafe_wait_and_expire; "
                "failsafe_wait_and_expire(sys.argv[1])")
        try:
            subprocess.Popen([sys.executable, "-I", "-c", code, str(self.dir), pkg_root],
                             cwd=pkg_root, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)
        except OSError:
            pass  # ainda restam expire() no agente e reconcile() na próxima subida


def read_status(state_dir, now: float | None = None) -> dict:
    """Leitura pura do estado (usada pelo painel: não mexe em nada, nem quarentena)."""
    now = time.time() if now is None else now
    st, err = load_block_state(Path(state_dir) / STATE)
    if err or st is None:
        return {"active": False, "blocked": []}
    out = [{"ip": ip, "remaining_s": max(0, int(b["expires_at"] - now)),
            "reason": b["reason"]} for ip, b in st["blocks"].items()]
    return {"active": bool(out), "blocked": sorted(out, key=lambda x: x["ip"])[:MAX_BLOCKS]}


def failsafe_wait_and_expire(state_dir, poll_s: float = 2.0, runner=None,
                             require_admin: bool = True,
                             pending_window_s: float = 24 * 3600.0) -> bool:
    """Roda em processo separado: expira os bloqueios no prazo mesmo sem o agente.

    Relê o estado a cada volta (bloqueio novo/estendido é enxergado), sai quando não há
    bloqueio nem limpeza pendente, e retenta ``pending`` com backoff. Sem isto, agente morto
    = regra de bloqueio eterna (no Windows, até entre reboots).
    """
    blk = IpBlocker(state_dir, runner=runner, require_admin=require_admin,
                    spawn_failsafe=False, check_system=False)
    blk._reconciled = True        # o failsafe expira; reconciliar órfãs é da subida do agente
    pending_since = None
    backoff = poll_s
    while True:
        st, err = blk._load_checked()
        if err:
            blk.expire()          # quarentena + limpeza das regras próprias
            st, err = blk._load_checked()
            if err or (st and (st["blocks"] or st["pending"])):
                pending_since = pending_since or time.time()
                if time.time() - pending_since >= pending_window_s:
                    return False
                time.sleep(backoff)
                backoff = min(60.0, backoff * 2)
                continue
            return True
        st = st if st is not None else _empty_state()
        if not st["blocks"] and not st["pending"]:
            return True
        now = blk.clock()
        expired = any(now >= b["expires_at"] for b in st["blocks"].values())
        if expired or st["pending"]:
            blk.expire()
            st2, _err = blk._load_checked()
            if st2 is not None and not st2["blocks"] and not st2["pending"]:
                return True
            pending_since = pending_since or time.time()
            if time.time() - pending_since >= pending_window_s:
                return False
            time.sleep(backoff)
            backoff = min(60.0, backoff * 2)
            continue
        pending_since = None
        backoff = poll_s
        remaining = min(b["expires_at"] for b in st["blocks"].values()) - now
        time.sleep(min(poll_s, max(0.05, remaining)))
