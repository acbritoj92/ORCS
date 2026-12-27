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
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path

from .isolation import (CommandRunner, DryRunner, _benign_restore_error, detect_platform, is_admin)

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


# ---------------------------------------------------------------- bloqueador
class IpBlocker:
    def __init__(self, state_dir, os_name=None, runner=None, backend=None, require_admin=True,
                 clock=time.time, check_system: bool = True):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.os = os_name or detect_platform()
        self.runner = runner or CommandRunner()
        self.dry = isinstance(self.runner, DryRunner)
        self.require_admin = require_admin and not self.dry
        self.clock = clock
        self.check_system = check_system
        self.backend = backend or self._pick_backend()
        self.state_file = self.dir / STATE

    def _pick_backend(self) -> str:
        import shutil
        if self.os == "linux":
            if self.dry or shutil.which("nft"):
                return "nft"
            return "iptables" if shutil.which("iptables") else "nft"
        return {"windows": "netsh", "macos": "pf"}.get(self.os, "nenhum")

    # --- estado ---
    def _load(self) -> dict:
        try:
            st = json.loads(self.state_file.read_text())
            if isinstance(st, dict) and isinstance(st.get("blocks"), dict):
                return st
        except (OSError, ValueError):
            pass
        return {"blocks": {}, "rules": 0, "pf_was_enabled": True}

    def _save(self, st: dict):
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=2))
        os.replace(tmp, self.state_file)

    def status(self) -> dict:
        return read_status(self.dir, self.clock())

    def blocked_ips(self) -> list[str]:
        return sorted(self._load()["blocks"])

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
            (self.dir / MAC_RULES).write_text(_mac_text(base, ips))
            return [["pfctl", "-E"], ["pfctl", "-f", str(self.dir / MAC_RULES)]]
        raise RuntimeError(f"bloqueio não suportado neste sistema ({self.os})")

    def _apply(self, st: dict) -> tuple[bool, str, list]:
        """Reaplica TODO o conjunto de bloqueios (limpa o que era nosso e recria)."""
        ips = sorted(st["blocks"])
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
        return True, "ok", done

    # --- API ---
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
        now = self.clock()
        st = self._load()
        new = [i for i in ok if i not in st["blocks"]]
        if len(st["blocks"]) + len(new) > MAX_BLOCKS:
            return BlockResult(False, f"limite de {MAX_BLOCKS} bloqueios simultâneos atingido "
                                      "(isolar a rede é mais adequado)", [], refused)
        if self.backend == "pf" and not st["blocks"] and not self.dry:
            rc, out = self.runner.run(["pfctl", "-s", "info"])
            st["pf_was_enabled"] = rc == 0 and "Status: Enabled" in out
        previous = json.loads(json.dumps(st))
        for ip in ok:
            st["blocks"][ip] = {"since": st["blocks"].get(ip, {}).get("since", now),
                                "expires_at": now + timeout, "reason": reason[:200]}
        good, msg, done = self._apply(st)
        if not good:
            self._apply(previous)               # volta ao conjunto que valia antes da tentativa
            self._save(previous)
            return BlockResult(False, msg, [], refused, done)
        self._save(st)
        return BlockResult(True, f"{len(ok)} IP(s) bloqueado(s) por {timeout // 60} min: " + ", ".join(ok),
                           ok, refused, done)

    def unblock(self, ips=None) -> BlockResult:
        st = self._load()
        if not st["blocks"]:
            return BlockResult(True, "nenhum bloqueio ativo")
        if self.require_admin and not is_admin():
            return BlockResult(False, "precisa de administrador/root para alterar o firewall")
        targets = sorted(st["blocks"]) if ips is None else [i for i in validate_ips(ips)[0] if i in st["blocks"]]
        for ip in targets:
            st["blocks"].pop(ip, None)
        good, msg, done = self._apply(st)
        if not good:
            return BlockResult(False, msg, [], {}, done)
        self._save(st)
        return BlockResult(True, f"{len(targets)} bloqueio(s) removido(s)", targets, {}, done)

    def expire(self) -> list[str]:
        """Remove os bloqueios vencidos. Chamado a cada ciclo do agente."""
        st = self._load()
        now = self.clock()
        gone = [ip for ip, b in st["blocks"].items() if now >= float(b.get("expires_at", 0))]
        if not gone:
            return []
        if self.require_admin and not is_admin():
            return []
        for ip in gone:
            st["blocks"].pop(ip, None)
        good, _msg, _done = self._apply(st)
        if good:
            self._save(st)
            return gone
        return []


def read_status(state_dir, now: float | None = None) -> dict:
    """Leitura pura do estado (usada pelo painel: não mexe em nada)."""
    now = time.time() if now is None else now
    try:
        st = json.loads((Path(state_dir) / STATE).read_text())
        blocks = st.get("blocks", {}) if isinstance(st, dict) else {}
    except (OSError, ValueError):
        blocks = {}
    out = []
    for ip, b in blocks.items() if isinstance(blocks, dict) else []:
        if not isinstance(b, dict):
            continue
        try:
            rem = max(0, int(float(b.get("expires_at", 0)) - now))
        except (TypeError, ValueError):
            rem = 0
        out.append({"ip": str(ip)[:64], "remaining_s": rem, "reason": str(b.get("reason", ""))[:200]})
    return {"active": bool(out), "blocked": sorted(out, key=lambda x: x["ip"])[:MAX_BLOCKS]}
