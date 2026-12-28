"""Conexões estranhas: regras que olham o que o processo FAZ na rede, não só o nome dele.

Cada regra é explicável (diz o porquê) e nenhuma é "prova" sozinha: quem decide se a rede é cortada
é a política de contenção (``containment``), que soma evidências. Aqui só se produzem achados.

Regras:
  shell_com_conexao        shell/nc/socat segurando uma conexão (sinal clássico de shell reverso)
  servico_oculto_escutando programa suspeito aceitando conexões de fora (shell "bind", backdoor)
  exe_apagado_com_rede     executável removido do disco e ainda falando na rede (malware sem arquivo)
  varredura_de_portas      uma máquina sondada em muitas portas
  varredura_de_hosts       muitas máquinas sondadas na mesma porta (movimento lateral)
  possivel_beacon          reconexões regulares para o mesmo IP público (comando e controle)

Limite honesto: tráfego cifrado indistinguível do normal (um C2 em HTTPS para um site comum, sem
periodicidade) não é visto por regra nenhuma daqui.

Nenhum achado daqui, sozinho, suspende processo nem isola a rede: gravidade 5 isolada bloqueia o
IP envolvido (resposta graduada) e alerta; suspensão e isolamento a partir de listener exigem
corroboração na política de contenção (``containment``). Quando o coletor conhece o
``create_time`` do processo, ele acompanha o achado para a contenção agrupar por
(pid, create_time) e não confundir PID reaproveitado.
"""
from __future__ import annotations

import ipaddress
import statistics
import time
from dataclasses import dataclass, field

from .collector import ProcInfo
from .rules import SUSPICIOUS_DIRS, Finding

SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash", "busybox",
          "nc", "ncat", "netcat", "socat", "cmd.exe"}
NETWORK_RULES = {"possivel_shell_reverso", "porta_suspeita", "lolbin_com_rede", "exec_em_pasta_suspeita",
                 "possivel_minerador", "shell_com_conexao", "servico_oculto_escutando",
                 "exe_apagado_com_rede", "varredura_de_portas", "varredura_de_hosts",
                 "possivel_beacon"}
SCAN_PORTS = 20
SCAN_HOSTS = 20
SCAN_PUBLIC_HOSTS = 40
COMMON_PORTS = {80, 443}


_LAN = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
    "fc00::/7", "fe80::/10")]


def ip_kind(ip: str) -> str:
    """loopback | lan | public | other | none.
    "lan" é só o que é de rede local de verdade (RFC 1918, link-local, CGNAT, ULA). Faixas de
    documentação/teste NÃO são LAN: o Python as chama de "privadas", mas ninguém as usa em casa."""
    if not ip:
        return "none"
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "other"
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if any(a in n for n in _LAN):
        return "lan"
    if a.is_unspecified or a.is_multicast or a.is_reserved:
        return "other"
    return "public"


def _base(name: str) -> str:
    return (name or "").lower().rsplit("/", 1)[-1]


def _remotes(p: ProcInfo, kinds=("lan", "public")) -> tuple:
    out = []
    for _st, _li, _lp, ri, _rp in p.conns:
        if ri and ip_kind(ri) in kinds and ri not in out:
            out.append(ri)
    return tuple(out[:10])


def _tag(f: Finding, p: ProcInfo) -> Finding:
    """Anexa a identidade forte (create_time) quando o coletor a conhece."""
    create_time = getattr(p, "create_time", None)
    if create_time is not None:
        f.create_time = create_time
    return f


def evaluate(p: ProcInfo) -> list[Finding]:
    out: list[Finding] = []
    conns = p.conns or []
    name = _base(p.name)
    exe = p.exe or ""
    shellish = name in SHELLS or _base(exe) in SHELLS
    established = [c for c in conns if c[0] == "ESTABLISHED" and c[3]]
    est_out = [c for c in established if ip_kind(c[3]) in ("lan", "public")]
    est_loop = [c for c in established if ip_kind(c[3]) == "loopback"]

    if shellish and est_out:
        c = est_out[0]
        out.append(Finding("shell_com_conexao", 5, p.pid, p.name,
                           f"{p.name} mantém conexão com {c[3]}:{c[4]} (shells não deveriam ter sockets)",
                           _remotes(p)))
    elif shellish and est_loop:
        c = est_loop[0]
        out.append(Finding("shell_com_conexao", 4, p.pid, p.name,
                           f"{p.name} mantém conexão local com porta {c[4]}"))

    deleted = exe.endswith(" (deleted)")
    listeners = [c for c in conns if c[0] == "LISTEN" and ip_kind(c[1]) != "loopback"]
    if listeners and (shellish or deleted or (exe and SUSPICIOUS_DIRS.search(exe))):
        ports = sorted({c[2] for c in listeners})[:5]
        out.append(Finding("servico_oculto_escutando", 5 if shellish else 4, p.pid, p.name,
                           f"{p.name} aceita conexões de fora nas portas {ports}"))
    if deleted and est_out:
        out.append(Finding("exe_apagado_com_rede", 4, p.pid, p.name,
                           f"o executável foi apagado do disco e o processo segue na rede ({exe[:80]})",
                           _remotes(p)))

    by_ip: dict[str, set] = {}
    by_port: dict[int, set] = {}
    for st, _li, _lp, ri, rp in conns:
        if not ri or st == "LISTEN" or ip_kind(ri) not in ("lan", "public"):
            continue
        by_ip.setdefault(ri, set()).add(rp)
        by_port.setdefault(rp, set()).add(ri)
    for ri, ports in by_ip.items():
        if len(ports) >= SCAN_PORTS:
            out.append(Finding("varredura_de_portas", 4, p.pid, p.name,
                               f"{len(ports)} portas diferentes de {ri} sondadas", (ri,)))
            break
    for rp, ips in by_port.items():
        lan = {i for i in ips if ip_kind(i) == "lan"}
        if len(lan) >= SCAN_HOSTS or (rp not in COMMON_PORTS and len(ips) >= SCAN_PUBLIC_HOSTS):
            out.append(Finding("varredura_de_hosts", 4, p.pid, p.name,
                               f"{len(ips)} máquinas sondadas na porta {rp}", tuple(sorted(ips))[:10]))
            break
    return [_tag(f, p) for f in out]


@dataclass
class _Track:
    present: bool = False
    starts: list = field(default_factory=list)
    last_seen: float = 0.0
    pid: int = 0


class BeaconTracker:
    """Acompanha, scan a scan, QUANDO cada (programa, IP público, porta) abre uma nova conexão.
    Intervalos quase iguais entre muitas aberturas = beacon. Conexão contínua não conta."""

    def __init__(self, quantum_s: float = 5.0, min_episodes: int = 5, max_keys: int = 5000,
                 keep_s: float = 7200.0):
        self.q, self.min_ep, self.max_keys, self.keep_s = quantum_s, min_episodes, max_keys, keep_s
        self.t: dict[tuple, _Track] = {}

    def update(self, procs, now: float | None = None) -> list[Finding]:
        now = time.time() if now is None else now
        live: dict[tuple, int] = {}
        for p in procs:
            for st, _li, _lp, ri, rp in p.conns or []:
                if ri and ip_kind(ri) == "public" and st in ("ESTABLISHED", "SYN_SENT", "TIME_WAIT",
                                                            "CLOSE_WAIT", "FIN_WAIT2"):
                    live[(_base(p.name), ri, rp)] = p.pid
        for key, pid in live.items():
            tr = self.t.setdefault(key, _Track())
            if not tr.present:
                tr.starts = (tr.starts + [now])[-12:]
            tr.present, tr.last_seen, tr.pid = True, now, pid
        for key, tr in list(self.t.items()):
            if key not in live:
                tr.present = False
                if now - tr.last_seen > self.keep_s:
                    del self.t[key]
        if len(self.t) > self.max_keys:                 # nunca cresce sem limite
            for key, _ in sorted(self.t.items(), key=lambda kv: kv[1].last_seen)[:len(self.t) - self.max_keys]:
                del self.t[key]
        return self._beacons()

    def _beacons(self) -> list[Finding]:
        out = []
        for (name, ri, rp), tr in self.t.items():
            if len(tr.starts) < self.min_ep:
                continue
            gaps = [b - a for a, b in zip(tr.starts, tr.starts[1:])]
            mean = statistics.fmean(gaps)
            if mean < 2 * self.q or mean > 3600:
                continue
            if statistics.pstdev(gaps) <= 0.25 * mean + self.q:
                out.append(Finding("possivel_beacon", 3, tr.pid, name,
                                   f"{len(tr.starts)} conexões a cada ~{mean:.0f}s para {ri}:{rp}", (ri,)))
        return out
