"""Coleta de sinais do sistema (processos e rede) com psutil."""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field, asdict

import psutil


@dataclass
class ProcInfo:
    pid: int
    name: str
    exe: str
    cmdline: str
    username: str
    cpu: float
    mem_pct: float
    n_conns: int
    n_remote_ips: int
    n_threads: int
    remote_ports: list = field(default_factory=list)
    age_s: float = 0.0
    create_time: float | None = None
    # (status, ip local, porta local, ip remoto, porta remota) de cada conexão inet
    conns: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _conns_by_pid() -> dict | None:
    """Todas as conexões do sistema em UMA leitura, agrupadas por pid.
    Chamar net_connections() por processo relê as tabelas de sockets do sistema a cada chamada
    (custo ~ processos x sockets). Devolve None se o sistema negar (ex.: macOS sem root): aí o
    chamador volta ao método por processo."""
    try:
        allc = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError, NotImplementedError):
        return None
    out: dict = {}
    for c in allc:
        if c.pid is not None:
            out.setdefault(c.pid, []).append(c)
    if sys.platform.startswith("linux"):
        _add_shared_sockets(out, allc)
    return out


def _add_shared_sockets(by_pid: dict, allc) -> None:
    """O psutil atribui cada socket a UM só processo. Mas um socket herdado é de todos que o seguram
    (num shell reverso, bash e os filhos dele): o dono que importa pode ser qualquer um. Aqui o
    socket passa a constar para TODOS os processos que o têm aberto (Linux, lendo /proc/*/fd)."""
    wanted: dict = {}
    for c in allc:
        if c.pid is None or c.fd is None or c.fd < 0:
            continue
        try:
            link = os.readlink(f"/proc/{c.pid}/fd/{c.fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            wanted[link] = c
    if not wanted:
        return
    try:
        pids = [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return
    for pid in pids:
        try:
            fds = os.scandir(f"/proc/{pid}/fd")
        except OSError:
            continue
        with fds:
            for e in fds:
                try:
                    link = os.readlink(e.path)
                except OSError:
                    continue
                c = wanted.get(link)
                if c is not None and c.pid != pid:
                    lst = by_pid.setdefault(pid, [])
                    if not any(x is c for x in lst):
                        lst.append(c)


def _conns_of(p, by_pid):
    if by_pid is not None:
        return by_pid.get(p.pid, [])
    try:
        return p.net_connections(kind="inet")
    except (psutil.AccessDenied, psutil.NoSuchProcess, AttributeError):
        try:
            return p.connections(kind="inet")
        except Exception:
            return []


def snapshot_processes() -> list[ProcInfo]:
    """Tira uma foto dos processos. Ignora os que somem ou negam acesso."""
    now = time.time()
    out: list[ProcInfo] = []
    by_pid = _conns_by_pid()
    attrs = ["pid", "name", "exe", "cmdline", "username", "cpu_percent",
             "memory_percent", "num_threads", "create_time"]
    for p in psutil.process_iter(attrs):
        try:
            i = p.info
            conns = _conns_of(p, by_pid)
            remotes = {c.raddr.ip for c in conns if c.raddr}
            detail = [(str(c.status), c.laddr.ip if c.laddr else "", c.laddr.port if c.laddr else 0,
                       c.raddr.ip if c.raddr else "", c.raddr.port if c.raddr else 0)
                      for c in conns[:300]]
            rports = sorted({c.raddr.port for c in conns if c.raddr})
            out.append(ProcInfo(
                pid=i["pid"],
                name=i["name"] or "",
                exe=i["exe"] or "",
                cmdline=" ".join(i["cmdline"] or [])[:500],
                username=i["username"] or "",
                cpu=float(i["cpu_percent"] or 0.0),
                mem_pct=float(i["memory_percent"] or 0.0),
                n_conns=len(conns),
                n_remote_ips=len(remotes),
                n_threads=int(i["num_threads"] or 0),
                remote_ports=rports[:20],
                age_s=max(0.0, now - (i["create_time"] or now)),
                create_time=i["create_time"],
                conns=detail,
            ))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return out


def snapshot_system() -> dict:
    """Métricas globais do sistema usadas como contexto."""
    net = psutil.net_io_counters()
    return {
        "cpu": psutil.cpu_percent(interval=None),
        "mem": psutil.virtual_memory().percent,
        "net_sent": net.bytes_sent,
        "net_recv": net.bytes_recv,
        "n_procs": len(psutil.pids()),
    }
