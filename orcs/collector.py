"""Coleta de sinais do sistema (processos e rede) com psutil."""
from __future__ import annotations

import os
import sys
import time
from dataclasses import dataclass, field, asdict

import psutil


# Teto da linha de comando guardada em memória. 500 escondia padrão no fim da
# linha (pool do minerador, payload codificado); 4000 com head+tail preserva o
# começo (programa/flags) e o fim (destino/payload). Privacidade: a cmdline vive
# só no snapshot em memória — o que persiste é o ``detail`` das regras, já
# redigido e truncado em 120 chars (ver rules.redact_secrets).
CMDLINE_MAX = 4000


def truncate_cmdline(cmd: str, limit: int = CMDLINE_MAX) -> str:
    """Corta mantendo cabeça e cauda: padrão escondido atrás de enchimento no
    meio continua visível nas duas pontas que as regras olham."""
    if len(cmd) <= limit:
        return cmd
    marker = " …[truncado]… "
    head = (limit - len(marker)) * 3 // 4
    tail = limit - len(marker) - head
    return cmd[:head] + marker + cmd[-tail:]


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
    ppid: int | None = None        # pai do processo (identidade/contexto; ver identity.py)
    # O SO negou parte da inspeção (exe/cmdline/usuário vieram None do psutil).
    # É sinal para agregar/contar, NÃO alerta por processo: processo de sistema
    # de outro usuário é comum e alertar cada um seria ruído. Processo cuja
    # inspeção falha por inteiro (exceção) continua fora do snapshot — incluí-lo
    # com tudo zerado poluiria a IA e mudaria a contagem; o parcial, esse sim,
    # entra sinalizado em vez de fingir que é um processo vazio comum.
    access_denied: bool = False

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


# Cache dos sockets abertos por processo (revisão 27/12, item 13): readlink em
# TODOS os fds de TODOS os pids a cada ciclo era o custo dominante da coleta.
# O mtime de /proc/<pid>/fd NÃO muda quando um fd abre/fecha (verificado no
# kernel), então a validação é: identidade (pid, starttime de /proc/<pid>/stat)
# + conjunto de números de fd (scandir, sem readlink) inalterado. Se os dois
# batem, os links socket:[...] guardados são reusados. Janela residual: um fd
# fechado e reaberto como OUTRO socket com o mesmo número, entre dois ciclos e
# sem mudar o conjunto, só é percebido no refresh forçado (60s) — e só afeta a
# atribuição COMPARTILHADA (outros donos do socket); o dono que o psutil
# reporta é sempre fresco, a cada ciclo, sem cache.
FD_CACHE_REFRESH_S = 60.0
FD_CACHE_MAX_PIDS = 8192
# pid -> (starttime, frozenset(nomes de fd), tuple(links socket), monotonic)
_FD_CACHE: dict = {}
LAST_FD_STATS = {"pids": 0, "cached_pids": 0, "scanned_pids": 0, "readlinks": 0}


def _proc_starttime(proc_root: str, pid: int):
    """Campo 22 de /proc/<pid>/stat (início do processo): distingue PID
    reaproveitado. None se ilegível (aí não cacheia: varre sempre)."""
    try:
        with open(f"{proc_root}/{pid}/stat", "rb") as f:
            raw = f.read()
        return raw.rsplit(b")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _socket_links_of(proc_root: str, pid: int, stats: dict, now: float) -> tuple:
    """Links ``socket:[...]`` abertos pelo pid, com cache validado (ver acima)."""
    fd_dir = f"{proc_root}/{pid}/fd"
    try:
        with os.scandir(fd_dir) as it:
            names = [e.name for e in it]
    except OSError:
        _FD_CACHE.pop(pid, None)
        return ()
    start = _proc_starttime(proc_root, pid)
    name_set = frozenset(names)
    if start is not None:
        hit = _FD_CACHE.get(pid)
        if (hit is not None and hit[0] == start and hit[1] == name_set
                and now - hit[3] < FD_CACHE_REFRESH_S):
            stats["cached_pids"] += 1
            return hit[2]
    stats["scanned_pids"] += 1
    links = []
    for name in names:
        try:
            link = os.readlink(f"{fd_dir}/{name}")
        except OSError:
            continue
        stats["readlinks"] += 1
        if link.startswith("socket:["):
            links.append(link)
    links = tuple(links)
    if start is not None:
        if len(_FD_CACHE) >= FD_CACHE_MAX_PIDS:
            _FD_CACHE.clear()       # teto duro: recomeça em vez de crescer sem limite
        _FD_CACHE[pid] = (start, name_set, links, now)
    return links


def _add_shared_sockets(by_pid: dict, allc, proc_root: str = "/proc",
                        now: float | None = None) -> None:
    """O psutil atribui cada socket a UM só processo. Mas um socket herdado é de todos que o seguram
    (num shell reverso, bash e os filhos dele): o dono que importa pode ser qualquer um. Aqui o
    socket passa a constar para TODOS os processos que o têm aberto (Linux, lendo /proc/*/fd,
    com o cache de _socket_links_of para não reler todos os fds a cada ciclo)."""
    now = time.monotonic() if now is None else now
    wanted: dict = {}
    for c in allc:
        if c.pid is None or c.fd is None or c.fd < 0:
            continue
        try:
            link = os.readlink(f"{proc_root}/{c.pid}/fd/{c.fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            wanted[link] = c
    if not wanted:
        return
    try:
        pids = [int(n) for n in os.listdir(proc_root) if n.isdigit()]
    except OSError:
        return
    stats = {"pids": len(pids), "cached_pids": 0, "scanned_pids": 0, "readlinks": 0}
    live = set(pids)
    for pid in pids:
        for link in _socket_links_of(proc_root, pid, stats, now):
            c = wanted.get(link)
            if c is not None and c.pid != pid:
                lst = by_pid.setdefault(pid, [])
                if not any(x is c for x in lst):
                    lst.append(c)
    for pid in list(_FD_CACHE):     # processo morto não fica no cache
        if pid not in live:
            del _FD_CACHE[pid]
    LAST_FD_STATS.update(stats)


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


def _proc_from_info(i: dict, conns, now: float) -> ProcInfo:
    """Monta o ProcInfo a partir do dict do psutil. Separado para ser testável
    sem processo real. ``None`` num atributo = o psutil negou acesso àquele
    atributo (ad_value); vazio (``""``/``[]``) é processo sem exe/cmdline mesmo
    (ex.: thread de kernel) — só o primeiro marca ``access_denied``."""
    remotes = {c.raddr.ip for c in conns if c.raddr}
    detail = [(str(c.status), c.laddr.ip if c.laddr else "", c.laddr.port if c.laddr else 0,
               c.raddr.ip if c.raddr else "", c.raddr.port if c.raddr else 0)
              for c in conns[:300]]
    rports = sorted({c.raddr.port for c in conns if c.raddr})
    return ProcInfo(
        pid=i["pid"],
        name=i["name"] or "",
        exe=i["exe"] or "",
        cmdline=truncate_cmdline(" ".join(i["cmdline"] or [])),
        username=i["username"] or "",
        cpu=float(i["cpu_percent"] or 0.0),
        mem_pct=float(i["memory_percent"] or 0.0),
        n_conns=len(conns),
        n_remote_ips=len(remotes),
        n_threads=int(i["num_threads"] or 0),
        remote_ports=rports[:100],
        age_s=max(0.0, now - (i["create_time"] or now)),
        create_time=i["create_time"],
        conns=detail,
        ppid=i.get("ppid"),
        access_denied=any(i.get(k) is None for k in ("exe", "cmdline", "username")),
    )


def snapshot_processes() -> list[ProcInfo]:
    """Tira uma foto dos processos. Ignora os que somem; os parcialmente
    negados entram com ``access_denied=True`` (ver ProcInfo)."""
    now = time.time()
    out: list[ProcInfo] = []
    by_pid = _conns_by_pid()
    attrs = ["pid", "name", "exe", "cmdline", "username", "cpu_percent",
             "memory_percent", "num_threads", "create_time", "ppid"]
    for p in psutil.process_iter(attrs):
        try:
            out.append(_proc_from_info(p.info, _conns_of(p, by_pid), now))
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
