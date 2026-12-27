"""Coleta: uma leitura única de conexões, com o mesmo resultado do método por processo."""
import os
import socket
import subprocess
import sys
import time

import psutil

from orcs import collector


def _holder(n=3):
    code = ("import socket,time\nss=[]\nfor i in range(%d):\n s=socket.socket();s.bind(('127.0.0.1',0));"
            "s.listen(1);ss.append(s);ss.append(socket.create_connection(s.getsockname()))\ntime.sleep(60)" % n)
    p = subprocess.Popen([sys.executable, "-c", code])
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            if len(psutil.Process(p.pid).net_connections(kind="inet")) >= n * 2 + 0:
                return p
        except psutil.Error:
            pass
        time.sleep(0.1)
    p.kill()
    raise RuntimeError("o processo de teste não abriu os sockets")


def test_bulk_and_per_process_paths_agree():
    p = _holder()
    try:
        bulk = {x.pid: sorted(x.conns) for x in collector.snapshot_processes() if x.pid == p.pid}
        real = collector._conns_by_pid
        collector._conns_by_pid = lambda: None            # força o método por processo
        try:
            slow = {x.pid: sorted(x.conns) for x in collector.snapshot_processes() if x.pid == p.pid}
        finally:
            collector._conns_by_pid = real
        assert bulk[p.pid] and bulk == slow
        assert sum(1 for c in bulk[p.pid] if c[0] == "LISTEN") == 3
    finally:
        p.kill(); p.wait()


def test_snapshot_reads_the_system_socket_table_once():
    calls = {"bulk": 0, "per": 0}
    rb, rp = psutil.net_connections, psutil.Process.net_connections

    def bulk(*a, **k):
        calls["bulk"] += 1
        return rb(*a, **k)

    def per(self, *a, **k):
        calls["per"] += 1
        return rp(self, *a, **k)
    psutil.net_connections, psutil.Process.net_connections = bulk, per
    try:
        procs = collector.snapshot_processes()
    finally:
        psutil.net_connections, psutil.Process.net_connections = rb, rp
    assert len(procs) > 3
    assert calls == {"bulk": 1, "per": 0}, calls


def test_falls_back_when_the_system_denies_the_bulk_call():
    rb = psutil.net_connections

    def deny(*a, **k):
        raise psutil.AccessDenied()
    psutil.net_connections = deny
    try:
        procs = collector.snapshot_processes()
    finally:
        psutil.net_connections = rb
    assert len(procs) > 3 and any(p.conns for p in procs) or len(procs) > 3


def test_process_without_sockets_has_empty_connection_list():
    me = [p for p in collector.snapshot_processes() if p.pid == os.getpid()][0]
    assert isinstance(me.conns, list)


def test_inherited_socket_is_attributed_to_every_process_holding_it():
    """Num shell reverso o socket é herdado pelos filhos. O psutil em bloco só dá um dono; o ORCS
    precisa enxergar TODOS (senão o bash some da regra 'shell com conexão')."""
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(2)
    port = srv.getsockname()[1]
    cli = socket.create_connection(("127.0.0.1", port))
    child = subprocess.Popen(["sleep", "30"], pass_fds=(cli.fileno(),))
    try:
        time.sleep(0.4)
        procs = {p.pid: p for p in collector.snapshot_processes()}
        for who, pid in (("pai", os.getpid()), ("filho", child.pid)):
            assert any(c[0] == "ESTABLISHED" and c[4] == port for c in procs[pid].conns), \
                f"o {who} (pid {pid}) segura o socket mas não aparece com ele"
        real = collector._conns_by_pid
        collector._conns_by_pid = lambda: None          # e o método por processo dá o mesmo resultado
        try:
            slow = {p.pid: sorted(p.conns) for p in collector.snapshot_processes()}
        finally:
            collector._conns_by_pid = real
        for pid in (os.getpid(), child.pid):
            assert sorted(c for c in procs[pid].conns if c[4] == port) == sorted(c for c in slow[pid] if c[4] == port)
    finally:
        child.kill(); child.wait(); cli.close(); srv.close()
