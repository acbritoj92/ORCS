"""Cenário REAL de isolamento de rede. Deve rodar dentro de `unshare --net` (namespace de rede
descartável): as regras de firewall são aplicadas lá dentro e somem quando o processo termina,
então a rede de verdade da máquina nunca é tocada.

Dentro do namespace criamos dois IPs locais (10.99.0.1 e 10.99.0.2) com um servidor TCP em cada.
Isso permite testar de ponta a ponta: conecta -> isola -> bloqueia -> restaura -> conecta.
"""
import fcntl
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from orcs import isolation as iso  # noqa: E402

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if not cond else ""),
          flush=True)


# ------------------------------------------------------------------ preparo da rede de teste
def _ioctl_if(req, name, flags=None, addr=None, mask=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if flags is not None:
        cur = struct.unpack("16sH14s", fcntl.ioctl(s, 0x8913, struct.pack("16sH14s", name, 0, b"")))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14s", name, cur | flags, b""))
    if addr:
        fcntl.ioctl(s, 0x8916, struct.pack("16sH2s4s8s", name, socket.AF_INET, b"\0\0",
                                           socket.inet_aton(addr), b""))
        fcntl.ioctl(s, 0x891C, struct.pack("16sH2s4s8s", name, socket.AF_INET, b"\0\0",
                                           socket.inet_aton(mask), b""))


_ioctl_if(None, b"lo", flags=1)
_ioctl_if(None, b"lo:0", addr="10.99.0.1", mask="255.255.255.255")
_ioctl_if(None, b"lo:1", addr="10.99.0.2", mask="255.255.255.255")


def serve(ip):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, 0))
    s.listen(32)

    def loop():
        while True:
            try:
                c, _ = s.accept()
                c.close()
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


PORT = {ip: serve(ip) for ip in ("10.99.0.1", "10.99.0.2", "127.0.0.1")}


def reach(ip):
    try:
        socket.create_connection((ip, PORT[ip]), timeout=1.2).close()
        return True
    except OSError:
        return False


def sh(*c):
    r = subprocess.run(c, capture_output=True, text=True, timeout=20)
    return r.returncode, r.stdout + r.stderr


def rules_left(backend):
    if backend == "nft":
        return "orcs_isolation" in sh("nft", "list", "tables")[1]
    return "ORCS" in sh("iptables", "-S")[1]


# ------------------------------------------------------------------ cenários
def scenario_backend(backend):
    p = f"[{backend}] "
    st = Path(tempfile.mkdtemp())
    i = iso.NetworkIsolator(st, backend=backend, spawn_failsafe=False)

    check(p + "antes: alcança 10.99.0.1 e 10.99.0.2", reach("10.99.0.1") and reach("10.99.0.2"))
    r = i.isolate(timeout_s=600, reason="teste")
    check(p + "isolate() ok", r.ok, r.message)
    check(p + "bloqueia IP não liberado (10.99.0.1)", not reach("10.99.0.1"))
    check(p + "bloqueia IP não liberado (10.99.0.2)", not reach("10.99.0.2"))
    check(p + "loopback 127.0.0.1 continua funcionando", reach("127.0.0.1"))
    s = i.status()
    check(p + "status ativo com tempo restante", s["active"] and 0 < s["remaining_s"] <= 600, s)
    r2 = i.isolate()
    check(p + "segundo isolate() é recusado", (not r2.ok) and "já está" in r2.message, r2.message)

    r = i.restore()
    check(p + "restore() ok", r.ok, r.message)
    check(p + "depois: alcança de novo", reach("10.99.0.1") and reach("10.99.0.2"))
    check(p + "nenhuma regra do ORCS sobrou", not rules_left(backend), sh("nft", "list", "ruleset")[1][:200])
    check(p + "restore() repetido é inofensivo", i.restore().ok)

    # lista de liberados
    r = i.isolate(allow=["10.99.0.1"], timeout_s=600)
    check(p + "isolate(allow) ok", r.ok, r.message)
    check(p + "IP liberado continua acessível", reach("10.99.0.1"))
    check(p + "IP não liberado continua bloqueado", not reach("10.99.0.2"))
    i.restore()
    check(p + "restore após allow", reach("10.99.0.2") and not rules_left(backend))

    # expiração verificada pelo loop do agente
    iso.MIN_TIMEOUT_S = 1
    j = iso.NetworkIsolator(Path(tempfile.mkdtemp()), backend=backend, spawn_failsafe=False)
    j.isolate(timeout_s=1)
    check(p + "isolou (prazo curto)", not reach("10.99.0.2"))
    time.sleep(1.4)
    check(p + "restore_if_expired() devolve a rede", j.restore_if_expired() and reach("10.99.0.2"))
    iso.MIN_TIMEOUT_S = 30


def scenario_rollback_on_failure():
    class Failing(iso.CommandRunner):
        def run(self, cmd):
            if "drop" in cmd and "output" in cmd:
                return 1, "falha simulada no meio da aplicação"
            return super().run(cmd)

    st = Path(tempfile.mkdtemp())
    i = iso.NetworkIsolator(st, backend="nft", runner=Failing(), spawn_failsafe=False)
    r = i.isolate(timeout_s=600)
    check("[falha] isolate() reporta falha", (not r.ok) and "desfeito" in r.message, r.message)
    check("[falha] nada ficou pela metade (tabela removida)", not rules_left("nft"))
    check("[falha] rede intacta", reach("10.99.0.1") and reach("10.99.0.2"))
    check("[falha] estado não ficou 'ativo'", not i.is_active())


def scenario_failsafe_process():
    """Se o agente morrer, um processo separado restaura a rede no prazo."""
    iso.MIN_TIMEOUT_S = 2
    st = Path(tempfile.mkdtemp())
    i = iso.NetworkIsolator(st, backend="nft", spawn_failsafe=True)
    r = i.isolate(timeout_s=2, reason="failsafe")
    check("[failsafe] isolou", r.ok and not reach("10.99.0.1"), r.message)
    deadline = time.time() + 15          # ninguém chama restore(): quem restaura é o failsafe
    while time.time() < deadline and not reach("10.99.0.1"):
        time.sleep(0.5)
    check("[failsafe] processo separado restaurou a rede sozinho", reach("10.99.0.1"))
    check("[failsafe] regras removidas e estado inativo", not rules_left("nft") and not i.is_active())
    iso.MIN_TIMEOUT_S = 30


def scenario_cross_tool_safety():
    """O ORCS não pode apagar regras que já existiam no firewall do usuário."""
    sh("nft", "add", "table", "inet", "regras_do_usuario")
    sh("nft", "add", "chain", "inet", "regras_do_usuario", "input",
       "{ type filter hook input priority 0 ; policy accept ; }")
    sh("nft", "add", "rule", "inet", "regras_do_usuario", "input", "tcp", "dport", "9999", "accept")
    i = iso.NetworkIsolator(Path(tempfile.mkdtemp()), backend="nft", spawn_failsafe=False)
    i.isolate(timeout_s=600)
    i.restore()
    out = sh("nft", "list", "table", "inet", "regras_do_usuario")[1]
    check("[convivência] regras do usuário preservadas após isolar+restaurar", "dport 9999" in out, out)


def scenario_iptables_preserves_user_rules():
    sh("iptables", "-A", "INPUT", "-p", "tcp", "--dport", "9998", "-j", "ACCEPT")
    i = iso.NetworkIsolator(Path(tempfile.mkdtemp()), backend="iptables", spawn_failsafe=False)
    i.isolate(timeout_s=600)
    i.restore()
    out = sh("iptables", "-S", "INPUT")[1]
    check("[convivência] iptables: regra do usuário preservada", "--dport 9998" in out, out)


if __name__ == "__main__":
    which = sh("which", "nft")[0] == 0, sh("which", "iptables")[0] == 0
    if which[0]:
        scenario_backend("nft")
        scenario_rollback_on_failure()
        scenario_failsafe_process()
        scenario_cross_tool_safety()
    if which[1]:
        scenario_backend("iptables")
        scenario_iptables_preserves_user_rules()
    n_fail = sum(1 for _, ok in results if not ok)
    print(f"RESUMO {len(results) - n_fail}/{len(results)}", flush=True)
    sys.exit(1 if n_fail else 0)
