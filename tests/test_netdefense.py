"""Defesa de rede: regras de conexões estranhas, política de contenção e integração no agente.
A parte real (isolamento de verdade) roda em namespace de rede descartável: netdefense_scenario.py."""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

from orcs import collector, ipblock, isolation, netrules
from orcs.agent import Agent
from orcs.collector import ProcInfo
from orcs.containment import Containment
from orcs.rules import Finding
from orcs.service import ServiceSpec
from orcs.store import Store

ROOT = Path(__file__).resolve().parent.parent


def proc(name="app", pid=10, exe=None, conns=(), **kw):
    base = dict(pid=pid, name=name, exe=exe if exe is not None else f"/usr/bin/{name}", cmdline=name,
                username="u", cpu=1.0, mem_pct=0.5, n_conns=len(conns),
                n_remote_ips=len({c[3] for c in conns if c[3]}), n_threads=2, remote_ports=[], age_s=999.0,
                conns=[tuple(c) for c in conns])
    base.update(kw)
    return ProcInfo(**base)


def est(ip, port=5555):
    return ("ESTABLISHED", "10.0.0.2", 40000, ip, port)


def rules_of(p):
    return {f.rule: f for f in netrules.evaluate(p)}


# ---------------------------------------------------------------- classificação de IPs
def test_ip_kind():
    k = netrules.ip_kind
    assert k("127.0.0.1") == k("::1") == k("::ffff:127.0.0.1") == "loopback"
    assert k("10.1.2.3") == k("192.168.0.9") == k("172.16.5.5") == k("169.254.1.1") == k("fe80::1") == "lan"
    assert k("8.8.8.8") == k("2606:4700::1111") == k("::ffff:8.8.8.8") == "public"
    assert k("") == "none" and k("não é ip") == "other"


# ---------------------------------------------------------------- regras
def test_shell_holding_a_socket_is_critical_and_remote_is_recorded():
    for name in ("bash", "sh", "nc", "socat", "Dash"):
        f = rules_of(proc(name, conns=[est("203.0.113.9", 4444)]))["shell_com_conexao"]
        assert f.severity == 5 and f.remotes == ("203.0.113.9",), name
    assert rules_of(proc("bash", conns=[est("10.99.0.1")]))["shell_com_conexao"].severity == 5   # LAN também


def test_shell_with_only_local_socket_is_less_severe():
    assert rules_of(proc("bash", conns=[est("127.0.0.1", 9000)]))["shell_com_conexao"].severity == 4


def test_normal_programs_are_not_flagged():
    assert rules_of(proc("bash")) == {}                                        # shell sem rede
    assert rules_of(proc("python3", conns=[est("203.0.113.9", 443)])) == {}    # script comum com rede
    assert rules_of(proc("firefox", conns=[est(f"203.0.113.{i}", 443) for i in range(1, 120)])) == {}
    assert rules_of(proc("nginx", conns=[("LISTEN", "0.0.0.0", 80, "", 0)])) == {}
    assert rules_of(proc("sshd", conns=[("LISTEN", "0.0.0.0", 22, "", 0), est("203.0.113.9", 51000)])) == {}


def test_listener_rules():
    f = rules_of(proc("nc", conns=[("LISTEN", "0.0.0.0", 7000, "", 0)]))
    assert f["servico_oculto_escutando"].severity == 5            # nc -l: shell "bind"
    f = rules_of(proc("udhcp", exe="/tmp/x/udhcp", conns=[("LISTEN", "::", 8081, "", 0)]))
    assert f["servico_oculto_escutando"].severity == 4            # programa de /tmp aceitando conexões
    f = rules_of(proc("x", exe="/tmp/x (deleted)", conns=[("LISTEN", "0.0.0.0", 8081, "", 0)]))
    assert "servico_oculto_escutando" in f
    assert rules_of(proc("nc", conns=[("LISTEN", "127.0.0.1", 7000, "", 0)])) == {}   # só local: ok


def test_deleted_executable_on_network():
    f = rules_of(proc("kworker", exe="/dev/shm/.x (deleted)", conns=[est("203.0.113.9", 443)]))
    assert f["exe_apagado_com_rede"].severity == 4 and f["exe_apagado_com_rede"].remotes == ("203.0.113.9",)
    assert "exe_apagado_com_rede" not in rules_of(proc("x", exe="/usr/bin/x (deleted)"))   # sem rede: nada


def test_port_scan_and_host_scan():
    ports = [("SYN_SENT", "10.0.0.2", 40000 + i, "10.0.0.50", 1000 + i) for i in range(25)]
    assert rules_of(proc("tool", conns=ports))["varredura_de_portas"].severity == 4
    hosts = [("SYN_SENT", "10.0.0.2", 40000 + i, f"10.0.0.{i + 10}", 445) for i in range(25)]
    assert rules_of(proc("tool", conns=hosts))["varredura_de_hosts"].severity == 4
    pub = [("SYN_SENT", "10.0.0.2", 40000 + i, f"203.0.{i // 200}.{i % 200 + 1}", 23) for i in range(45)]
    assert "varredura_de_hosts" in rules_of(proc("tool", conns=pub))
    few = [("SYN_SENT", "10.0.0.2", 40000 + i, "10.0.0.50", 1000 + i) for i in range(5)]
    assert rules_of(proc("tool", conns=few)) == {}


# ---------------------------------------------------------------- beacon
def beacon_run(gaps, quantum=5.0, lan=False, continuous=False):
    tr = netrules.BeaconTracker(quantum_s=quantum)
    ip = "10.0.0.9" if lan else "203.0.113.7"
    t, found = 1000.0, []
    seq = [0.0] + list(gaps)
    for g in seq:
        t += g
        p = proc("updater", pid=77, conns=[est(ip, 443)])
        found = tr.update([p], now=t)
        if not continuous:
            tr.update([proc("updater", pid=77)], now=t + quantum)        # a conexão cai antes do próximo ciclo
    return found, tr


def test_regular_reconnections_are_a_beacon():
    found, _ = beacon_run([60.0] * 7)
    assert found and found[0].rule == "possivel_beacon" and found[0].severity == 3
    assert found[0].remotes == ("203.0.113.7",)
    found, _ = beacon_run([58, 63, 61, 57, 64, 60, 62])          # jitter pequeno ainda conta
    assert found


def test_irregular_continuous_lan_and_few_are_not_beacons():
    assert not beacon_run([5, 200, 30, 900, 12, 400, 60])[0]
    assert not beacon_run([60.0] * 7, continuous=True)[0]
    assert not beacon_run([60.0] * 7, lan=True)[0]
    assert not beacon_run([60.0] * 2)[0]


def test_beacon_tracker_memory_is_bounded():
    tr = netrules.BeaconTracker(max_keys=50)
    for i in range(500):
        tr.update([proc("x", pid=i, conns=[est(f"203.0.{i // 250}.{i % 250 + 1}", 443)])], now=1000.0 + i)
    assert len(tr.t) <= 50


# ---------------------------------------------------------------- política
class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def F(rule, sev, pid=10, name="x", remotes=()):
    return Finding(rule, sev, pid, name, "d", tuple(remotes))


def test_thresholds_by_mode():
    cases = {  # (achados) -> (balanced isola?, max isola?)
        "um crítico": ([F("shell_com_conexao", 5)], True, True),
        "um grave": ([F("exe_apagado_com_rede", 4)], False, True),
        "grave + médio": ([F("exe_apagado_com_rede", 4), F("porta_suspeita", 3)], True, True),
        "dois médios": ([F("porta_suspeita", 3), F("exec_em_pasta_suspeita", 3)], False, True),
        "um médio": ([F("porta_suspeita", 3)], False, False),
        "três médios": ([F("porta_suspeita", 3), F("exec_em_pasta_suspeita", 3),
                         F("lolbin_com_rede", 3)], True, True),
        "mesma regra repetida": ([F("porta_suspeita", 3)] * 5, False, False),
        "regra que não é de rede": ([F("comando_ofuscado", 4)], False, True),   # conta como evidência
        "regra desconhecida": ([F("qualquer_coisa", 5)], False, False),
    }
    for label, (fs, bal, mx) in cases.items():
        for mode, want in (("balanced", bal), ("max", mx), ("off", False)):
            d = Containment(mode, clock=Clock()).observe(fs)
            assert bool(d and d.isolate) == want, (label, mode, d)


def test_same_rule_repeated_over_time_never_accumulates():
    clk = Clock()
    for mode in ("balanced", "max"):
        c = Containment(mode, clock=clk, response="isolate")
        for _ in range(20):
            clk.t += 1
            assert c.observe([F("porta_suspeita", 3)]) is None, mode


def test_evidence_must_be_about_the_same_target_and_recent():
    clk = Clock()
    c = Containment("balanced", clock=clk, response="isolate")
    assert c.observe([F("exe_apagado_com_rede", 4, pid=1)]) is None
    assert c.observe([F("porta_suspeita", 3, pid=2)]) is None          # outro processo, outro alvo
    clk.t += 10
    d = c.observe([F("porta_suspeita", 3, pid=3, remotes=("203.0.113.9",)),
                   F("lolbin_com_rede", 3, pid=4, remotes=("203.0.113.9",))])
    assert d is None                                                    # 60 pontos no IP: não basta no balanced
    d = c.observe([F("exe_apagado_com_rede", 4, pid=5, remotes=("203.0.113.9",))])
    assert d and d.isolate and "203.0.113.9" in d.remotes               # agora o IP soma 4+3+3
    assert d.suspend == []          # grupo por IP nunca suspende quem só entrou pelo IP
    c2 = Containment("balanced", clock=clk, window_s=60, response="isolate")
    c2.observe([F("exe_apagado_com_rede", 4, pid=1)])
    clk.t += 61
    assert c2.observe([F("porta_suspeita", 3, pid=1)]) is None          # a primeira prova venceu


def test_same_evidence_never_decides_twice():
    c = Containment("balanced", clock=Clock())
    assert c.observe([F("shell_com_conexao", 5)]).isolate
    assert c.observe([]) is None


def test_hourly_cap_blocks_isolation_and_expires():
    clk = Clock()
    c = Containment("balanced", clock=clk, max_per_hour=2, response="isolate")
    for _ in range(2):
        assert c.observe([F("shell_com_conexao", 5)]).isolate
        c.record_isolation()
    d = c.observe([F("shell_com_conexao", 5)])
    assert d and not d.isolate and "limite" in d.blocked_by
    clk.t += 3601
    assert c.observe([F("shell_com_conexao", 5)]).isolate


def test_suspend_list_by_mode():
    # suspensão exige corroboração: segunda regra distinta sobre o mesmo processo
    fs = [F("shell_com_conexao", 5, pid=7, name="bash"), F("exe_apagado_com_rede", 4, pid=7, name="bash")]
    assert Containment("balanced", clock=Clock()).observe(fs).suspend == [(7, "bash")]
    # sev5 isolado e, no max, sev4 isolado: decidem a rede, mas não suspendem ninguém
    assert Containment("balanced", clock=Clock()).observe(
        [F("shell_com_conexao", 5, pid=7, name="bash")]).suspend == []
    d = Containment("max", clock=Clock()).observe([F("exe_apagado_com_rede", 4, pid=8, name="k")])
    assert d.suspend == []
    d = Containment("max", clock=Clock()).observe([F("exe_apagado_com_rede", 4, pid=8, name="k"),
                                                  F("porta_suspeita", 3, pid=8, name="k")])
    assert d.suspend == [(8, "k")]                                     # no max, 4 corroborado suspende
    d = Containment("balanced", clock=Clock()).observe([F("exe_apagado_com_rede", 4, pid=8, name="k"),
                                                       F("porta_suspeita", 3, pid=8, name="k")])
    assert d.isolate and d.suspend == []                               # no balanced só 5 é suspenso


def test_invalid_response_is_rejected():
    try:
        Containment("balanced", response="x")
    except ValueError:
        return
    raise AssertionError("aceitou resposta inválida")


def test_invalid_mode_is_rejected():
    try:
        Containment("paranoico", response="isolate")
    except ValueError:
        return
    raise AssertionError("aceitou modo inválido")


# ---------------------------------------------------------------- resposta graduada (política)
def test_graduated_blocks_ips_first_and_escalates_when_evidence_is_strong():
    # um achado crítico com IP conhecido: só bloqueia (100 pontos < 150)
    c = Containment("balanced", clock=Clock())
    d = c.observe([F("shell_com_conexao", 5, pid=7, name="bash", remotes=("203.0.113.9",))])
    assert d.action == "block" and d.remotes == ("203.0.113.9",) and not d.isolate
    # crítico + grave sobre o mesmo alvo (160): isola tudo
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=7, remotes=("203.0.113.9",)),
        F("exe_apagado_com_rede", 4, pid=7, remotes=("203.0.113.9",))])
    assert d.action == "isolate" and d.score >= 150


def test_graduated_without_ip_isolates_and_block_only_does_not():
    # evidência corroborada sem IP para bloquear: a graduada isola, a "block" só alerta
    f = [F("servico_oculto_escutando", 5, pid=3, name="nc"), F("comando_ofuscado", 4, pid=3, name="nc")]
    assert Containment("balanced", clock=Clock()).observe(f).action == "isolate"
    assert Containment("balanced", clock=Clock(), response="block").observe(f).action == "alert"
    # listener isolado (um nc -l de teste) nunca pula para isolamento total: só alerta
    f = [F("servico_oculto_escutando", 5, pid=3, name="nc")]
    for resp in ("graduated", "isolate", "block"):
        d = Containment("balanced", clock=Clock(), response=resp).observe(f)
        assert d.action == "alert" and d.suspend == [], resp


def test_graduated_escalates_when_attacker_persists_or_pivots():
    clk = Clock()
    c = Containment("balanced", clock=clk)
    d = c.observe([F("shell_com_conexao", 5, pid=7, name="bash", remotes=("203.0.113.9",))])
    assert d.action == "block"
    c.record_block(d.remotes, {7})
    clk.t += 30
    # mesmo processo, outro IP (trocou de infraestrutura): escala
    d = c.observe([F("shell_com_conexao", 5, pid=7, name="bash", remotes=("198.51.100.4",))])
    assert d.action == "isolate"
    # outro processo falando com o IP já bloqueado: escala
    c2 = Containment("balanced", clock=clk)
    c2.record_block(("203.0.113.9",))
    assert c2.observe([F("shell_com_conexao", 5, pid=8, remotes=("203.0.113.9",))]).action == "isolate"
    # a memória vence: depois de 10 min volta a só bloquear
    c3 = Containment("balanced", clock=clk)
    c3.record_block(("203.0.113.9",), {8})
    clk.t += 601
    assert c3.observe([F("shell_com_conexao", 5, pid=8, remotes=("203.0.113.9",))]).action == "block"


def test_graduated_many_distinct_ips_escalates():
    c = Containment("balanced", clock=Clock())
    c.record_block(("203.0.113.1", "203.0.113.2", "203.0.113.3"))
    assert c.observe([F("shell_com_conexao", 5, pid=9, remotes=("203.0.113.4",))]).action == "isolate"


def test_hourly_cap_degrades_to_block_not_to_nothing():
    c = Containment("balanced", clock=Clock(), max_per_hour=1)
    c.record_isolation()
    d = c.observe([F("shell_com_conexao", 5, pid=7, remotes=("203.0.113.9",)),
                   F("exe_apagado_com_rede", 4, pid=7, remotes=("203.0.113.9",))])
    assert d.action == "block" and "limite" in d.blocked_by
    # corroborado e sem IP: o limite rebaixa o isolamento para alerta (listener isolado
    # nem chegaria a isolar — é só alerta desde o início, sem passar pelo limite)
    d = c.observe([F("servico_oculto_escutando", 5, pid=8), F("comando_ofuscado", 4, pid=8)])
    assert d.action == "alert" and "limite" in d.blocked_by


# ---------------------------------------------------------------- bloqueio de IPs (comandos e regras)
def blocker(tmp_path, backend="nft", os_name="linux", **kw):
    dr = isolation.DryRunner()
    return ipblock.IpBlocker(tmp_path, runner=dr, os_name=os_name, backend=backend, check_system=False,
                             **kw), dr


def cmds(dr):
    return ["  ".join(c) for c in dr.commands]


def test_block_generates_own_structures_for_every_backend(tmp_path):
    for backend, osn, needle in (("nft", "linux", "orcs_ipblock"), ("iptables", "linux", "ORCS_BLK"),
                                 ("netsh", "windows", "ORCS_BLOCK"), ("pf", "macos", "pfctl")):
        b, dr = blocker(tmp_path / backend, backend, osn)
        r = b.block(["203.0.113.9", "2001:db8::9"], 600, "teste")
        assert r.ok and r.blocked == ["203.0.113.9", "2001:db8::9"], (backend, r.message)
        text = "\n".join(cmds(dr))
        assert needle in text and "203.0.113.9" in text.replace("\n", " ") or backend == "pf", backend
        if backend != "pf":
            assert "2001:db8::9" in text, backend


def test_block_never_touches_unrelated_firewall_rules(tmp_path):
    for backend, osn in (("nft", "linux"), ("iptables", "linux"), ("netsh", "windows")):
        b, dr = blocker(tmp_path / backend, backend, osn)
        b.block(["203.0.113.9"])
        b.unblock()
        for c in dr.commands:
            joined = " ".join(c)
            assert not any(w in joined for w in ("flush", "-F INPUT", "-F OUTPUT", "reset", "import",
                                                 "delete table inet filter")), joined


def test_block_refuses_dangerous_targets(tmp_path):
    b, dr = blocker(tmp_path)
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "ff02::1",
                "::ffff:127.0.0.1", "10.0.0.0/8", "não é ip", "203.0.113.0/24", ""):
        r = b.block([bad])
        assert not r.ok and r.blocked == [], bad
    assert dr.commands == []
    r = b.block(["203.0.113.9", "198.51.100.1"], protect=["198.51.100.0/24"])
    assert r.ok and r.blocked == ["203.0.113.9"] and "198.51.100.1" in r.refused


def test_block_refuses_own_and_critical_addresses(tmp_path):
    orig = (ipblock.local_addresses, ipblock.critical_addresses)
    try:
        ipblock.local_addresses = lambda: {"192.0.2.55"}
        ipblock.critical_addresses = lambda: {"192.0.2.1"}
        dr = isolation.DryRunner()
        b = ipblock.IpBlocker(tmp_path, runner=dr, os_name="linux", backend="nft")   # check_system ligado
        r = b.block(["192.0.2.55", "192.0.2.1"])
        assert not r.ok and dr.commands == []
        assert "deste computador" in r.refused["192.0.2.55"] and "protegido" in r.refused["192.0.2.1"]
        assert b.block(["203.0.113.9"]).ok
    finally:
        ipblock.local_addresses, ipblock.critical_addresses = orig


def test_block_has_expiry_and_can_be_extended_and_partially_removed(tmp_path):
    clk = Clock()
    b, dr = blocker(tmp_path, clock=clk)
    assert b.block(["203.0.113.1", "203.0.113.2"], 100).ok
    clk.t += 60
    assert b.block(["203.0.113.1"], 100).ok                      # estende só o primeiro
    clk.t += 50                                                  # o segundo venceu, o primeiro não
    assert b.expire() == ["203.0.113.2"] and b.blocked_ips() == ["203.0.113.1"]
    assert b.unblock(["203.0.113.1"]).ok and b.blocked_ips() == []
    assert b.expire() == []
    assert b.block(["203.0.113.5"], 1).ok                         # prazo mínimo 30 s
    assert 25 <= b.status()["blocked"][0]["remaining_s"] <= 30


def test_unblock_removes_only_the_requested_ips(tmp_path):
    b, _ = blocker(tmp_path)
    b.block(["203.0.113.1", "203.0.113.2", "203.0.113.3"])
    assert b.unblock(["203.0.113.2"]).blocked == ["203.0.113.2"]
    assert b.blocked_ips() == ["203.0.113.1", "203.0.113.3"]
    assert b.unblock(["198.51.100.99"]).blocked == []              # IP que não estava bloqueado
    assert b.blocked_ips() == ["203.0.113.1", "203.0.113.3"]


def test_block_failure_is_rolled_back_to_previous_set(tmp_path):
    class Fail(isolation.DryRunner):
        def __init__(self):
            super().__init__(); self.fail = False

        def run(self, cmd):
            super().run(cmd)
            return (1, "falha simulada") if self.fail and "203.0.113.2" in cmd else (0, "")
    fr = Fail()
    b = ipblock.IpBlocker(tmp_path, runner=fr, os_name="linux", backend="nft", check_system=False)
    assert b.block(["203.0.113.1"]).ok
    fr.fail = True
    r = b.block(["203.0.113.2"])
    assert not r.ok and "desfeito" in r.message
    assert b.blocked_ips() == ["203.0.113.1"], "o estado salvo tem de refletir só o que vale"
    # e o FIREWALL também voltou ao conjunto anterior (o 203.0.113.1 foi recriado depois da falha)
    after_failure = fr.commands[[i for i, c in enumerate(fr.commands) if "203.0.113.2" in c][0]:]
    assert any("203.0.113.1" in c and "add" in c for c in after_failure), after_failure


def test_block_limit_and_admin_requirement(tmp_path):
    b, _ = blocker(tmp_path)
    ips = [f"203.0.{i // 250}.{i % 250 + 1}" for i in range(ipblock.MAX_BLOCKS)]
    assert b.block(ips).ok
    r = b.block(["198.51.100.9"])
    assert not r.ok and "limite" in r.message
    if os.name == "posix" and os.geteuid() != 0:
        real = ipblock.IpBlocker(tmp_path / "x", os_name="linux", backend="nft", check_system=False)
        assert "administrador" in real.block(["203.0.113.9"]).message


def test_blocks_survive_a_restart_and_status_is_read_only(tmp_path):
    b, _ = blocker(tmp_path)
    b.block(["203.0.113.9"], 600, "shell reverso")
    st = ipblock.read_status(tmp_path)
    assert st["active"] and st["blocked"][0]["ip"] == "203.0.113.9" and st["blocked"][0]["reason"] == "shell reverso"
    assert ipblock.read_status(tmp_path / "nada") == {"active": False, "blocked": []}
    (tmp_path / "ipblock.json").write_text("{lixo")
    assert ipblock.read_status(tmp_path) == {"active": False, "blocked": []}


def test_cli_block_dry_run_and_refusals(tmp_path):
    env = dict(os.environ, ORCS_HOME=str(tmp_path))
    r = subprocess.run([sys.executable, "-m", "orcs", "block", "203.0.113.9", "--dry-run"], cwd=ROOT,
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "orcs_ipblock" in r.stdout and "nada foi alterado" in r.stdout
    assert not (tmp_path / "ipblock.json").exists()
    r = subprocess.run([sys.executable, "-m", "orcs", "block", "127.0.0.1"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode != 0 and "FALHOU" in r.stdout
    r = subprocess.run([sys.executable, "-m", "orcs", "blocks"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0 and "nenhum IP bloqueado" in r.stdout


def test_dashboard_shows_blocked_ips(tmp_path):
    from orcs.dashboard import Panel
    home = tmp_path / "home"; home.mkdir()
    b, _ = blocker(home)
    b.block(["203.0.113.9"], 600)
    net = next(c for c in Panel(home, root=tmp_path).state()["checks"] if c["key"] == "network")
    assert net["level"] == "warn" and "203.0.113.9" in net["text"]


# ---------------------------------------------------------------- integração no agente
def make_agent(tmp_path, procs, monkeypatch_sessions=(), **kw):
    store = Store(tmp_path)
    dr = isolation.DryRunner()
    iso = isolation.NetworkIsolator(tmp_path / "iso", runner=dr, os_name="linux", backend="nft")
    bdr = isolation.DryRunner()
    blk = ipblock.IpBlocker(tmp_path / "blk", runner=bdr, os_name="linux", backend="nft",
                            check_system=False)
    ag = Agent(store=store, isolator=iso, blocker=blk,
               containment=Containment(kw.pop("mode", "balanced"), clock=Clock(),
                                       response=kw.get("net_response", "isolate")), **kw)
    ag.block_commands = bdr.commands
    collector.snapshot_processes = lambda: procs
    isolation.detect_remote_sessions = lambda: list(monkeypatch_sessions)
    return ag, store, dr


_ORIG = (collector.snapshot_processes, isolation.detect_remote_sessions)


def _restore_collector():
    collector.snapshot_processes, isolation.detect_remote_sessions = _ORIG


def test_agent_isolates_on_reverse_shell_and_keeps_unrelated_ssh_session(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                   monkeypatch_sessions=["198.51.100.7", "203.0.113.9"], auto_isolate=True)
        alerts = ag.scan_once()
        assert any(a["regra"] == "shell_com_conexao" and a["fonte"] == "rede" for a in alerts)
        assert ag.isolator.is_active()
        cmds = "\n".join(" ".join(c) for c in dr.commands)
        assert "198.51.100.7" in cmds, "a sessão SSH sem relação deveria continuar liberada"
        assert "203.0.113.9" not in cmds, "o IP do invasor nunca pode ficar liberado"
        assert any(a[2] == "isolate(rede)" for a in store.recent_actions(10))
    finally:
        _restore_collector()


def test_agent_only_recommends_without_auto_isolate(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])])
        ag.scan_once()
        assert not ag.isolator.is_active() and dr.commands == []
        rows = store.db.execute("SELECT rule FROM alerts WHERE source='contencao'").fetchall()
        assert ("isolamento_recomendado",) in rows
    finally:
        _restore_collector()


def test_agent_weak_signal_alone_does_not_isolate_even_in_max(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("curl", pid=9, conns=[est("203.0.113.9", 4444)], remote_ports=[4444])],
                                   mode="max", auto_isolate=True)
        ag.scan_once()
        assert not ag.isolator.is_active()
    finally:
        _restore_collector()


def test_agent_respects_allowlist_and_cap(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                   auto_isolate=True)
        store.allow("bash")
        ag.scan_once()
        assert not ag.isolator.is_active()
        # limite por hora
        ag2, store2, dr2 = make_agent(tmp_path / "b", [proc("bash", pid=501, conns=[est("203.0.113.9", 4444)])],
                                      auto_isolate=True)
        ag2.containment.isolations = [ag2.containment.clock()] * 3
        ag2.scan_once()
        assert not ag2.isolator.is_active()
        rows = store2.db.execute("SELECT rule FROM alerts WHERE source='contencao'").fetchall()
        assert ("isolamento_bloqueado_por_limite",) in rows
    finally:
        _restore_collector()


def test_agent_graduated_blocks_only_the_attacker_ip(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                   monkeypatch_sessions=["198.51.100.7"], auto_isolate=True,
                                   net_response="graduated")
        ag.scan_once()
        assert not ag.isolator.is_active() and dr.commands == [], "a rede inteira não deveria ser cortada"
        text = "\n".join(" ".join(c) for c in ag.block_commands)
        assert "orcs_ipblock" in text and "203.0.113.9" in text and "198.51.100.7" not in text
        assert ag.blocker.blocked_ips() == ["203.0.113.9"]
        assert any(a[2] == "block(rede)" for a in store.recent_actions(10))
    finally:
        _restore_collector()


def test_agent_escalates_to_full_isolation_when_attacker_persists(tmp_path):
    try:
        procs = [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])]
        ag, store, dr = make_agent(tmp_path, procs, auto_isolate=True, net_response="graduated")
        ag.scan_once()
        assert not ag.isolator.is_active()
        procs.append(proc("sh", pid=501, conns=[est("203.0.113.9", 4445)]))    # outro processo, mesmo IP
        ag.scan_once()
        assert ag.isolator.is_active(), "insistência no mesmo IP deveria escalar para isolamento total"
    finally:
        _restore_collector()


def test_agent_falls_back_to_isolation_when_ip_cannot_be_blocked(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                   auto_isolate=True, net_response="graduated",
                                   isolate_allow=["203.0.113.9"])      # o dono protegeu esse IP
        ag.scan_once()
        assert ag.blocker.blocked_ips() == [] and ag.isolator.is_active()
        ag2, store2, dr2 = make_agent(tmp_path / "b", [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                      auto_isolate=True, net_response="block", isolate_allow=["203.0.113.9"])
        ag2.scan_once()
        assert not ag2.isolator.is_active()
        assert ("bloqueio_falhou",) in store2.db.execute("SELECT rule FROM alerts WHERE source='contencao'").fetchall()
    finally:
        _restore_collector()


def test_agent_without_auto_isolate_recommends_blocking_the_ip(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])],
                                   net_response="graduated")
        ag.scan_once()
        row = store.db.execute("SELECT detail FROM alerts WHERE rule='isolamento_recomendado'").fetchone()
        assert row and "bloquear 203.0.113.9" in row[0]
        assert ag.block_commands == [] and dr.commands == []
    finally:
        _restore_collector()


def test_agent_cycle_returns_expired_blocks_and_run_calls_it(tmp_path):
    import orcs.agent as agent_mod
    try:
        clk = Clock()
        ag, store, dr = make_agent(tmp_path, [], auto_isolate=True)
        ag.blocker = ipblock.IpBlocker(tmp_path / "blk2", runner=isolation.DryRunner(), os_name="linux",
                                       backend="nft", check_system=False, clock=clk)
        ag.blocker.block(["203.0.113.9"], 60)
        clk.t += 61
        ag.housekeeping()
        assert ag.blocker.blocked_ips() == []
        calls = []
        ag.housekeeping = lambda: calls.append(1)
        real_sleep = agent_mod.time.sleep
        def stop(_s):
            raise KeyboardInterrupt
        agent_mod.time.sleep = stop
        try:
            ag.run(interval=0.01)
        except KeyboardInterrupt:
            pass
        finally:
            agent_mod.time.sleep = real_sleep
        assert calls == [1], "o loop do agente precisa chamar housekeeping() a cada ciclo"
    finally:
        _restore_collector()


def test_agent_does_not_alert_twice_for_same_finding(tmp_path):
    try:
        ag, store, dr = make_agent(tmp_path, [proc("bash", pid=500, conns=[est("203.0.113.9", 4444)])])
        assert len(ag.scan_once()) >= 1
        assert [a for a in ag.scan_once() if a["regra"] == "shell_com_conexao"] == []
    finally:
        _restore_collector()


# ---------------------------------------------------------------- sockets de verdade
def test_real_collector_sees_a_real_established_connection(tmp_path):
    if not shutil.which("bash"):
        raise unittest.SkipTest("sem bash")
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0)); srv.listen(4)
    port = srv.getsockname()[1]
    child = subprocess.Popen(["bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port}; sleep 20; true"])
    try:
        found = None
        deadline = time.time() + 5
        while time.time() < deadline and not found:
            for p in collector.snapshot_processes():
                if p.pid == child.pid and any(c[0] == "ESTABLISHED" and c[4] == port for c in p.conns):
                    found = p
            time.sleep(0.2)
        assert found, "o coletor não viu a conexão real do bash"
        assert rules_of(found)["shell_com_conexao"].severity == 4     # conexão local
    finally:
        child.kill(); child.wait(); srv.close()


# ---------------------------------------------------------------- serviço e CLI
def test_service_spec_net_defense_is_validated():
    spec = ServiceSpec("/opt/s", "/var/lib/s", "python", auto_isolate=True, net_defense="max",
                       isolate_allow=["10.0.0.1", "192.168.0.0/24"])
    spec.validate()
    a = spec.agent_args()
    assert a[a.index("--net-defense") + 1] == "max" and "--isolate-allow" in a
    for bad in (dict(net_defense="paranoico"), dict(isolate_allow=["não é ip"]),
                dict(isolate_allow=["10.0.0.1\nExecStartPre=/bin/x"])):
        try:
            ServiceSpec("/opt/s", "/var/lib/s", "python", auto_isolate=True, **bad).validate()
        except ValueError:
            continue
        raise AssertionError(bad)


def test_cli_exposes_net_defense():
    r = subprocess.run([sys.executable, "-m", "orcs", "run", "--help"], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.returncode == 0 and "--net-defense" in r.stdout and "--isolate-allow" in r.stdout


# ---------------------------------------------------------------- isolamento de verdade (netns)
def _netns_run(backend):
    if os.environ.get("ORCS_SKIP_NETNS"):
        raise unittest.SkipTest("desligado por ORCS_SKIP_NETNS (mutação rápida)")
    if not shutil.which("unshare") or not shutil.which(backend):
        raise unittest.SkipTest(f"faltam unshare e {backend}")
    if subprocess.run(["unshare", "--net", "true"], capture_output=True).returncode != 0:
        raise unittest.SkipTest("sem permissão para criar namespace de rede")
    p = subprocess.run(["unshare", "--net", sys.executable, str(ROOT / "tests" / "netdefense_scenario.py")],
                       capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, ORCS_TEST_BACKEND=backend))
    assert p.returncode == 0, p.stdout[-3500:] + p.stderr[-2000:]


def test_real_netns_defense_with_nft():
    _netns_run("nft")


def test_real_netns_defense_with_iptables():
    _netns_run("iptables")
