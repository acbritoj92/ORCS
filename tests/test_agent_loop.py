"""Blindagem do loop do agente: uma etapa quebrada não mata o monitoramento.

Cada teste aqui falhava antes da correção (a exceção derrubava o ciclo/run,
ou o updater repetia a tentativa cara a cada ciclo).
"""
import time

import orcs.agent as agent_mod
from orcs.agent import Agent
from orcs.collector import ProcInfo
from orcs.store import Store


def proc(**kw):
    base = dict(pid=1, name="app", exe="/usr/bin/app", cmdline="app", username="u",
                cpu=1.0, mem_pct=0.5, n_conns=0, n_remote_ips=0, n_threads=4,
                remote_ports=[], age_s=5000.0)
    base.update(kw)
    return ProcInfo(**base)


def miner(pid=42):
    return proc(pid=pid, name="xmrig", cmdline="xmrig -o stratum+tcp://pool")


class FakeNotifier:
    def __init__(self):
        self.calls = []

    def notify(self, title, message, key=""):
        self.calls.append((title, message, key))
        return True


def make_agent(tmp_path):
    store = Store(tmp_path)
    notifier = FakeNotifier()
    ag = Agent(store=store, notifier=notifier)
    ag._stage_backoff_base_s = 0.0      # nos testes, sem esperar o backoff
    return ag, store, notifier


def patch_collector(fn):
    orig = agent_mod.collector.snapshot_processes
    agent_mod.collector.snapshot_processes = fn
    return orig


def restore_collector(orig):
    agent_mod.collector.snapshot_processes = orig


def alerts_by_rule(store, rule):
    return [a for a in store.recent_alerts(100) if a[3] == rule]


def test_coleta_falhando_nao_derruba_scan_alerta_e_recupera(tmp_path):
    ag, store, notifier = make_agent(tmp_path)

    def boom():
        raise RuntimeError("collector quebrou")

    orig = patch_collector(boom)
    try:
        for _ in range(5):                       # falha repetida: não levanta
            assert ag.scan_once() == []
        assert ag._stage_failures["coleta"] == 5
        falhando = alerts_by_rule(store, "etapa_falhando")
        assert len(falhando) == 1                # alerta uma vez por sequência, sem spam
        assert falhando[0][4] == 4               # severidade
        assert "coleta" in falhando[0][6]
        assert any("coleta" in msg for _t, msg, _k in notifier.calls)

        agent_mod.collector.snapshot_processes = lambda: []   # recuperou
        assert ag.scan_once() == []
        assert ag._stage_failures.get("coleta", 0) == 0       # contador zerado
        assert len(alerts_by_rule(store, "etapa_recuperada")) == 1
    finally:
        restore_collector(orig)


def test_backoff_pula_etapa_que_falha_repetido(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    ag._stage_backoff_base_s = 60.0
    calls = []

    def boom():
        calls.append(1)
        raise RuntimeError("collector quebrou")

    orig = patch_collector(boom)
    try:
        ag.scan_once()       # 1ª falha: tenta de novo no ciclo seguinte
        ag.scan_once()       # 2ª falha: entra em backoff
        ag.scan_once()       # em backoff: nem tenta (não repete o custo)
        assert len(calls) == 2
        assert ag._stage_failures["coleta"] == 2
    finally:
        restore_collector(orig)


def test_ia_falhando_nao_impede_regras(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    orig = patch_collector(lambda: [miner()])

    def boom(_x):
        raise RuntimeError("sklearn incompatível")

    ag.det.score = boom
    try:
        alerts = ag.scan_once()
        assert any(a["regra"] == "possivel_minerador" for a in alerts)
        assert ag._stage_failures["ia"] == 1
    finally:
        restore_collector(orig)


def test_um_processo_quebrando_nao_impede_os_outros(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    orig = patch_collector(lambda: [proc(pid=7, name="quebrado"), miner()])
    orig_rules = agent_mod.rules.evaluate

    def flaky(p):
        if p.name == "quebrado":
            raise ValueError("cmdline estranha")
        return orig_rules(p)

    agent_mod.rules.evaluate = flaky
    try:
        alerts = ag.scan_once()
        assert any(a["regra"] == "possivel_minerador" for a in alerts)
        assert ag._stage_failures["regras"] == 1
    finally:
        agent_mod.rules.evaluate = orig_rules
        restore_collector(orig)


def test_beacon_e_contencao_falhando_nao_perdem_alertas(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    orig = patch_collector(lambda: [miner()])

    def boom_update(_procs):
        raise RuntimeError("beacon quebrou")

    def boom_observe(_findings):
        raise RuntimeError("contenção quebrou")

    ag.beacons.update = boom_update
    ag.containment.observe = boom_observe
    try:
        alerts = ag.scan_once()
        assert any(a["regra"] == "possivel_minerador" for a in alerts)
        assert ag._stage_failures["beacon"] == 1
        assert ag._stage_failures["contencao"] == 1
        # Ciclo seguinte sem achado novo: sucesso vazio da contenção não zera
        # o contador (senão contenção quebrada, que só decide de vez em
        # quando, nunca acumularia falhas até o alerta).
        ag.containment.observe = lambda _findings: None
        ag.beacons.update = lambda _procs: []
        ag.scan_once()
        assert ag._stage_failures["contencao"] == 1
    finally:
        restore_collector(orig)


def test_ransomware_falhando_nao_derruba_ciclo(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)

    class BoomRansom:
        def poll(self):
            raise RuntimeError("scan de arquivos quebrou")

    ag.ransom = BoomRansom()
    assert ag.ransom_poll_once() is None
    assert ag._stage_failures["ransomware"] == 1


def test_housekeeping_etapa_falhando_nao_impede_as_outras(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    ag._last_prune = time.time()
    called = []

    class BoomBlocker:
        def expire(self):
            raise RuntimeError("firewall quebrou")

    class FakeIsolator:
        def restore_if_expired(self):
            called.append("restore")
            return False

    ag.blocker = BoomBlocker()
    ag.isolator = FakeIsolator()
    ag.maybe_update = lambda: called.append("update")
    ag.housekeeping()                            # não levanta
    assert called == ["restore", "update"]       # expiração falhou, o resto rodou
    assert ag._stage_failures["expirar_bloqueios"] == 1


def test_updater_falha_avanca_relogio_e_nao_repete_a_cada_ciclo(tmp_path):
    ag, store, _notifier = make_agent(tmp_path)
    store.add_alert("regra", "x", 5, 1, "evil", "d", 0.0, [])
    ag.last_update = time.time() - 7200
    calls = []
    orig = agent_mod.try_update

    def boom(_store, _det):
        calls.append(1)
        raise RuntimeError("treino quebrou")

    agent_mod.try_update = boom
    try:
        assert ag.maybe_update() is None         # falha não levanta
        assert ag.last_update > time.time() - 60  # relógio avançou mesmo em falha
        assert ag.maybe_update() is None         # ciclo seguinte: não repete o treino caro
        assert len(calls) == 1
        assert ag._stage_failures["updater"] == 1

        class Res:
            reason = "ok"

        agent_mod.try_update = lambda _s, _d: Res()
        ag.last_update = time.time() - 7200
        assert ag.maybe_update() is not None     # recuperou
        assert ag._stage_failures.get("updater", 0) == 0
    finally:
        agent_mod.try_update = orig


def test_run_sobrevive_a_ciclo_quebrado(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    cycles = []

    def boom_scan():
        raise RuntimeError("scan quebrou")

    ag.scan_once = boom_scan
    ag.ransom_poll_once = lambda: None
    ag.housekeeping = lambda: cycles.append(1)
    orig_sleep = agent_mod.time.sleep
    sleeps = []

    def stop_after_two(_s):
        sleeps.append(1)
        if len(sleeps) >= 2:
            raise KeyboardInterrupt

    agent_mod.time.sleep = stop_after_two
    try:
        try:
            ag.run(interval=0.01)
            raise AssertionError("KeyboardInterrupt tinha que propagar")
        except KeyboardInterrupt:
            pass
    finally:
        agent_mod.time.sleep = orig_sleep
    assert len(cycles) == 2                      # monitorou 2 ciclos apesar do scan quebrado


def test_keyboardinterrupt_e_systemexit_nao_sao_mascarados(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)
    ag.ransom_poll_once = lambda: None
    ag.housekeeping = lambda: None
    for exc in (KeyboardInterrupt, SystemExit):
        def raiser(exc=exc):
            raise exc

        ag.scan_once = raiser
        try:
            ag.run(interval=0.01)
            raise AssertionError(f"{exc.__name__} tinha que propagar")
        except exc:
            pass


def test_aprendizado_falhando_ainda_entra_no_monitoramento(tmp_path):
    ag, _store, _notifier = make_agent(tmp_path)

    def boom_learn():
        raise RuntimeError("learn quebrou")

    def boom_update(_store, _det):
        raise RuntimeError("treino inicial quebrou")

    scanned = []

    def scan_then_stop():
        scanned.append(1)
        raise KeyboardInterrupt

    ag.learn_once = boom_learn
    ag.scan_once = scan_then_stop
    orig = agent_mod.try_update
    agent_mod.try_update = boom_update
    try:
        try:
            ag.run(interval=0.01, learn_minutes=0.001)
            raise AssertionError("KeyboardInterrupt tinha que propagar")
        except KeyboardInterrupt:
            pass
    finally:
        agent_mod.try_update = orig
    assert scanned == [1]                        # saiu do learn e foi monitorar
