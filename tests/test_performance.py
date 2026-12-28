"""Performance (revisão 27/12, itens 13-14): métricas por etapa, polling
aliviado sem perder detecção e SQLite WAL/lote.

Cobre: duração por etapa exposta em cycle_metrics/heartbeat/doctor; cache de
fds do coletor (validação por identidade+conjunto, refresh, PID reusado);
cache de pontuação da IA (novo/alterado pontua na hora, volátil reusa com
teto); floresta sem paralelismo em matriz pequena; cache de listagem e
backoff adaptativo do ransomware (canário nunca espaça); WAL + busy_timeout
+ índices + inserção em lote + leitura sem criar sidecars.
"""
import json
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import numpy as np

import orcs.agent as agent_mod
import orcs.ransom as ransom_mod
from orcs import collector, doctor
from orcs.agent import Agent
from orcs.collector import ProcInfo
from orcs.detector import Detector
from orcs.ransom import RansomwareMonitor
from orcs.store import Store, readonly_uri

LOREM = "Relatório mensal de vendas. Cliente pagou a fatura. " * 25


def proc(**kw):
    base = dict(pid=1, name="app", exe="/usr/bin/app", cmdline="app", username="u",
                cpu=1.0, mem_pct=0.5, n_conns=0, n_remote_ips=0, n_threads=4,
                remote_ports=[], age_s=5000.0, create_time=1000.0)
    base.update(kw)
    return ProcInfo(**base)


class FakeClock:
    def __init__(self, t=10_000.0):
        self.t = t

    def __call__(self):
        return self.t


def make_agent(tmp_path, clock=None):
    store = Store(tmp_path)
    ag = Agent(store=store, clock=clock)
    ag._stage_backoff_base_s = 0.0
    return ag, store


# ---------------------------------------------------------------- SQLite
def test_store_wal_busy_timeout_e_indices(tmp_path):
    s = Store(tmp_path)
    assert s.journal_mode == "wal"
    assert s.db.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
    idx = {r[0] for r in s.db.execute(
        "SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_baseline_schema_id", "idx_alerts_verdict_schema",
            "idx_alerts_ts"} <= idx
    s.close()


def test_leitura_readonly_nao_cria_sidecars_e_nao_bloqueia(tmp_path):
    s = Store(tmp_path)
    s.add_alert("regra", "x", 5, 1, "p", "d", 0.0, [])
    # Leitor durante transação de escrita aberta: vê o estado commitado,
    # sem "database is locked" (é o WAL trabalhando).
    s.db.execute("INSERT INTO alerts(ts,source,rule,severity,pid,process,detail,"
                 "score,features) VALUES(0,'r','y',3,2,'q','d',0,'[]')")
    ro = sqlite3.connect(readonly_uri(tmp_path / "orcs.db"), uri=True, timeout=1)
    assert ro.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    ro.close()
    s.db.rollback()
    s.close()
    assert not list(tmp_path.glob("orcs.db-*")), "sidecar sobrou após fechamento limpo"
    # E ler depois, com o agente parado, não cria arquivo nenhum.
    ro = sqlite3.connect(readonly_uri(tmp_path / "orcs.db"), uri=True, timeout=1)
    assert ro.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    ro.close()
    assert not list(tmp_path.glob("orcs.db-*")), "leitura read-only criou sidecar"


def test_readonly_uri_codifica_nome_mas_preserva_drive_windows(tmp_path):
    uri = readonly_uri(tmp_path / "pasta com espaço" / "orcs.db")
    assert "%20" in uri and uri.endswith("mode=ro&immutable=1")
    assert readonly_uri(Path("C:/Users/x/orcs.db")).startswith("file:C:/Users/x/")


def test_add_baseline_many_um_commit_e_tudo_ou_nada(tmp_path):
    s = Store(tmp_path)
    commits = []
    s.db.set_trace_callback(
        lambda sql: commits.append(sql) if sql.strip().upper() == "COMMIT" else None)
    assert s.add_baseline_many([("a", [1.0]), ("b", [2.0]), ("c", [3.0])]) == 3
    assert len(commits) == 1, f"lote fez {len(commits)} commits"
    assert len(s.baseline_matrix()) == 3
    try:
        s.add_baseline_many([("d", [4.0]), ("e", object())])
        raise AssertionError("linha inválida tinha que falhar")
    except TypeError:
        pass
    assert len(s.baseline_matrix()) == 3, "lote falho inseriu pela metade"
    assert s.add_baseline_many([]) == 0
    s.close()


def test_learn_once_insere_em_lote(tmp_path):
    ag, store = make_agent(tmp_path)
    commits = []
    store.db.set_trace_callback(
        lambda sql: commits.append(sql) if sql.strip().upper() == "COMMIT" else None)
    orig = agent_mod.collector.snapshot_processes
    agent_mod.collector.snapshot_processes = lambda: [proc(pid=i, name=f"app{i}")
                                                      for i in range(10)]
    try:
        assert ag.learn_once() == 10
    finally:
        agent_mod.collector.snapshot_processes = orig
    assert len(commits) == 1, f"learn_once fez {len(commits)} commits"
    assert len(store.baseline_matrix()) == 10


# ---------------------------------------------------------------- coletor: cache de fds
def _fake_proc(root: Path, pid: int, start: int, fds: dict):
    d = root / str(pid) / "fd"
    d.mkdir(parents=True)
    (root / str(pid) / "stat").write_text(
        f"{pid} (proc) S " + " ".join(["0"] * 18 + [str(start)] + ["0"] * 10))
    for fd, target in fds.items():
        os.symlink(target, d / str(fd))


def test_cache_de_fds_reusa_valida_e_nao_herda_pid_reusado(tmp_path):
    root = tmp_path / "proc"
    _fake_proc(root, 990001, 111, {3: "socket:[500]", 4: "/dev/null"})
    _fake_proc(root, 990002, 222, {5: "socket:[500]", 6: "socket:[999]"})
    conn = SimpleNamespace(pid=990001, fd=3)
    collector._FD_CACHE.clear()
    try:
        by = {990001: [conn]}
        collector._add_shared_sockets(by, [conn], proc_root=str(root), now=1000.0)
        assert len(by[990002]) == 1               # dono compartilhado enxergado
        assert collector.LAST_FD_STATS["readlinks"] == 4

        by = {990001: [conn]}
        collector._add_shared_sockets(by, [conn], proc_root=str(root), now=1005.0)
        assert len(by[990002]) == 1               # mesmo resultado, via cache
        assert collector.LAST_FD_STATS["readlinks"] == 0
        assert collector.LAST_FD_STATS["cached_pids"] == 2

        # fd novo muda o conjunto: só aquele pid é revarrido.
        os.symlink("socket:[500]", root / "990002" / "fd" / "7")
        by = {990001: [conn]}
        collector._add_shared_sockets(by, [conn], proc_root=str(root), now=1010.0)
        assert collector.LAST_FD_STATS["scanned_pids"] == 1
        assert len(by[990002]) == 1

        # Refresh forçado após o TTL do cache, mesmo sem mudança.
        by = {990001: [conn]}
        collector._add_shared_sockets(by, [conn], proc_root=str(root), now=1200.0)
        assert collector.LAST_FD_STATS["cached_pids"] == 0

        # PID reaproveitado (starttime novo) com os mesmos números de fd mas
        # sockets diferentes: NÃO herda a atribuição do dono anterior.
        (root / "990002" / "stat").write_text(
            "990002 (proc) S " + " ".join(["0"] * 18 + ["333"] + ["0"] * 10))
        for fd, target in ((5, "socket:[777]"), (7, "socket:[888]")):
            os.unlink(root / "990002" / "fd" / str(fd))
            os.symlink(target, root / "990002" / "fd" / str(fd))
        by = {990001: [conn]}
        collector._add_shared_sockets(by, [conn], proc_root=str(root), now=1205.0)
        assert 990002 not in by, "pid reusado herdou socket do processo anterior"
    finally:
        collector._FD_CACHE.clear()


# ---------------------------------------------------------------- IA: cache + floresta
def test_cache_da_ia_so_reponta_novo_alterado_ou_vencido(tmp_path):
    clock = FakeClock()
    ag, _store = make_agent(tmp_path, clock=clock)
    scored_rows = []

    def fake_score(X):
        scored_rows.append(len(X))
        return np.array([-1.0] * len(X))

    ag.det.model = object()
    ag.det.version = 1
    ag.det.threshold = -0.15
    ag.det.score = fake_score
    procs = [proc(pid=1), proc(pid=2)]

    scores, anomalies = ag._score_procs(procs)
    assert scored_rows == [2] and anomalies == [True, True]
    # Só CPU/memória mudaram (voláteis): reusa, floresta nem é chamada.
    ag._score_procs([proc(pid=1, cpu=99.0, mem_pct=50.0), proc(pid=2, cpu=0.0)])
    assert scored_rows == [2]
    assert ag._ia_cache_hits == 2
    # Mudança material (conexões) reponta só aquele processo, na hora.
    ag._score_procs([proc(pid=1, n_conns=5), proc(pid=2)])
    assert scored_rows == [2, 1]
    # Vencido o teto de reuso, reponta mesmo sem mudança.
    clock.t += ag.ia_rescore_s + 1
    ag._score_procs([proc(pid=1, n_conns=5), proc(pid=2)])
    assert scored_rows == [2, 1, 2]
    # Troca de modelo invalida tudo.
    ag.det.version = 2
    ag._score_procs([proc(pid=1, n_conns=5), proc(pid=2)])
    assert scored_rows == [2, 1, 2, 2]
    # Sem create_time não há identidade forte: pontua sempre.
    ag._score_procs([proc(pid=9, create_time=None)])
    ag._score_procs([proc(pid=9, create_time=None)])
    assert scored_rows[-2:] == [1, 1]


def test_floresta_sem_paralelismo_em_matriz_pequena(tmp_path):
    rng = np.random.default_rng(0)
    X = rng.normal(size=(300, 10))
    model, _thr = Detector.build(X)
    det = Detector(tmp_path / "models")
    det.model = model
    small = X[:50]
    reference = model.decision_function(small)      # n_jobs=-1
    assert np.allclose(det.score(small), reference)  # mesmo resultado
    assert det._forest().n_jobs == 1
    det.score(np.tile(X, (10, 1)))                   # matriz grande: volta ao paralelo
    assert det._forest().n_jobs == -1


# ---------------------------------------------------------------- métricas do ciclo
def test_metricas_por_etapa_no_heartbeat_e_no_doctor(tmp_path):
    ag, _store = make_agent(tmp_path)
    orig = agent_mod.collector.snapshot_processes
    agent_mod.collector.snapshot_processes = lambda: [proc()]
    try:
        ag.scan_once()
    finally:
        agent_mod.collector.snapshot_processes = orig
    metrics = ag.cycle_metrics()
    for stage in ("coleta", "ia", "regras", "beacon", "contencao"):
        assert stage in metrics["stages"], metrics
        assert metrics["stages"][stage]["n"] >= 1
        assert metrics["stages"][stage]["last_ms"] >= 0
    ag.beat(interval=5.0)
    hb = json.loads((tmp_path / "heartbeat").read_text())
    assert hb["perf"]["stages"]["coleta"]["n"] >= 1
    assert len(json.dumps(hb)) < 4096, "heartbeat estourou o teto que o painel lê"
    check = doctor._performance_check(tmp_path / "heartbeat")
    assert check is not None and check.level == doctor.OK
    assert "coleta" in check.message


def test_doctor_performance_avisa_ciclo_maior_que_intervalo(tmp_path):
    hb = tmp_path / "heartbeat"
    hb.write_text(json.dumps({"pid": 1, "interval": 5, "ts": time.time(), "perf": {
        "stages": {"ciclo_scan": {"last_ms": 9000.0, "avg_ms": 9000.0,
                                  "max_ms": 9000.0, "n": 3, "fail": 0},
                   "coleta": {"last_ms": 8000.0, "avg_ms": 8000.0,
                              "max_ms": 8000.0, "n": 3, "fail": 0}}}}))
    check = doctor._performance_check(hb)
    assert check.level == doctor.WARN
    assert "9.0s" in check.message and "--interval" in check.fix
    # Agente antigo, sem métricas: nenhum check inventado.
    hb.write_text(json.dumps({"pid": 1, "interval": 5, "ts": time.time()}))
    assert doctor._performance_check(hb) is None
    # Heartbeat adulterado/absurdo não derruba nem vira mensagem absurda.
    hb.write_text(json.dumps({"interval": "x", "perf": {"stages": {
        "ciclo_scan": {"last_ms": "muito"}, "coleta": {"last_ms": -5}}}}))
    check = doctor._performance_check(hb)
    assert check is None or check.level == doctor.OK


# ---------------------------------------------------------------- ransomware
def _docs(tmp_path, n=30):
    d = tmp_path / "docs"
    d.mkdir()
    for i in range(n):
        (d / f"doc_{i:02d}.txt").write_text(LOREM + f" #{i}")
    return d


def test_cache_de_listagem_nao_perde_arquivo_novo_nem_modificado(tmp_path):
    d = _docs(tmp_path)
    sub = d / "sub"
    sub.mkdir()
    (sub / "a.txt").write_text(LOREM)
    m = RansomwareMonitor([d])
    m.baseline()
    real_scandir = os.scandir
    calls = []

    def counting(path):
        calls.append(path)
        return real_scandir(path)

    with mock.patch.object(ransom_mod.os, "scandir", counting):
        snap = m._scan()
        assert calls == [], f"relistou pasta inalterada: {calls}"
        assert len(snap) == 31
        # Conteúdo modificado (mtime da pasta não muda): stat pega.
        (d / "doc_00.txt").write_text(LOREM + " alterado e maior")
        snap2 = m._scan()
        assert snap2[str(d / "doc_00.txt")] != snap[str(d / "doc_00.txt")]
        # Arquivo novo muda o mtime da pasta: relista e enxerga.
        (d / "novo.txt").write_text(LOREM)
        snap3 = m._scan()
        assert str(d / "novo.txt") in snap3
        assert calls, "pasta alterada tinha que ser relistada"


def _expensive_poll(m, now, seconds=2.0):
    """Poll completo simulando custo alto (perf_counter controlado)."""
    vals = iter([0.0, seconds])
    with mock.patch.object(ransom_mod.time, "perf_counter", lambda: next(vals)):
        return m.poll(now=now)


def test_backoff_adaptativo_espaca_quieto_mas_canario_nunca(tmp_path):
    d = _docs(tmp_path)
    m = RansomwareMonitor([d], scan_budget_s=1.0, max_scan_interval_s=30.0)
    m.deploy_canaries()
    m.baseline()
    t0 = time.time()
    assert _expensive_poll(m, t0) is None       # caro + quieto: espaça
    stats = m.perf_stats()
    assert stats["scan_interval_s"] == 20.0     # 2s de varredura -> teto de ~10% de duty
    assert stats["full_scans"] == 1
    assert m.poll(now=t0 + 5) is None           # espaçado: só canário
    assert m.perf_stats()["skipped_polls"] == 1
    assert m.perf_stats()["full_scans"] == 1
    # Canário violado durante o espaçamento: crítico imediato, sem esperar.
    canary = next(iter(m._canaries))
    Path(canary).write_bytes(os.urandom(512))
    inc = m.poll(now=t0 + 10)
    assert inc is not None and inc.severity == 5 and inc.canary_hit
    assert m.perf_stats()["scan_interval_s"] == 0.0, "incidente cancela o espaçamento"


def test_backoff_nao_espaca_com_atividade_nem_varredura_barata(tmp_path):
    d = _docs(tmp_path)
    m = RansomwareMonitor([d], scan_budget_s=1.0, max_scan_interval_s=30.0)
    m.deploy_canaries()
    m.baseline()
    t0 = time.time()
    (d / "doc_00.txt").write_text(LOREM + " mudou")
    assert _expensive_poll(m, t0) is None       # caro, mas com atividade
    assert m.perf_stats()["scan_interval_s"] == 0.0
    # Varredura barata (real, pasta pequena) nunca espaça.
    assert m.poll(now=t0 + 5) is None
    assert m.perf_stats()["scan_interval_s"] == 0.0
    assert m.perf_stats()["skipped_polls"] == 0
