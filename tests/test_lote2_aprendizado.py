"""LOTE 2: _seen com expiração, learn_once higiênico, updater temporal com
quarentena (shadow), set_verdict validado e allowlist por identidade.

Decisões de desenho provadas aqui:
  - re-report à contenção a cada 15 min NÃO grava alerta duplicado (alerta
    novo só a cada 1h) — alimenta a contenção sem spam no banco;
  - learn_once exclui sev>=4 E processo na allowlist (ignorado != normal);
  - updater ativa exatamente o modelo validado no split temporal e, havendo
    modelo ativo, o candidato fica 24h em quarentena antes de ativar.
"""
import hashlib
import json

import numpy as np

import orcs.agent as agent_mod
from orcs import features, updater
from orcs.agent import Agent
from orcs.collector import ProcInfo
from orcs.detector import Detector
from orcs.features import FEATURE_NAMES
from orcs.signing import SignatureError, atomic_write, b64e, model_message, sha256_hex
from orcs.store import Store
from orcs.updater import try_update


def proc(**kw):
    base = dict(pid=1, name="app", exe="/usr/bin/app", cmdline="app", username="u",
                cpu=1.0, mem_pct=0.5, n_conns=0, n_remote_ips=0, n_threads=4,
                remote_ports=[], age_s=5000.0, create_time=1000.0)
    base.update(kw)
    return ProcInfo(**base)


def miner(pid=42, create_time=1000.0):
    return proc(pid=pid, name="xmrig", exe="/usr/bin/xmrig",
                cmdline="xmrig -o stratum+tcp://pool", create_time=create_time)


class FakeClock:
    def __init__(self, t=10_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_agent(tmp_path, clock=None):
    store = Store(tmp_path)
    ag = Agent(store=store, clock=clock or FakeClock())
    ag._stage_backoff_base_s = 0.0
    return ag, store


def with_snapshot(procs, fn):
    orig = agent_mod.collector.snapshot_processes
    agent_mod.collector.snapshot_processes = lambda: list(procs)
    try:
        return fn()
    finally:
        agent_mod.collector.snapshot_processes = orig


def alerts_by_rule(store, rule):
    return [a for a in store.recent_alerts(200) if a[3] == rule]


def normal_rows(n=600, seed=0):
    rng = np.random.default_rng(seed)
    return [features.vectorize(proc(
        cpu=float(rng.gamma(1.5, 1.0)), mem_pct=float(rng.gamma(2, 0.4)),
        n_conns=int(rng.integers(0, 4)), n_remote_ips=int(rng.integers(0, 3)),
        n_threads=int(rng.integers(1, 20)), age_s=float(rng.uniform(60, 1e6)),
        cmdline="x" * int(rng.integers(5, 80)), name="proc%d" % rng.integers(0, 50)))
        for _ in range(n)]


def evil_row():
    return features.vectorize(proc(cpu=99, mem_pct=40, n_conns=300, n_remote_ips=250,
                                   n_threads=500, exe="/tmp/x", remote_ports=[4444],
                                   cmdline="a" * 400, name="qzxjkvw"))


def add_rows(s, rows, name="n"):
    # inserção em lote: add_baseline linha a linha (commit por linha) é lento
    # demais para montar 600+ amostras em cada teste do updater
    s.db.executemany("INSERT INTO baseline(ts,name,features,schema) VALUES(0,?,?,?)",
                     [(name, json.dumps(r), features.FEATURE_SCHEMA_VERSION) for r in rows])
    s.db.commit()


def trained(tmp_path, now=1000.0):
    s = Store(tmp_path)
    add_rows(s, normal_rows())
    det = Detector(tmp_path / "models")
    res = try_update(s, det, now=now)
    assert res.updated and det.version == 1, res
    return s, det


# ---------------------------------------------------------------- _seen (P1.7)

def test_seen_re_reporta_contencao_apos_cooldown_sem_duplicar_alerta(tmp_path):
    clock = FakeClock()
    ag, store = make_agent(tmp_path, clock)
    observed = []
    ag.containment.observe = lambda findings: observed.append(list(findings)) or None

    def scan():
        return with_snapshot([miner()], ag.scan_once)

    alerts = scan()
    assert [a["regra"] for a in alerts] == ["possivel_minerador"]
    assert len(observed[-1]) == 1                      # alimentou a contenção
    clock.advance(5)                                   # ciclo seguinte: silêncio
    assert scan() == [] and observed[-1] == []
    clock.advance(900)                                 # 15 min: re-reporta à contenção...
    assert scan() == []                                # ...sem alerta duplicado
    assert len(observed[-1]) == 1
    assert len(alerts_by_rule(store, "possivel_minerador")) == 1
    clock.advance(2700)                                # 1h do 1º alerta: alerta de novo
    alerts = scan()
    assert [a["regra"] for a in alerts] == ["possivel_minerador"]
    assert len(alerts_by_rule(store, "possivel_minerador")) == 2


def test_seen_pid_reaproveitado_com_create_time_novo_alerta_na_hora(tmp_path):
    clock = FakeClock()
    ag, store = make_agent(tmp_path, clock)
    with_snapshot([miner(pid=42, create_time=1000.0)], ag.scan_once)
    clock.advance(5)                                   # dentro do cooldown...
    alerts = with_snapshot([miner(pid=42, create_time=2000.0)], ag.scan_once)
    assert [a["regra"] for a in alerts] == ["possivel_minerador"]   # ...mas é outro processo
    assert len(alerts_by_rule(store, "possivel_minerador")) == 2


def test_seen_poda_processo_ausente_e_por_idade(tmp_path):
    clock = FakeClock()
    ag, _store = make_agent(tmp_path, clock)
    with_snapshot([miner()], ag.scan_once)
    assert len(ag._seen) == 1
    clock.advance(61)                                  # ausente além da graça de 60s
    with_snapshot([], ag.scan_once)
    assert ag._seen == {}
    # voltou depois da poda: alerta de novo mesmo sem esperar o cooldown
    alerts = with_snapshot([miner()], ag.scan_once)
    assert [a["regra"] for a in alerts] == ["possivel_minerador"]
    # poda por idade: além do maior cooldown a chave não segura mais nada
    clock.advance(3601)
    ag._prune_seen({(42, 1000.0)})
    assert ag._seen == {}


def test_seen_ia_re_alerta_apos_cooldown(tmp_path):
    clock = FakeClock()
    ag, store = make_agent(tmp_path, clock)
    ag.det.model = object()                            # IA "ligada" com score fixo anômalo
    ag.det.threshold = 0.0
    ag.det.score = lambda X: np.array([-1.0] * len(X))

    def scan():
        return with_snapshot([proc(pid=7, name="estranho")], ag.scan_once)

    assert [a["regra"] for a in scan()] == ["anomalia_comportamental"]
    clock.advance(60)
    assert scan() == []
    clock.advance(3600)
    assert [a["regra"] for a in scan()] == ["anomalia_comportamental"]
    assert len(alerts_by_rule(store, "anomalia_comportamental")) == 2


# ---------------------------------------------------------------- learn_once (P1.8)

def test_learn_once_exclui_sev4_allowlist_e_respeita_teto_por_nome(tmp_path):
    ag, store = make_agent(tmp_path)
    store.allow("permitido")
    shell = proc(pid=50, name="bash", exe="/bin/bash", cmdline="bash",
                 n_conns=1, n_remote_ips=1,
                 conns=[("ESTABLISHED", "192.168.0.2", 40000, "203.0.113.9", 4444)])
    discord = proc(pid=51, name="discord", exe="/home/u/Downloads/discord",
                   cmdline="discord", n_conns=1)       # sev 3: pode aprender
    procs = ([proc(pid=100 + i, name="app") for i in range(25)]      # teto: 20
             + [miner(), shell, discord,
                proc(pid=52, name="permitido", exe="/usr/bin/permitido")])
    inserted = with_snapshot(procs, ag.learn_once)
    assert inserted == 21                              # contagem real, não len(snapshot)
    names = [r[0] for r in store.db.execute("SELECT name FROM baseline")]
    assert names.count("app") == 20 and names.count("discord") == 1
    assert "xmrig" not in names and "bash" not in names and "permitido" not in names


# ---------------------------------------------------------------- allowlist por identidade

def test_allowlist_path_e_sha256_no_agente(tmp_path):
    clock = FakeClock()
    ag, store = make_agent(tmp_path, clock)
    prog = tmp_path / "prog"
    prog.write_bytes(b"binario legitimo")
    store.allow("path:/usr/bin/app")
    store.allow("sha256:" + hashlib.sha256(b"binario legitimo").hexdigest())

    ok_path = proc(pid=60, name="xmrig", exe="/usr/bin/app",   # exe permitido por path
                   cmdline="xmrig -o stratum+tcp://pool")
    ok_sha = proc(pid=61, name="xmrig", exe=str(prog),
                  cmdline="xmrig -o stratum+tcp://pool", create_time=1001.0)
    impostor = proc(pid=62, name="app", exe="/tmp/app",  # mesmo nome, outro caminho
                    cmdline="xmrig -o stratum+tcp://pool", create_time=1002.0)
    alerts = with_snapshot([ok_path, ok_sha, impostor], ag.scan_once)
    assert [a["pid"] for a in alerts] == [62]


def test_store_allow_normaliza_e_rejeita_invalido(tmp_path):
    s = Store(tmp_path)
    assert s.allow(" Discord.EXE ") == "discord.exe"
    assert s.allow("path:/usr/bin//app") == "path:/usr/bin/app"
    assert s.allowed() == {"discord.exe", "path:/usr/bin/app"}
    for bad in ("", "sha256:xyz", "path:relativo/app", "ftp://x"):
        try:
            s.allow(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"allow({bad!r}) deveria rejeitar")


# ---------------------------------------------------------------- store: verdict/baseline

def test_baseline_matrix_cronologica_dos_mais_recentes(tmp_path):
    s = Store(tmp_path)
    for i in range(10):
        s.add_baseline("n", [float(i)])
    assert s.baseline_matrix(limit=3) == [[7.0], [8.0], [9.0]]
    assert s.baseline_matrix() == [[float(i)] for i in range(10)]


def test_set_verdict_valida_idempotente_e_sem_features(tmp_path):
    s = Store(tmp_path)
    s.add_alert("regra", "x", 4, 1, "app", "d", 0.0, [1.0] * 10)     # id 1
    s.add_alert("contencao", "y", 4, 0, "orcs", "d", 0.0, [])        # id 2, sem features
    s.add_alert("regra", "z", 5, 2, "evil", "d", 0.0, "lixo")        # id 3, features inválidas

    for bad_id, bad_verdict, exc in ((1, "talvez", ValueError),
                                     (999, "confirmado", LookupError),
                                     ("1", "confirmado", ValueError)):
        try:
            s.set_verdict(bad_id, bad_verdict)
        except exc:
            pass
        else:
            raise AssertionError(f"set_verdict({bad_id!r},{bad_verdict!r}) deveria rejeitar")

    # falso_positivo sem features válidas: rejeita inteiro, nada entra no baseline
    for alert_id in (2, 3):
        try:
            s.set_verdict(alert_id, "falso_positivo")
        except ValueError:
            pass
        else:
            raise AssertionError("falso_positivo sem features deveria rejeitar")
    assert s.db.execute("SELECT COUNT(*) FROM baseline").fetchone()[0] == 0
    assert s.db.execute("SELECT verdict FROM alerts WHERE id=2").fetchone()[0] == "pendente"

    # válido injeta uma vez; repetir é idempotente e não duplica
    assert s.set_verdict(1, "falso_positivo") is True
    assert s.set_verdict(1, "falso_positivo") is False
    assert s.db.execute("SELECT COUNT(*) FROM baseline").fetchone()[0] == 1

    # troca de veredito já dado é rejeitada (não lava confirmado p/ baseline)
    try:
        s.set_verdict(1, "confirmado")
    except ValueError:
        pass
    else:
        raise AssertionError("troca de veredito deveria rejeitar")

    # confirmado sem features é aceito como veredito, mas não quebra o treino
    assert s.set_verdict(2, "confirmado") is True
    assert s.confirmed_features() == []


# ---------------------------------------------------------------- updater

def test_updater_split_temporal_ativa_o_validado_e_meta_com_schema(tmp_path):
    s, det = trained(tmp_path)
    # exatamente o modelo validado: threshold do treino nos 80% antigos (480),
    # não um retreino nos 100% — build é determinístico (random_state fixo)
    rows = s.baseline_matrix()
    _model, expected_thr = Detector.build(np.array(rows[:480], dtype=float))
    assert det.threshold == expected_thr
    meta = json.loads((tmp_path / "models" / "meta_v1.json").read_text())
    assert meta["feature_names"] == FEATURE_NAMES
    assert meta["sklearn_version"]
    assert meta["split"] == "temporal" and meta["n_train"] == 480 and meta["n_holdout"] == 120


def test_updater_shadow_quarentena_e_ativacao_posterior(tmp_path):
    s, det = trained(tmp_path, now=1000.0)
    add_rows(s, normal_rows(seed=1))
    res = try_update(s, det, now=2000.0)               # já há ativo: quarentena
    assert not res.updated and det.version == 1 and res.shadow_version == 2
    assert "quarentena" in res.reason
    assert updater.shadow_pending(s)["version"] == 2
    res = try_update(s, det, now=3000.0)               # não vencida: não empilha versão
    assert not res.updated and res.shadow_version == 2
    assert det.latest_version_on_disk() == 2
    res = try_update(s, det, now=2000.0 + updater.SHADOW_S)   # venceu: revalida e ativa
    assert res.updated and det.version == 2, res
    assert updater.shadow_pending(s) is None


def test_updater_shadow_rejeitado_na_revalidacao_e_descartado(tmp_path):
    s, det = trained(tmp_path, now=1000.0)
    add_rows(s, normal_rows(seed=1))
    assert try_update(s, det, now=2000.0).shadow_version == 2
    # envenenamento DURANTE a quarentena: holdout recente vira comportamento mau
    evil = evil_row()
    s.add_alert("regra", "x", 5, 1, "evil", "d", -1.0, evil)
    s.set_verdict(1, "confirmado")
    add_rows(s, [evil] * 400, name="evil")
    res = try_update(s, det, now=2000.0 + updater.SHADOW_S)
    assert not res.updated and det.version == 1, res
    assert updater.shadow_pending(s) is None           # descartado, não fica preso


def test_updater_deriva_3pp_e_teto_acumulado(tmp_path):
    assert updater.MAX_BASELINE_DRIFT == 0.03
    s, det = trained(tmp_path, now=1000.0)
    # orçamento de deriva da janela já estourado: candidato novo não passa
    s.set_state("drift_budget", {"window_start": 2000.0, "total": 0.091})
    add_rows(s, normal_rows(seed=1))
    res = try_update(s, det, now=2000.0)
    assert not res.updated and res.shadow_version == 0, res
    assert "deriva" in res.reason
    # janela vencida zera o orçamento
    budget = updater._drift_budget(s, 2000.0 + updater.DRIFT_WINDOW_S)
    assert budget["total"] == 0.0


def test_detector_rejeita_modelo_com_outro_schema_de_features(tmp_path):
    _s, det = trained(tmp_path)
    mdir = tmp_path / "models"
    model_bytes = (mdir / "model_v1.joblib").read_bytes()
    meta = {"version": 2, "threshold": det.threshold, "ts": 0.0,
            "feature_names": list(reversed(FEATURE_NAMES))}
    meta_bytes = json.dumps(meta, sort_keys=True).encode()
    kid, sig = det.keys.sign(model_message(2, sha256_hex(model_bytes), sha256_hex(meta_bytes)))
    atomic_write(mdir / "model_v2.joblib", model_bytes, 0o644)
    atomic_write(mdir / "meta_v2.json", meta_bytes, 0o644)
    atomic_write(mdir / "model_v2.sig",
                 json.dumps({"version": 2, "key_id": kid, "sig": b64e(sig)}).encode(), 0o644)
    try:
        det.load_candidate(2)                          # assinado, mas schema errado
    except SignatureError as e:
        assert "schema" in str(e)
    else:
        raise AssertionError("schema de features divergente deveria rejeitar")


def test_maybe_update_nao_deixa_shadow_esperando_alerta(tmp_path):
    import time as _time
    ag, store = make_agent(tmp_path)
    store.set_state("shadow_model", {"version": 2, "since": 0.0, "metrics": {}})
    ag.last_update = _time.time() - 7200               # intervalo vencido, sem alertas
    calls = []

    class Res:
        reason = "ok"

    orig = agent_mod.try_update
    agent_mod.try_update = lambda _s, _d: calls.append(1) or Res()
    try:
        assert ag.maybe_update() is not None and calls == [1]
    finally:
        agent_mod.try_update = orig
