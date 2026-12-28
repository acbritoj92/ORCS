"""Retenção: o banco não cresce sem limite, mas nunca perde o que ensina o modelo."""
import time

from orcs.agent import Agent
from orcs.store import Store

DAY = 86400


def fill(tmp_path, pending=30, confirmed=5, fp=5, actions=40, baseline=60, age_days=0):
    s = Store(tmp_path)
    old = time.time() - age_days * DAY
    for i in range(pending):
        s.add_alert("regra", "r", 3, i, "p", "d", 0.0, [0.1, 0.2])
    for i in range(confirmed):
        s.add_alert("regra", "r", 5, i, "ataque", "d", 0.0, [0.9, 0.9])
    for i in range(fp):
        s.add_alert("regra", "r", 3, i, "legit", "d", 0.0, [0.3, 0.3])
    ids = [r[0] for r in s.db.execute("SELECT id FROM alerts ORDER BY id")]
    for aid in ids[pending:pending + confirmed]:
        s.db.execute("UPDATE alerts SET verdict='confirmado' WHERE id=?", (aid,))
    for aid in ids[pending + confirmed:]:
        s.db.execute("UPDATE alerts SET verdict='falso_positivo' WHERE id=?", (aid,))
    s.db.execute("UPDATE alerts SET ts=?", (old,))
    for i in range(actions):
        s.log_action("suspend", i, "p", True, "ok")
    for i in range(baseline):
        s.add_baseline("n", [float(i)])
    s.db.commit()
    return s


def count(s, table, where="1"):
    return s.db.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}").fetchone()[0]


def test_old_pending_alerts_go_but_labeled_ones_stay(tmp_path):
    s = fill(tmp_path, age_days=200)
    r = s.prune(max_age_days=90)
    assert r["alerts_old"] == 30
    assert count(s, "alerts", "verdict='confirmado'") == 5
    assert count(s, "alerts", "verdict='falso_positivo'") == 5
    assert count(s, "alerts", "verdict='pendente'") == 0


def test_recent_alerts_are_kept_and_size_cap_prefers_labeled_then_newest(tmp_path):
    s = fill(tmp_path, age_days=1)
    assert s.prune(max_alerts=1000)["alerts_old"] == 0 and count(s, "alerts") == 40
    r = s.prune(max_alerts=15)
    assert r["alerts_excess"] == 25
    assert count(s, "alerts") == 15
    assert count(s, "alerts", "verdict!='pendente'") == 10          # os rotulados sobrevivem ao teto
    newest_pending = [r[0] for r in s.db.execute("SELECT id FROM alerts WHERE verdict='pendente'")]
    assert newest_pending == sorted(newest_pending) and min(newest_pending) > 30 - 5   # ficaram os mais novos


def test_actions_and_baseline_are_capped_to_the_newest(tmp_path):
    s = fill(tmp_path, age_days=0)
    r = s.prune(max_actions=10, max_baseline=20)
    assert r["actions"] == 30 and r["baseline"] == 40
    assert count(s, "actions") == 10 and count(s, "baseline") == 20
    assert min(x[0] for x in s.db.execute("SELECT CAST(pid AS INT) FROM actions")) == 30     # os 10 mais novos
    # baseline_matrix: os mais recentes em ordem CRONOLÓGICA (split temporal do updater)
    assert s.baseline_matrix()[0] == [40.0] and s.baseline_matrix()[-1] == [59.0]


def test_prune_is_idempotent_and_audited(tmp_path):
    s = fill(tmp_path, age_days=200)
    s.prune(max_age_days=90)
    assert sum(s.prune(max_age_days=90).values()) == 0
    assert any(e["event"] == "prune" for e in s.audit.entries())
    assert s.audit.verify().ok


def test_nothing_is_removed_from_a_small_healthy_database(tmp_path):
    s = fill(tmp_path, age_days=0)
    assert sum(s.prune().values()) == 0


def test_agent_prunes_once_a_day_and_never_crashes(tmp_path):
    s = fill(tmp_path, age_days=200)
    ag = Agent(store=s)
    ag.housekeeping()
    assert count(s, "alerts", "verdict='pendente'") == 0
    ag.store.add_alert("regra", "r", 3, 1, "p", "d", 0.0, [])
    s.db.execute("UPDATE alerts SET ts=ts-?", (200 * DAY,))
    ag.housekeeping()                                     # já limpou hoje: não repete
    assert count(s, "alerts", "verdict='pendente'") == 1
    ag._last_prune = 0
    s.prune = lambda: (_ for _ in ()).throw(RuntimeError("banco travado"))
    ag.housekeeping()                                     # exceção engolida e registrada
