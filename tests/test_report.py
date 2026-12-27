"""Relatório de eficácia: números certos, honestidade sobre o que não dá para medir, e só leitura."""
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from orcs import report
from orcs.store import Store

ROOT = Path(__file__).resolve().parent.parent
DAY = 86400.0
NOW = 2_000_000_000.0


def seed(home, rows, baseline_days_ago=40.0):
    """rows: (dias_atras, regra, gravidade, veredito). Grava com timestamps controlados."""
    s = Store(Path(home))
    s.db.execute("INSERT INTO baseline(ts,name,features) VALUES(?,?,?)", (NOW - baseline_days_ago * DAY, "x", "[0]"))
    for ago, rule, sev, verdict in rows:
        s.db.execute("INSERT INTO alerts(ts,source,rule,severity,pid,process,detail,score,features,verdict) "
                     "VALUES(?,?,?,?,?,?,?,?,?,?)",
                     (NOW - ago * DAY, "rules", rule, sev, 1, "p", "d", 0.0, "[0]", verdict))
    s.db.commit()
    s.db.close()


def snapshot(home):
    return sorted((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in Path(home).iterdir())


def test_report_without_data_is_graceful_and_creates_nothing(tmp_path):
    rep = report.build_report(tmp_path / "nada", now=NOW)
    assert not rep["has_data"] and "dados" in rep["error"]
    assert not (tmp_path / "nada").exists()
    assert "dados" in report.format_report(rep)


def test_report_counts_and_false_positive_rate(tmp_path):
    rows = [(1.0, "shell_conexao", 5, "confirmado")] * 7 + [(1.0, "shell_conexao", 5, "falso_positivo")] * 3
    rows += [(2.0, "ruido", 3, "pendente")] * 4
    seed(tmp_path, rows)
    rep = report.build_report(tmp_path, days=30, now=NOW)
    assert rep["alerts"]["total"] == 14 and rep["alerts"]["pending"] == 4
    assert rep["severe"]["total"] == 10 and rep["severe"]["labeled"] == 10
    assert abs(rep["severe"]["fp_rate"] - 0.3) < 1e-9
    assert rep["by_severity"] == {3: 4, 5: 10}
    assert rep["recall"] is None and "NÃO MEDIDO" in report.format_report(rep)


def test_window_excludes_old_alerts(tmp_path):
    seed(tmp_path, [(1.0, "a", 5, "confirmado"), (50.0, "a", 5, "confirmado")])
    assert report.build_report(tmp_path, days=30, now=NOW)["alerts"]["total"] == 1
    assert report.build_report(tmp_path, days=60, now=NOW)["alerts"]["total"] == 2


def test_ready_only_when_every_condition_holds(tmp_path):
    rows = [(d % 20 + 1.0, "r", 5, "confirmado") for d in range(19)] + [(3.0, "r", 5, "falso_positivo")]
    seed(tmp_path, rows)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "pronto", r


def test_not_ready_with_too_few_days(tmp_path):
    rows = [(1.0, "r", 5, "confirmado")] * 20
    seed(tmp_path, rows, baseline_days_ago=3.0)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "nao" and any("dia(s) observados" in x for x in r["reasons"])


def test_not_ready_when_alerts_are_unlabeled(tmp_path):
    rows = [(1.0, "r", 5, "confirmado")] * 10 + [(1.0, "r", 5, "pendente")] * 10
    seed(tmp_path, rows)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "nao" and any("classificados" in x for x in r["reasons"])


def test_not_ready_when_false_alarms_are_high(tmp_path):
    rows = [(1.0, "r", 5, "confirmado")] * 15 + [(1.0, "r", 5, "falso_positivo")] * 5
    seed(tmp_path, rows)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "nao" and any("falsos alarmes" in x for x in r["reasons"])


def test_not_ready_when_too_noisy_per_day(tmp_path):
    rows = [(i / 10.0, "r", 5, "confirmado") for i in range(1, 400)]       # ~13 por dia nos últimos 30 dias
    seed(tmp_path, rows)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "nao" and any("por dia" in x for x in r["reasons"])


def test_silence_is_inconclusive_never_ready(tmp_path):
    seed(tmp_path, [(1.0, "r", 2, "pendente")])                       # só alerta leve
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "inconclusivo" and any("não prova" in x for x in r["reasons"])


def test_few_labels_is_inconclusive(tmp_path):
    seed(tmp_path, [(1.0, "r", 5, "confirmado")] * 3)
    r = report.build_report(tmp_path, days=30, now=NOW)["readiness"]
    assert r["status"] == "inconclusivo"


def test_noisy_rules_are_flagged(tmp_path):
    rows = [(1.0, "chata", 4, "falso_positivo")] * 4 + [(1.0, "chata", 4, "confirmado")] * 2
    rows += [(1.0, "boa", 5, "confirmado")] * 8
    seed(tmp_path, rows)
    rep = report.build_report(tmp_path, days=30, now=NOW)
    flags = {r["rule"]: r["noisy"] for r in rep["rules"]}
    assert flags == {"chata": True, "boa": False}
    assert "chata" in report.format_report(rep)


def test_actions_are_summarised(tmp_path):
    seed(tmp_path, [(1.0, "r", 5, "confirmado")])
    s = Store(Path(tmp_path))
    for ok in (1, 1, 0):
        s.db.execute("INSERT INTO actions(ts,action,pid,process,ok,message,alert_id) VALUES(?,?,?,?,?,?,?)",
                     (NOW - DAY, "suspender", 1, "p", ok, "m", None))
    s.db.commit(); s.db.close()
    assert report.build_report(tmp_path, now=NOW)["actions"] == {"suspender": {"ok": 2, "failed": 1}}


def test_report_never_writes(tmp_path):
    seed(tmp_path, [(1.0, "r", 5, "confirmado")] * 12)
    before = snapshot(tmp_path)
    report.build_report(tmp_path, now=NOW)
    assert snapshot(tmp_path) == before
    db = report._open_ro(tmp_path)
    try:
        db.execute("DELETE FROM alerts")
        raise AssertionError("o relatório conseguiu escrever no banco")
    except sqlite3.OperationalError:
        pass
    finally:
        db.close()


def test_cli_report_text_and_json(tmp_path):
    seed(tmp_path, [(1.0, "r", 5, "confirmado")] * 12)
    env = dict(os.environ)
    txt = subprocess.run([sys.executable, "-I", str(ROOT / "launcher.py"), "report", "--home", str(tmp_path),
                          "--days", "30"], capture_output=True, text=True, env=env)
    assert txt.returncode == 0 and "Relatório de eficácia" in txt.stdout, txt.stdout + txt.stderr
    js = subprocess.run([sys.executable, "-I", str(ROOT / "launcher.py"), "report", "--home", str(tmp_path),
                         "--json"], capture_output=True, text=True, env=env)
    assert js.returncode == 0 and json.loads(js.stdout)["has_data"] is True
