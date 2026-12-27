"""Armazenamento local (SQLite): baseline normal, alertas e feedback."""
from __future__ import annotations

import json
import os
import sqlite3
import logging
import time
from pathlib import Path

from .audit import AuditLog

DEFAULT_DIR = Path(os.environ.get("ORCS_HOME") or (Path.home() / ".orcs"))


class Store:
    def __init__(self, base_dir: Path | None = None):
        self.base = Path(base_dir or DEFAULT_DIR)
        self.base.mkdir(parents=True, exist_ok=True)
        if os.name == "posix" and self.base.stat().st_uid == os.geteuid():
            os.chmod(self.base, 0o700)   # baseline, alertas e chaves não são para os demais usuários
        self.audit = AuditLog(self.base)
        (self.base / "models").mkdir(exist_ok=True)
        self.db = sqlite3.connect(self.base / "orcs.db")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS baseline(
            id INTEGER PRIMARY KEY, ts REAL, name TEXT, features TEXT);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY, ts REAL, source TEXT, rule TEXT,
            severity INTEGER, pid INTEGER, process TEXT, detail TEXT,
            score REAL, features TEXT,
            verdict TEXT DEFAULT 'pendente');  -- pendente | falso_positivo | confirmado
        CREATE TABLE IF NOT EXISTS allowlist(name TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS actions(
            id INTEGER PRIMARY KEY, ts REAL, action TEXT, pid INTEGER,
            process TEXT, ok INTEGER, message TEXT, alert_id INTEGER);
        """)

    def _audit(self, event: str, **data):
        """O log de auditoria nunca pode derrubar o agente, mas falhas não passam em silêncio."""
        try:
            self.audit.append(event, **data)
        except Exception as e:  # noqa: BLE001
            logging.getLogger("orcs").error("falha ao gravar a auditoria: %s", e)

    # --- baseline (somente comportamento considerado normal) ---
    def add_baseline(self, name: str, feats: list[float]):
        self.db.execute("INSERT INTO baseline(ts,name,features) VALUES(?,?,?)",
                        (time.time(), name, json.dumps(feats)))
        self.db.commit()

    def baseline_matrix(self, limit: int = 50000):
        rows = self.db.execute(
            "SELECT features FROM baseline ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    # --- alertas ---
    def add_alert(self, source, rule, severity, pid, process, detail, score, feats):
        self.db.execute(
            "INSERT INTO alerts(ts,source,rule,severity,pid,process,detail,score,features)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (time.time(), source, rule, severity, pid, process, detail, score,
             json.dumps(feats)))
        self.db.commit()
        self._audit("alert", source=source, rule=rule, severity=severity, pid=pid,
                    process=process, detail=detail)

    def recent_alerts(self, n: int = 20):
        return self.db.execute(
            "SELECT id,ts,source,rule,severity,process,detail,score,verdict "
            "FROM alerts ORDER BY id DESC LIMIT ?", (n,)).fetchall()

    def set_verdict(self, alert_id: int, verdict: str):
        self._audit("verdict", alert_id=alert_id, verdict=verdict)
        self.db.execute("UPDATE alerts SET verdict=? WHERE id=?", (verdict, alert_id))
        if verdict == "falso_positivo":
            row = self.db.execute(
                "SELECT process,features FROM alerts WHERE id=?", (alert_id,)).fetchone()
            if row:
                # Só entra no baseline por decisão explícita do dono do computador.
                self.add_baseline(row[0], json.loads(row[1]))
        self.db.commit()

    def confirmed_features(self):
        rows = self.db.execute(
            "SELECT features FROM alerts WHERE verdict='confirmado'").fetchall()
        return [json.loads(r[0]) for r in rows]

    def count_alerts_since_update(self, since_ts: float) -> int:
        return self.db.execute(
            "SELECT COUNT(*) FROM alerts WHERE ts>?", (since_ts,)).fetchone()[0]

    def alert_by_id(self, alert_id: int):
        return self.db.execute(
            "SELECT id,pid,process,severity,rule FROM alerts WHERE id=?",
            (alert_id,)).fetchone()

    def log_action(self, action, pid, process, ok, message, alert_id=None):
        self.db.execute(
            "INSERT INTO actions(ts,action,pid,process,ok,message,alert_id) VALUES(?,?,?,?,?,?,?)",
            (time.time(), action, pid, process, int(ok), message, alert_id))
        self.db.commit()
        self._audit("action", action=action, pid=pid, process=process, ok=bool(ok),
                    message=message, alert_id=alert_id)

    def recent_actions(self, n: int = 10):
        return self.db.execute(
            "SELECT id,ts,action,pid,process,ok,message FROM actions ORDER BY id DESC LIMIT ?",
            (n,)).fetchall()

    # --- retenção ---
    def prune(self, max_alerts: int = 50000, max_age_days: float = 90.0, max_actions: int = 20000,
              max_baseline: int = 200000, now: float | None = None) -> dict:
        """Impede o banco de crescer sem limite. Preserva o que ensina o modelo:
        alertas com veredito seu (confirmado / falso positivo) só saem pelo teto de tamanho;
        alertas ainda pendentes saem por idade ou por excesso. Devolve o que foi removido."""
        now = time.time() if now is None else now
        cut = now - max_age_days * 86400
        d = self.db
        removed = {}
        removed["alerts_old"] = d.execute(
            "DELETE FROM alerts WHERE verdict='pendente' AND ts<?", (cut,)).rowcount
        removed["alerts_excess"] = d.execute(
            "DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY "
            "(verdict!='pendente') DESC, id DESC LIMIT ?)", (max_alerts,)).rowcount
        removed["actions"] = d.execute(
            "DELETE FROM actions WHERE id NOT IN (SELECT id FROM actions ORDER BY id DESC LIMIT ?)",
            (max_actions,)).rowcount
        removed["baseline"] = d.execute(
            "DELETE FROM baseline WHERE id NOT IN (SELECT id FROM baseline ORDER BY id DESC LIMIT ?)",
            (max_baseline,)).rowcount
        d.commit()
        if sum(removed.values()) >= 10000:
            d.execute("VACUUM")             # devolve o espaço em disco depois de uma limpeza grande
        if sum(removed.values()):
            self._audit("prune", **removed)
        return removed

    # --- allowlist ---
    def allow(self, name: str):
        self.db.execute("INSERT OR IGNORE INTO allowlist(name) VALUES(?)", (name.lower(),))
        self.db.commit()

    def allowed(self) -> set[str]:
        return {r[0] for r in self.db.execute("SELECT name FROM allowlist")}
