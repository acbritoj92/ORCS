"""Armazenamento local (SQLite): baseline normal, alertas e feedback."""
from __future__ import annotations

import json
import math
import os
import sqlite3
import logging
import time
from pathlib import Path

from .audit import AuditLog
from .feature_schema import FEATURE_SCHEMA_VERSION

try:  # identidade forte da allowlist (nome legado, path:/abs, sha256:<hex>)
    from .identity import normalize_allow_entry as _normalize_allow_entry
except Exception:  # noqa: BLE001 - sem identity.py, volta ao legado (nome minúsculo)
    def _normalize_allow_entry(entry):
        name = str(entry).strip().lower()
        if not name:
            raise ValueError("entrada da allowlist vazia")
        return name

VALID_VERDICTS = ("falso_positivo", "confirmado")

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
            id INTEGER PRIMARY KEY, ts REAL, name TEXT, features TEXT, schema INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS alerts(
            id INTEGER PRIMARY KEY, ts REAL, source TEXT, rule TEXT,
            severity INTEGER, pid INTEGER, process TEXT, detail TEXT,
            score REAL, features TEXT,
            verdict TEXT DEFAULT 'pendente', schema INTEGER DEFAULT 1);  -- pendente | falso_positivo | confirmado
        CREATE TABLE IF NOT EXISTS allowlist(name TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS actions(
            id INTEGER PRIMARY KEY, ts REAL, action TEXT, pid INTEGER,
            process TEXT, ok INTEGER, message TEXT, alert_id INTEGER);
        CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY, value TEXT);
        """)
        # Migração schema de features v2: linhas antigas ficam schema=1 e são
        # ignoradas pelo treino (vetores em outra escala); novas nascem v2.
        for table in ("baseline", "alerts"):
            cols = {r[1] for r in self.db.execute(f"PRAGMA table_info({table})")}
            if "schema" not in cols:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN schema INTEGER DEFAULT 1")
        self.db.commit()

    def _audit(self, event: str, **data):
        """O log de auditoria nunca pode derrubar o agente, mas falhas não passam em silêncio."""
        try:
            self.audit.append(event, **data)
        except Exception as e:  # noqa: BLE001
            logging.getLogger("orcs").error("falha ao gravar a auditoria: %s", e)

    # --- baseline (somente comportamento considerado normal) ---
    def add_baseline(self, name: str, feats: list[float]):
        self.db.execute("INSERT INTO baseline(ts,name,features,schema) VALUES(?,?,?,?)",
                        (time.time(), name, json.dumps(feats), FEATURE_SCHEMA_VERSION))
        self.db.commit()

    def baseline_matrix(self, limit: int = 50000):
        """Os ``limit`` mais recentes em ORDEM CRONOLÓGICA (antigo -> recente).

        O updater faz split temporal (treino antigo, holdout recente): devolver
        do mais novo para o mais antigo inverteria treino/holdout em silêncio."""
        if limit is None or int(limit) <= 0:
            return []
        rows = self.db.execute(
            "SELECT features FROM (SELECT id, features FROM baseline WHERE schema=? "
            "ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
            (FEATURE_SCHEMA_VERSION, int(limit))).fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r[0]))
            except (TypeError, ValueError):
                continue    # linha corrompida não derruba o treino; o updater filtra o resto
        return out

    # --- estado chave-valor (ex.: candidato em quarentena/shadow do updater) ---
    def get_state(self, key: str, default=None):
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        if row is None:
            return default
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return default

    def set_state(self, key: str, value):
        self.db.execute("INSERT INTO state(key,value) VALUES(?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, json.dumps(value)))
        self.db.commit()

    def delete_state(self, key: str):
        self.db.execute("DELETE FROM state WHERE key=?", (key,))
        self.db.commit()

    # --- alertas ---
    def add_alert(self, source, rule, severity, pid, process, detail, score, feats):
        self.db.execute(
            "INSERT INTO alerts(ts,source,rule,severity,pid,process,detail,score,features,schema)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (time.time(), source, rule, severity, pid, process, detail, score,
             json.dumps(feats), FEATURE_SCHEMA_VERSION))
        self.db.commit()
        self._audit("alert", source=source, rule=rule, severity=severity, pid=pid,
                    process=process, detail=detail)

    def recent_alerts(self, n: int = 20):
        return self.db.execute(
            "SELECT id,ts,source,rule,severity,process,detail,score,verdict "
            "FROM alerts ORDER BY id DESC LIMIT ?", (n,)).fetchall()

    @staticmethod
    def _valid_features(raw):
        """Features utilizáveis pelo modelo, ou None. Lista não vazia de números
        finitos (bool não conta). Alerta sem features (ex.: integridade, contenção)
        NÃO pode virar baseline nem conjunto de teste."""
        try:
            feats = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except (TypeError, ValueError):
            return None
        if not isinstance(feats, (list, tuple)) or not feats:
            return None
        out = []
        for x in feats:
            if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x):
                return None
            out.append(float(x))
        return out

    def set_verdict(self, alert_id: int, verdict: str) -> bool:
        """Registra o veredito do dono. Devolve True se mudou, False se já era esse.

        Fronteira validada (melhoria 5 da revisão): veredito inválido e alerta
        inexistente são rejeitados; repetir o mesmo veredito é idempotente e NÃO
        injeta outra linha no baseline; trocar um veredito já dado é rejeitado
        (confirmado -> falso_positivo lavaria um ataque para dentro do "normal",
        e falso_positivo -> confirmado não desinjeta o que já entrou).
        ``falso_positivo`` sem features válidas é rejeitado inteiro (o alerta
        segue pendente): nada entra no baseline sem vetor utilizável."""
        if verdict not in VALID_VERDICTS:
            raise ValueError(f"veredito inválido: {verdict!r} "
                             f"(use {' ou '.join(VALID_VERDICTS)})")
        if isinstance(alert_id, bool) or not isinstance(alert_id, int):
            raise ValueError(f"id de alerta inválido: {alert_id!r}")
        row = self.db.execute(
            "SELECT process,features,verdict,schema FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            raise LookupError(f"alerta {alert_id} não encontrado")
        process, raw_feats, current, alert_schema = row
        if current == verdict:
            return False                    # idempotente: sem duplicar baseline/auditoria
        if current not in (None, "pendente"):
            raise ValueError(f"alerta {alert_id} já tem veredito {current!r}; "
                             "troca de veredito não é permitida")
        feats = None
        if verdict == "falso_positivo":
            feats = self._valid_features(raw_feats)
            if alert_schema != FEATURE_SCHEMA_VERSION:
                feats = None  # vetor de schema antigo não entra no baseline v2
            if feats is None:
                raise ValueError(f"alerta {alert_id} não tem features válidas; "
                                 "nada foi injetado no baseline")
        # Veredito + baseline na MESMA transação: ou os dois, ou nenhum.
        try:
            self.db.execute("UPDATE alerts SET verdict=? WHERE id=?", (verdict, alert_id))
            if feats is not None:
                # Só entra no baseline por decisão explícita do dono do computador.
                self.db.execute("INSERT INTO baseline(ts,name,features,schema) VALUES(?,?,?,?)",
                                (time.time(), process, json.dumps(feats), FEATURE_SCHEMA_VERSION))
            self.db.commit()
        except Exception:
            self.db.rollback()
            raise
        self._audit("verdict", alert_id=alert_id, verdict=verdict)
        return True

    def confirmed_features(self):
        rows = self.db.execute(
            "SELECT features FROM alerts WHERE verdict='confirmado' AND schema=? "
            "ORDER BY id ASC", (FEATURE_SCHEMA_VERSION,)).fetchall()
        out = []
        for r in rows:
            feats = self._valid_features(r[0])
            if feats is not None:   # confirmado sem features não quebra o treino
                out.append(feats)
        return out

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
    def allow(self, entry: str) -> str:
        """Grava uma entrada normalizada (nome legado, path:/abs ou sha256:<hex>).
        Entrada inválida levanta ValueError na fronteira. Devolve a forma gravada."""
        normalized = _normalize_allow_entry(entry)
        self.db.execute("INSERT OR IGNORE INTO allowlist(name) VALUES(?)", (normalized,))
        self.db.commit()
        return normalized

    def allowed(self) -> set[str]:
        out = set()
        for r in self.db.execute("SELECT name FROM allowlist"):
            try:
                out.add(_normalize_allow_entry(r[0]))
            except Exception:  # noqa: BLE001 - entrada legada/corrompida não derruba a leitura
                if r[0]:
                    out.add(str(r[0]).strip().lower())
        return out
