"""Camada de dados do painel: lê o estado do ORCS e o resume. SOMENTE LEITURA.

Princípios:
  - Nada aqui escreve, cria arquivo, age sobre processo ou carrega modelo (nada de pickle, nada de
    scikit-learn). O banco abre com ``mode=ro``; modelos são só verificados (``modelstore``).
  - Tudo o que vem do disco pode ter sido escrito por um atacante (nome de processo, linha de
    comando, detalhe do alerta): vira texto limpo, com tamanho limitado, sem caracteres de controle
    nem marcadores de direção (que trocam a ordem visual das letras). O navegador ainda exibe
    isso só como texto, mas esta é a primeira barreira.
  - O painel NUNCA diz "está tudo bem" por ausência de dados: sinal de vida velho, código
    adulterado ou auditoria quebrada viram "crítico", mesmo que não haja nenhum alerta.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path

from . import integrity, ipblock, modelstore
from .audit import AuditLog
from .isolation import NetworkIsolator
from .signing import KeyRing, SignatureError
from .store import readonly_uri

MAX_ALERTS = 100
MAX_ACTIONS = 50
MAX_AUDIT = 100
MAX_TEXT = 300
HOURS = 24
DEFAULT_INTERVAL_S = 5.0

_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩﻿]")
_SUPERVISOR_EVENTS = {"agent_started", "agent_exited", "agent_hung", "agent_stopped_tamper",
                      "tamper_detected", "integrity_restored", "supervisor_started",
                      "supervisor_stopped"}
LEVEL_ORDER = {"ok": 0, "warn": 1, "crit": 2}


def clean(value, limit: int = MAX_TEXT) -> str:
    """Texto seguro para exibir: sem controle/bidi, uma linha, com tamanho máximo."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    text = _CONTROL.sub("�", text.replace("\r", " ").replace("\n", " ").replace("\t", " "))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _num(value, default=0.0) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    return v if v == v and abs(v) != float("inf") else default


def severity_class(sev) -> str:
    s = int(_num(sev))
    return "crit" if s >= 5 else "susp" if s >= 3 else "info"


def _pid_alive(pid) -> bool | None:
    try:
        import psutil
        pid = int(pid)
        return psutil.pid_exists(pid) and psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except Exception:  # noqa: BLE001
        return None


_KIND_WORDS = {"modified": "alterado", "missing": "apagado", "unexpected": "novo e desconhecido",
               "symlink": "trocado por um atalho", "bad_signature": "com assinatura inválida",
               "perms": "com permissão insegura"}


def _code_text(problems) -> str:
    """Resumo em português para quem não é técnico: o quê, quantos e o que fazer."""
    first = problems[0]
    n = len(problems)
    if any(p.kind == "bad_signature" for p in problems):
        return ("a assinatura do programa não confere. Não confie nesta instalação: "
                "reinstale a partir de uma cópia que você sabe ser boa.")
    word = _KIND_WORDS.get(first.kind, "diferente do original")
    name = clean(first.path.rsplit("/", 1)[-1], 60) or "um arquivo"
    quando = f"{name} está {word}" if n == 1 else f"{n} arquivos do programa foram mexidos (ex.: {name}, {word})"
    return f"{quando}. Alguém ou algo mudou o programa. Reinstale a partir de uma cópia confiável."


def _audit_text(problems) -> str:
    """Traduz a falha do registro de auditoria sem jargão."""
    raw = problems[0] if problems else ""
    if "âncora" in raw:
        why = "o registro foi cortado ou trocado por outro"
    elif any(w in raw for w in ("ilegível", "MAC", "cadeia quebrada", "numeração")):
        why = "alguém alterou ou apagou partes do histórico"
    else:
        why = "o histórico não bate com o selo de proteção"
    return f"o histórico de eventos não é confiável: {why}. Os registros anteriores podem ter sido mexidos."


class Panel:
    def __init__(self, home, root=None, ttl_s: float = 3.0, clock=time.time):
        self.home = Path(home)
        self.root = Path(root) if root else Path(__file__).resolve().parent.parent
        self.ttl_s, self.clock = ttl_s, clock
        self.keys = KeyRing(self.home / "keys")
        self._cache: dict[str, tuple[float, object]] = {}

    # ---------------------------------------------------------------- cache das verificações caras
    def _cached(self, name: str, fn):
        now = self.clock()
        hit = self._cache.get(name)
        if hit and now - hit[0] < self.ttl_s:
            return hit[1]
        value = fn()
        self._cache[name] = (now, value)
        return value

    # ---------------------------------------------------------------- banco (somente leitura)
    def _query(self, sql: str, args=()):
        path = self.home / "orcs.db"
        if not path.is_file():
            return []
        # readonly_uri: mode=ro puro criaria -wal/-shm num banco WAL, e o
        # painel promete nunca escrever/criar arquivo (ver store.readonly_uri).
        db = sqlite3.connect(readonly_uri(path), uri=True, timeout=2, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            db.row_factory = sqlite3.Row
            return [dict(r) for r in db.execute(sql, args).fetchall()]
        except sqlite3.Error:
            return []
        finally:
            db.close()

    def alerts(self, limit: int = MAX_ALERTS) -> list[dict]:
        rows = self._query("SELECT id,ts,source,rule,severity,pid,process,detail,score,verdict "
                           "FROM alerts ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id": int(r["id"]), "ts": _num(r["ts"]), "source": clean(r["source"], 40),
                 "rule": clean(r["rule"], 80), "severity": int(_num(r["severity"])),
                 "cls": severity_class(r["severity"]), "pid": int(_num(r["pid"])),
                 "process": clean(r["process"], 120), "detail": clean(r["detail"]),
                 "score": round(_num(r["score"]), 3), "verdict": clean(r["verdict"], 30)}
                for r in rows]

    def actions(self, limit: int = MAX_ACTIONS) -> list[dict]:
        rows = self._query("SELECT id,ts,action,pid,process,ok,message,alert_id "
                           "FROM actions ORDER BY id DESC LIMIT ?", (limit,))
        return [{"id": int(r["id"]), "ts": _num(r["ts"]), "action": clean(r["action"], 40),
                 "pid": int(_num(r["pid"])), "process": clean(r["process"], 120),
                 "ok": bool(r["ok"]), "message": clean(r["message"]),
                 "alert_id": int(_num(r["alert_id"]))} for r in rows]

    def _recent_alert_times(self, since: float) -> list[tuple[float, int]]:
        rows = self._query("SELECT ts,severity FROM alerts WHERE ts>=? LIMIT 20000", (since,))
        return [(_num(r["ts"]), int(_num(r["severity"]))) for r in rows]

    # ---------------------------------------------------------------- verificações
    def _heartbeat(self, now: float) -> dict:
        path = self.home / "heartbeat"
        try:
            st = path.stat()
        except OSError:
            return {"present": False}
        info = {"present": True, "age": max(0.0, now - st.st_mtime), "pid": None,
                "interval": DEFAULT_INTERVAL_S}
        try:
            if st.st_size <= 4096 and path.is_file():
                data = json.loads(path.read_text())
                if isinstance(data, dict):
                    info["pid"] = data.get("pid") if isinstance(data.get("pid"), int) else None
                    iv = _num(data.get("interval"), DEFAULT_INTERVAL_S)
                    info["interval"] = min(max(iv, 0.5), 3600.0) if iv else DEFAULT_INTERVAL_S
        except (OSError, ValueError):
            pass
        return info

    def _audit_check(self) -> dict:
        log = AuditLog(self.home, keyring=self.keys)
        rep = log.verify()
        return {"ok": rep.ok, "count": rep.entries, "anchor": rep.head,
                "problems": [clean(p) for p in rep.problems[:10]],
                "entries": log.entries()[-MAX_AUDIT * 3:] if self._audit_readable() else []}

    def _audit_readable(self) -> bool:
        # ativo + rotacionados (audit.log.1...): lê se o total retido couber no teto
        segs = [p for p in self.home.glob("audit.log*")
                if p.name == "audit.log" or p.name.removeprefix("audit.log.").isdigit()]
        return bool(segs) and all(p.is_file() for p in segs) and \
            sum(p.stat().st_size for p in segs) <= 64 * 1024 * 1024

    def _integrity_check(self) -> list:
        return list(integrity.verify(self.root, self.keys).problems)

    def _model_check(self) -> dict:
        return modelstore.summarize(self.home / "models", self.keys)

    def _isolation(self) -> dict:
        try:
            return NetworkIsolator(self.home, require_admin=False, spawn_failsafe=False).status()
        except Exception:  # noqa: BLE001
            return {"active": False, "unknown": True}

    # ---------------------------------------------------------------- estado completo
    def state(self) -> dict:
        now = self.clock()
        checks, reasons = [], []

        def add(key, label, level, text):
            checks.append({"key": key, "label": label, "level": level, "text": clean(text)})
            if level != "ok":
                reasons.append({"level": level, "text": clean(f"{label}: {text}")})

        # agente
        hb = self._heartbeat(now)
        if not hb["present"]:
            add("agent", "Agente", "warn", "sem sinal de vida registrado (o agente não está rodando?)")
        else:
            limit = max(30.0, hb["interval"] * 6)
            alive = _pid_alive(hb["pid"]) if hb["pid"] else None
            if hb["age"] > limit:
                add("agent", "Agente", "crit",
                    f"parou de dar sinal de vida há {int(hb['age'])} s (limite {int(limit)} s)")
            elif alive is False:
                add("agent", "Agente", "crit", "o processo do agente não existe mais")
            else:
                add("agent", "Agente", "ok", f"ativo, último sinal há {int(hb['age'])} s")

        # código
        problems = self._cached("integrity", self._integrity_check)
        if not problems:
            add("code", "Código", "ok", "confere com o manifesto assinado")
        elif all(p.kind == "no_manifest" for p in problems):
            add("code", "Código", "warn", "sem manifesto assinado (instalação não protegida)")
        else:
            add("code", "Código", "crit", _code_text(problems))

        # auditoria
        audit = self._cached("audit", self._audit_check)
        if audit["ok"]:
            add("audit", "Auditoria", "ok",
                f"{audit['count']} registro(s), cadeia íntegra" if audit["count"] else "ainda sem registros")
        else:
            add("audit", "Auditoria", "crit", _audit_text(audit["problems"]))

        # modelo
        mod = self._cached("model", self._model_check)
        bad = [v for v in mod["versions"] if not v["ok"]]
        if mod["events"] and (bad or mod["active"] is None and mod["versions"]):
            add("model", "Modelo de IA", "crit", mod["events"][0])
        elif mod["events"]:
            add("model", "Modelo de IA", "crit", mod["events"][0])
        elif mod["active"] is None:
            add("model", "Modelo de IA", "warn", "ainda não há modelo treinado (rode 'learn')")
        else:
            add("model", "Modelo de IA", "ok", f"versão {mod['active']} assinada e íntegra")

        # rede
        iso = self._isolation()
        blocks = ipblock.read_status(self.home, now)
        if not iso.get("active") and blocks["active"]:
            ips = ", ".join(clean(b["ip"], 45) for b in blocks["blocked"][:5])
            more = len(blocks["blocked"]) - 5
            add("network", "Rede", "warn",
                f"{len(blocks['blocked'])} IP(s) bloqueado(s): {ips}" + (f" e mais {more}" if more > 0 else ""))
        elif iso.get("active"):
            add("network", "Rede", "warn",
                f"ISOLADA ({clean(iso.get('reason', ''), 80)}); volta em {int(iso.get('remaining_s', 0))} s")
        else:
            add("network", "Rede", "ok", "normal")

        # supervisor (pelo log de auditoria)
        sup = self._supervisor(audit["entries"])
        add("supervisor", "Supervisor", sup["level"], sup["text"])

        level = max((c["level"] for c in checks), key=LEVEL_ORDER.get)
        counts = self._counts(now)
        return {
            "now": now, "home": clean(str(self.home), 200),
            "health": {"level": level, "headline": self._headline(level, counts),
                       "reasons": reasons[:8]},
            "checks": checks,
            "timeline": self._timeline(now, audit["entries"]),
            "alerts": self.alerts(), "actions": self.actions(),
            "audit": {"ok": audit["ok"], "count": audit["count"], "anchor": audit["anchor"],
                      "problems": audit["problems"],
                      "entries": self._audit_rows(audit["entries"])},
            "counts": counts, "models": mod["versions"][:10],
        }

    @staticmethod
    def _headline(level: str, counts: dict) -> str:
        if level == "crit":
            return "Algo exige sua atenção agora."
        if level == "warn" or counts["pending_crit"]:
            return "Atenção."
        return "Nada exige sua atenção."

    def _counts(self, now: float) -> dict:
        day = self._recent_alert_times(now - 86400)
        rows = self._query("SELECT COUNT(*) AS n FROM alerts WHERE severity>=5 "
                           "AND verdict='pendente' AND ts>=?", (now - 86400,))
        return {"alerts_24h": len(day), "crit_24h": sum(1 for _, s in day if s >= 5),
                "pending_crit": int(rows[0]["n"]) if rows else 0}

    def _supervisor(self, entries: list[dict]) -> dict:
        last_start = last_stop = None
        for e in entries:
            if e.get("event") == "supervisor_started":
                last_start, last_stop = e, None
            elif e.get("event") == "supervisor_stopped":
                last_stop = e
        if last_start is None:
            return {"level": "warn", "text": "não há registro de supervisor (agente rodando sem serviço?)"}
        if last_stop is not None:
            return {"level": "warn", "text": "o supervisor foi encerrado"}
        pid = (last_start.get("data") or {}).get("pid")
        if pid and _pid_alive(pid) is False:
            return {"level": "crit", "text": "o supervisor deixou de existir sem se encerrar"}
        tail = [e for e in entries if e.get("event") in ("tamper_detected", "integrity_restored",
                                                         "agent_stopped_tamper")]
        if tail and tail[-1].get("event") != "integrity_restored":
            return {"level": "crit", "text": "adulteração detectada; agente parado"}
        return {"level": "ok", "text": "ativo"}

    def _timeline(self, now: float, entries: list[dict]) -> list[dict]:
        start_hour = int(now // 3600) * 3600 - (HOURS - 1) * 3600
        buckets = [{"start": start_hour + i * 3600, "info": 0, "susp": 0, "crit": 0,
                    "restarts": 0, "tamper": 0} for i in range(HOURS)]

        def slot(ts):
            i = int((ts - start_hour) // 3600)
            return buckets[i] if 0 <= i < HOURS else None
        for ts, sev in self._recent_alert_times(start_hour):
            b = slot(ts)
            if b:
                b[severity_class(sev)] += 1
        for e in entries:
            b = slot(_num(e.get("ts")))
            if not b:
                continue
            if e.get("event") in ("agent_exited", "agent_hung"):
                b["restarts"] += 1
            elif e.get("event") in ("tamper_detected", "agent_stopped_tamper"):
                b["tamper"] += 1
        return buckets

    @staticmethod
    def _audit_rows(entries: list[dict]) -> list[dict]:
        rows = []
        for e in entries[-MAX_AUDIT:][::-1]:
            data = e.get("data")
            try:
                text = json.dumps(data, ensure_ascii=False, sort_keys=True) if data else ""
            except (TypeError, ValueError):
                text = ""
            rows.append({"i": int(_num(e.get("i"))), "ts": _num(e.get("ts")),
                         "event": clean(e.get("event"), 60), "data": clean(text),
                         "supervisor": e.get("event") in _SUPERVISOR_EVENTS})
        return rows
