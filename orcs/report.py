"""Relatório de eficácia: o que o ORCS fez e o quanto dá para confiar nele, só com dados reais.

Lê o banco em modo somente leitura (``mode=ro``): nunca cria, altera nem apaga nada.

O que mede (a partir dos alertas que VOCÊ classificou no painel como "confirmado" ou "falso_positivo"):
  - volume de alertas por dia e por gravidade;
  - taxa de falsos alarmes entre os alertas classificados;
  - quais regras mais geram falso alarme (candidatas a ajuste);
  - quantos alertas ainda esperam classificação (sem isso, a taxa não vale);
  - se já é razoável ligar as respostas automáticas.

O que NÃO mede, e diz isso: a taxa de ataques reais que passaram sem alerta (recall). Isso só existe
com ataques conhecidos, e a ausência de alertas não prova ausência de ataques.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from .store import readonly_uri

SEVERE = 4                    # gravidade >= 4 conta como "relevante"
MIN_DAYS = 14.0               # tempo mínimo observado antes de ligar respostas automáticas
MIN_LABELED_SHARE = 0.90      # fração mínima dos alertas relevantes já classificada
MAX_FP_RATE = 0.10            # falsos alarmes aceitáveis entre os relevantes classificados
MAX_SEVERE_PER_DAY = 5.0      # mais que isso vira ruído que o dono não acompanha
MIN_LABELED = 10              # abaixo disso a taxa de falsos alarmes não é confiável
NOISY_MIN_LABELED = 5
NOISY_FP_RATE = 0.5


def _open_ro(home: Path):
    path = Path(home) / "orcs.db"
    if not path.is_file():
        return None
    # readonly_uri: mode=ro puro criaria -wal/-shm num banco WAL (ver store).
    db = sqlite3.connect(readonly_uri(path), uri=True, timeout=2, isolation_level=None)
    db.execute("PRAGMA query_only=ON")
    return db


def _rate(num: int, den: int):
    return None if den == 0 else num / den


def build_report(home, days: float = 30.0, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    rep: dict = {"window_days": days, "generated": now, "has_data": False}
    try:
        db = _open_ro(home)
    except sqlite3.Error as e:
        rep["error"] = f"não foi possível abrir o banco: {e.__class__.__name__}"
        return rep
    if db is None:
        rep["error"] = "ainda não há dados (o agente nunca rodou nesta pasta)"
        return rep
    try:
        start = now - days * 86400
        first = [x for x in (db.execute("SELECT MIN(ts) FROM alerts").fetchone()[0],
                             db.execute("SELECT MIN(ts) FROM baseline").fetchone()[0],
                             db.execute("SELECT MIN(ts) FROM actions").fetchone()[0]) if x is not None]
        if not first:
            rep["error"] = "ainda não há dados (nenhum alerta, aprendizado ou ação registrados)"
            return rep
        observed = max(0.0, (now - max(start, min(first))) / 86400.0)
        rows = db.execute("SELECT ts,rule,severity,verdict FROM alerts WHERE ts>=? AND ts<=?", (start, now)).fetchall()
        acts = db.execute("SELECT action, ok FROM actions WHERE ts>=? AND ts<=?", (start, now)).fetchall()
    finally:
        db.close()

    total = len(rows)
    sev = [r for r in rows if (r[2] or 0) >= SEVERE]
    by_sev: dict[int, int] = {}
    for _, _, s, _ in rows:
        by_sev[int(s or 0)] = by_sev.get(int(s or 0), 0) + 1

    def tally(sub):
        conf = sum(1 for r in sub if r[3] == "confirmado")
        fp = sum(1 for r in sub if r[3] == "falso_positivo")
        return {"total": len(sub), "confirmed": conf, "false_positive": fp,
                "pending": len(sub) - conf - fp, "labeled": conf + fp,
                "fp_rate": _rate(fp, conf + fp)}

    all_t, sev_t = tally(rows), tally(sev)
    per_day = (lambda n: None if observed < 1.0 else n / observed)

    rules: dict[str, list] = {}
    for _, rule, _, verdict in rows:
        rules.setdefault(rule or "?", []).append(("x", 0, 0, verdict))
    rule_rows = []
    for rule, sub in rules.items():
        t = tally(sub)
        t["rule"] = rule
        t["noisy"] = t["labeled"] >= NOISY_MIN_LABELED and (t["fp_rate"] or 0) >= NOISY_FP_RATE
        rule_rows.append(t)
    rule_rows.sort(key=lambda t: (-t["total"], t["rule"]))

    action_counts: dict[str, dict] = {}
    for a, ok in acts:
        d = action_counts.setdefault(a, {"ok": 0, "failed": 0})
        d["ok" if ok else "failed"] += 1

    rep.update({
        "has_data": True, "observed_days": observed, "alerts": all_t, "severe": sev_t,
        "by_severity": dict(sorted(by_sev.items())), "alerts_per_day": per_day(total),
        "severe_per_day": per_day(len(sev)), "rules": rule_rows[:15], "actions": action_counts,
        "recall": None,
    })
    rep["readiness"] = _readiness(rep)
    return rep


def _readiness(rep: dict) -> dict:
    """Decide se já é razoável ligar respostas automáticas. 'inconclusivo' nunca vira 'pronto'."""
    sev = rep["severe"]
    reasons_no, reasons_unknown = [], []
    if rep["observed_days"] < MIN_DAYS:
        reasons_no.append(f"só {rep['observed_days']:.0f} dia(s) observados; o mínimo é {MIN_DAYS:.0f}")
    if sev["total"] == 0:
        reasons_unknown.append("nenhum alerta relevante no período: sem alertas não há como medir falsos alarmes, "
                               "e isso não prova que não houve ataque")
    else:
        share = sev["labeled"] / sev["total"]
        if share < MIN_LABELED_SHARE:
            reasons_no.append(f"só {share:.0%} dos alertas relevantes foram classificados no painel "
                              f"(mínimo {MIN_LABELED_SHARE:.0%})")
        if sev["labeled"] < MIN_LABELED:
            reasons_unknown.append(f"{sev['labeled']} alerta(s) relevante(s) classificado(s); "
                                   f"abaixo de {MIN_LABELED} a taxa de falsos alarmes não é confiável")
        elif sev["fp_rate"] is not None and sev["fp_rate"] > MAX_FP_RATE:
            reasons_no.append(f"{sev['fp_rate']:.0%} de falsos alarmes entre os relevantes (máximo {MAX_FP_RATE:.0%})")
        pd = rep["severe_per_day"]
        if pd is not None and pd > MAX_SEVERE_PER_DAY:
            reasons_no.append(f"{pd:.1f} alertas relevantes por dia (máximo {MAX_SEVERE_PER_DAY:.0f})")
    if reasons_no:
        return {"status": "nao", "reasons": reasons_no + reasons_unknown}
    if reasons_unknown:
        return {"status": "inconclusivo", "reasons": reasons_unknown}
    return {"status": "pronto", "reasons": ["tempo, classificação e taxa de falsos alarmes dentro dos limites"]}


def _pct(x) -> str:
    return "n/d" if x is None else f"{x:.0%}"


def format_report(rep: dict) -> str:
    out = ["Relatório de eficácia do ORCS", f"Janela: últimos {rep['window_days']:.0f} dias", ""]
    if not rep.get("has_data"):
        out.append(rep.get("error", "sem dados"))
        return "\n".join(out)
    a, s = rep["alerts"], rep["severe"]
    out += [f"Tempo observado: {rep['observed_days']:.1f} dia(s)",
            f"Alertas: {a['total']} no total"
            + ("" if rep["alerts_per_day"] is None else f" ({rep['alerts_per_day']:.1f} por dia)"),
            "  por gravidade: " + (", ".join(f"{k}: {v}" for k, v in rep["by_severity"].items()) or "nenhum"),
            f"Relevantes (gravidade {SEVERE}+): {s['total']}",
            f"  classificados: {s['labeled']} (confirmados {s['confirmed']}, falsos alarmes {s['false_positive']}); "
            f"aguardando: {s['pending']}",
            f"  taxa de falsos alarmes: {_pct(s['fp_rate'])}"
            + ("  (poucos dados: não confiável)" if 0 < s["labeled"] < MIN_LABELED else ""),
            f"Todos os alertas: {a['labeled']} classificados, {a['pending']} aguardando; "
            f"falsos alarmes {_pct(a['fp_rate'])}", ""]
    noisy = [r for r in rep["rules"] if r["noisy"]]
    if noisy:
        out.append("Regras que mais geram falso alarme (candidatas a ajuste):")
        out += [f"  - {r['rule']}: {r['false_positive']} de {r['labeled']} classificados" for r in noisy]
        out.append("")
    if rep["actions"]:
        out.append("Ações automáticas: " + "; ".join(
            f"{k}: {v['ok']} ok, {v['failed']} falha(s)" for k, v in sorted(rep["actions"].items())))
        out.append("")
    out.append("Ataques que passaram sem alerta (recall): NÃO MEDIDO. Só se mede com ataques conhecidos; "
               "a ausência de alertas não prova ausência de ataques.")
    r = rep["readiness"]
    label = {"pronto": "PRONTO", "nao": "AINDA NÃO", "inconclusivo": "INCONCLUSIVO"}[r["status"]]
    out += ["", f"Ligar respostas automáticas (suspender processo / isolar rede)? {label}"]
    out += [f"  - {x}" for x in r["reasons"]]
    return "\n".join(out)


def report_json(rep: dict) -> str:
    return json.dumps(rep, ensure_ascii=False, indent=2, sort_keys=True)
