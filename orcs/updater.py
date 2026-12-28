"""Auto-atualização com portão de validação e quarentena (shadow).

Ideia central: o sistema aprende sozinho, mas um modelo novo só entra em
produção se passar nos testes. Isso evita dois riscos reais:
  1. Envenenamento: um atacante tenta "ensinar" o modelo que o malware é normal.
  2. Regressão: o modelo novo passa a gerar falsos positivos ou deixa de
     pegar ataques que o anterior pegava.

Regras de segurança:
  - O baseline só recebe dados de períodos de aprendizado (`learn`, já filtrado
    no agente) ou falsos positivos confirmados pelo dono. Alertas NUNCA viram
    "normal" sozinhos.
  - Ataques confirmados servem como conjunto de TESTE (o modelo novo precisa
    continuar detectando) e não são usados para treinar o "normal".
  - Split TEMPORAL: treina no baseline antigo e valida no mais recente
    (``baseline_matrix`` devolve ordem cronológica). Split aleatório por linha
    vazaria snapshots quase-duplicados do mesmo processo entre treino e holdout
    e inflaria as métricas.
  - Ativa-se EXATAMENTE o modelo validado (treinado nos ~80% antigos). Nada de
    retreinar em 100% depois de validar: o modelo que entra é o que foi medido.
    O preço honesto: o holdout recente só entra no treino do próximo candidato.
  - Deriva máxima de 3 pontos percentuais por atualização E teto acumulado
    (``MAX_CUMULATIVE_DRIFT`` por janela de ``DRIFT_WINDOW_S``): deriva pequena
    repetida toda hora não anda sem limite.
  - Modelo anterior é mantido e há rollback.

Quarentena (shadow), quando já há modelo ativo:
  candidato validado é gravado/assinado e registrado no estado do store
  (``shadow_model``: versão, desde quando, métricas), mas NÃO ativa. Numa
  chamada posterior, após ``shadow_s`` (padrão 24h), ele é REVALIDADO contra o
  baseline/confirmed atuais (FP no holdout recente, recall, deriva e teto
  acumulado) e só então ativa — o mesmo artefato assinado, sem retreinar.
  Se a revalidação falhar, o candidato é descartado (sai da quarentena) e o
  próximo ``try_update`` treina outro. Enquanto a quarentena não vence,
  ``try_update`` não treina candidato novo (não empilha versões nem reinicia o
  relógio). Sem modelo ativo (primeiro aprendizado) não há quarentena: ativa
  direto, senão a IA nunca ligaria. O relógio é injetável (``now``, segundos
  epoch) para teste; em produção é ``time.time()`` porque o estado persiste
  entre reinícios do agente.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

import numpy as np
import sklearn

from .detector import Detector
from .features import FEATURE_META, FEATURE_NAMES
from .signing import SignatureError
from .store import Store

MIN_BASELINE = 300          # amostras mínimas para treinar
MAX_FP_RATE = 0.03          # no máximo 3% de falso positivo no holdout normal
MIN_RECALL_CONFIRMED = 0.9  # precisa pegar >=90% dos ataques confirmados
MAX_BASELINE_DRIFT = 0.03   # deriva máxima por atualização: 3 pontos percentuais
MAX_CUMULATIVE_DRIFT = 0.09  # teto acumulado de deriva aceita por janela
DRIFT_WINDOW_S = 7 * 86400  # janela do teto acumulado (relógio injetável)
SHADOW_S = 24 * 3600        # quarentena do candidato quando já há modelo ativo
HOLDOUT_FRAC = 0.2          # fração mais recente do baseline = holdout temporal

_SHADOW_KEY = "shadow_model"
_DRIFT_KEY = "drift_budget"


@dataclass
class UpdateResult:
    updated: bool               # True só quando um modelo foi ATIVADO nesta chamada
    reason: str
    version: int                # versão ativa ao fim da chamada
    metrics: dict = field(default_factory=dict)
    shadow_version: int = 0     # candidato em quarentena (0 = nenhum)


def _valid_rows(rows) -> list[list[float]]:
    """Só linhas com o schema atual de features e números finitos. Linha velha/
    corrompida (outra largura, NaN, texto) não quebra o treino nem entra nele."""
    out = []
    for r in rows or []:
        if not isinstance(r, (list, tuple)) or len(r) != len(FEATURE_NAMES):
            continue
        if any(isinstance(x, bool) or not isinstance(x, (int, float))
               or not math.isfinite(x) for x in r):
            continue
        out.append([float(x) for x in r])
    return out


def _split_temporal(X: np.ndarray, frac: float = HOLDOUT_FRAC):
    """Treino = passado, holdout = trecho mais recente (X já cronológico)."""
    cut = int(len(X) * (1 - frac))
    cut = min(max(cut, 1), len(X) - 1)
    return X[:cut], X[cut:]


def shadow_pending(store: Store) -> dict | None:
    """Estado da quarentena, ou None. O agente usa para não deixar o candidato
    esperando para sempre numa máquina sem alertas novos."""
    state = store.get_state(_SHADOW_KEY)
    if isinstance(state, dict) and isinstance(state.get("version"), int) \
            and isinstance(state.get("since"), (int, float)):
        return state
    return None


def _drift_budget(store: Store, now: float) -> dict:
    state = store.get_state(_DRIFT_KEY)
    if not isinstance(state, dict) or not isinstance(state.get("total"), (int, float)) \
            or not isinstance(state.get("window_start"), (int, float)) \
            or now - float(state["window_start"]) >= DRIFT_WINDOW_S \
            or now < float(state["window_start"]):
        return {"window_start": now, "total": 0.0}
    return {"window_start": float(state["window_start"]), "total": float(state["total"])}


def _evaluate(store: Store, det: Detector, model, thr: float, Xho: np.ndarray,
              now: float) -> tuple[dict, str]:
    """Portão de validação. Devolve (métricas, motivo_de_rejeição ou '')."""
    cand_scores = model.decision_function(Xho)
    fp_rate = float(np.mean(cand_scores < thr))
    metrics = {"n_holdout": int(len(Xho)), "fp_rate": fp_rate,
               **FEATURE_META,
               "sklearn_version": sklearn.__version__}
    if fp_rate > MAX_FP_RATE:
        return metrics, f"falsos positivos {fp_rate:.1%} > {MAX_FP_RATE:.0%}"
    conf = _valid_rows(store.confirmed_features())
    if conf:
        C = np.array(conf, dtype=float)
        recall = float(np.mean(model.decision_function(C) < thr))
        metrics["recall_confirmed"] = recall
        metrics["n_confirmed"] = int(len(C))
        if recall < MIN_RECALL_CONFIRMED:
            return metrics, f"detecta só {recall:.0%} dos ataques confirmados"
    if det.model is not None:
        old_rate = float(np.mean(det.is_anomaly(Xho)))
        drift = abs(old_rate - fp_rate)
        budget = _drift_budget(store, now)
        metrics["drift"] = drift
        metrics["cumulative_drift"] = budget["total"] + drift
        if drift > MAX_BASELINE_DRIFT:
            return metrics, (f"deriva {drift:.1%} vs modelo atual "
                             f"(máx {MAX_BASELINE_DRIFT:.0%} por atualização)")
        if budget["total"] + drift > MAX_CUMULATIVE_DRIFT:
            return metrics, (f"deriva acumulada {budget['total'] + drift:.1%} na janela "
                             f"de {DRIFT_WINDOW_S // 86400} dias "
                             f"(máx {MAX_CUMULATIVE_DRIFT:.0%})")
    return metrics, ""


def _charge_drift(store: Store, metrics: dict, now: float):
    """Contabiliza a deriva no momento da ATIVAÇÃO (quando o comportamento muda)."""
    drift = float(metrics.get("drift") or 0.0)
    if drift <= 0:
        return
    budget = _drift_budget(store, now)
    store.set_state(_DRIFT_KEY, {"window_start": budget["window_start"],
                                 "total": budget["total"] + drift})


def _try_activate_shadow(store: Store, det: Detector, shadow: dict, now: float,
                         shadow_s: float) -> UpdateResult:
    version = int(shadow["version"])
    since = float(shadow["since"])
    metrics = dict(shadow.get("metrics") or {})
    metrics.update({"shadow_version": version, "shadow_since": since,
                    "shadow_until": since + shadow_s})
    if det.model is not None and version <= det.version:
        store.delete_state(_SHADOW_KEY)     # já ativo ou superado: estado velho
        return UpdateResult(False, f"candidato v{version} já superado; quarentena limpa",
                            det.version, metrics)
    if det.model is not None and now - since < shadow_s:
        wait_h = (since + shadow_s - now) / 3600
        return UpdateResult(
            False,
            f"modelo v{version} em quarentena (shadow) por mais {wait_h:.1f}h; "
            f"o ativo segue v{det.version}",
            det.version, metrics, shadow_version=version)
    # Quarentena vencida (ou não há modelo ativo): revalida contra os dados de
    # HOJE antes de ativar o artefato assinado. Sem baseline suficiente agora,
    # mantém a quarentena em vez de descartar/ativar no escuro.
    rows = _valid_rows(store.baseline_matrix())
    if len(rows) < MIN_BASELINE:
        return UpdateResult(
            False,
            f"modelo v{version} aguardando baseline p/ revalidar "
            f"({len(rows)}/{MIN_BASELINE}); segue em quarentena",
            det.version, metrics, shadow_version=version)
    try:
        model, thr, _meta = det.load_candidate(version)
    except SignatureError as e:
        store.delete_state(_SHADOW_KEY)
        return UpdateResult(False, f"candidato v{version} descartado: {e}",
                            det.version, metrics)
    X = np.array(rows, dtype=float)
    _Xtr, Xho = _split_temporal(X)
    fresh, rejection = _evaluate(store, det, model, thr, Xho, now)
    metrics.update(fresh)
    if rejection:
        store.delete_state(_SHADOW_KEY)
        return UpdateResult(False, f"candidato v{version} rejeitado na revalidação: {rejection}",
                            det.version, metrics)
    det.activate(version)                   # ativa EXATAMENTE o artefato validado
    store.delete_state(_SHADOW_KEY)
    _charge_drift(store, metrics, now)
    return UpdateResult(True, f"modelo v{version} ativado após quarentena", version, metrics)


def try_update(store: Store, det: Detector, now: float | None = None,
               shadow_s: float = SHADOW_S) -> UpdateResult:
    """Treina/valida um candidato e ativa, quarentena ou rejeita (ver docstring
    do módulo). ``now`` (epoch) e ``shadow_s`` são injetáveis para teste."""
    now = time.time() if now is None else float(now)
    shadow = shadow_pending(store)
    if shadow is not None:
        return _try_activate_shadow(store, det, shadow, now, shadow_s)
    if store.get_state(_SHADOW_KEY) is not None:
        store.delete_state(_SHADOW_KEY)     # estado corrompido não trava o updater

    raw_rows = store.baseline_matrix()
    rows = _valid_rows(raw_rows)
    if len(rows) < MIN_BASELINE:
        return UpdateResult(False, f"baseline insuficiente ({len(rows)}/{MIN_BASELINE})",
                            det.version, {"n_baseline": len(rows),
                                          "n_invalid": len(raw_rows) - len(rows)})
    X = np.array(rows, dtype=float)         # cronológico: antigo -> recente
    Xtr, Xho = _split_temporal(X)
    model, thr = Detector.build(Xtr)
    metrics, rejection = _evaluate(store, det, model, thr, Xho, now)
    metrics.update({"n_train": int(len(Xtr)), "split": "temporal",
                    "n_baseline": int(len(rows)),
                    "n_invalid": int(len(raw_rows) - len(rows))})
    if rejection:
        return UpdateResult(False, f"rejeitado: {rejection}", det.version, metrics)

    # Aprovado: grava/assina EXATAMENTE o modelo validado (sem retreinar em 100%).
    v = det.register_candidate(model, thr, metrics)
    if det.model is None:
        det.activate(v)                     # primeiro modelo: sem quarentena
        _charge_drift(store, metrics, now)
        return UpdateResult(True, f"modelo v{v} ativado", v, metrics)
    store.set_state(_SHADOW_KEY, {"version": v, "since": now, "metrics": metrics,
                                  "base_version": det.version})
    metrics = {**metrics, "shadow_version": v, "shadow_since": now,
               "shadow_until": now + shadow_s}
    return UpdateResult(
        False,
        f"modelo v{v} validado e em quarentena (shadow) por {shadow_s / 3600:.0f}h; "
        f"o ativo segue v{det.version}",
        det.version, metrics, shadow_version=v)
