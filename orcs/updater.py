"""Auto-atualização com portão de validação.

Ideia central: o sistema aprende sozinho, mas um modelo novo só entra em
produção se passar nos testes. Isso evita dois riscos reais:
  1. Envenenamento: um atacante tenta "ensinar" o modelo que o malware é normal.
  2. Regressão: o modelo novo passa a gerar falsos positivos ou deixa de
     pegar ataques que o anterior pegava.

Regras de segurança:
  - O baseline só recebe dados de períodos de aprendizado (`learn`) ou
    falsos positivos confirmados pelo dono. Alertas NUNCA viram "normal" sozinhos.
  - Ataques confirmados servem como conjunto de TESTE (o modelo novo precisa
    continuar detectando) e não são usados para treinar o "normal".
  - Modelo anterior é mantido e há rollback.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np

from .detector import Detector
from .store import Store

MIN_BASELINE = 300          # amostras mínimas para treinar
MAX_FP_RATE = 0.03          # no máximo 3% de falso positivo no holdout normal
MIN_RECALL_CONFIRMED = 0.9  # precisa pegar >=90% dos ataques confirmados
MAX_BASELINE_DRIFT = 0.15   # não pode mudar >15% da taxa de anomalia vs. modelo atual


@dataclass
class UpdateResult:
    updated: bool
    reason: str
    version: int
    metrics: dict


def _split(X: np.ndarray, frac: float = 0.2, seed: int = 7):
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(X))
    cut = int(len(X) * (1 - frac))
    return X[idx[:cut]], X[idx[cut:]]


def try_update(store: Store, det: Detector) -> UpdateResult:
    rows = store.baseline_matrix()
    if len(rows) < MIN_BASELINE:
        return UpdateResult(False, f"baseline insuficiente ({len(rows)}/{MIN_BASELINE})",
                            det.version, {})
    X = np.array(rows, dtype=float)
    Xtr, Xho = _split(X)

    model, thr = Detector.build(Xtr)
    cand_scores = model.decision_function(Xho)
    fp_rate = float(np.mean(cand_scores < thr))

    metrics = {"n_train": int(len(Xtr)), "n_holdout": int(len(Xho)),
               "fp_rate": fp_rate}

    # 1) falso positivo no holdout normal
    if fp_rate > MAX_FP_RATE:
        return UpdateResult(False, f"rejeitado: falsos positivos {fp_rate:.1%} > {MAX_FP_RATE:.0%}",
                            det.version, metrics)

    # 2) ainda detecta ataques confirmados?
    conf = store.confirmed_features()
    if conf:
        C = np.array(conf, dtype=float)
        recall = float(np.mean(model.decision_function(C) < thr))
        metrics["recall_confirmed"] = recall
        if recall < MIN_RECALL_CONFIRMED:
            return UpdateResult(False,
                                f"rejeitado: detecta só {recall:.0%} dos ataques confirmados",
                                det.version, metrics)

    # 3) não mudar bruscamente o comportamento vs. modelo ativo
    if det.model is not None:
        old_rate = float(np.mean(det.is_anomaly(Xho)))
        drift = abs(old_rate - fp_rate)
        metrics["drift"] = drift
        if drift > MAX_BASELINE_DRIFT:
            return UpdateResult(False, f"rejeitado: deriva {drift:.1%} vs modelo atual",
                                det.version, metrics)

    # Aprovado: retreina com TODO o baseline e ativa.
    final_model, final_thr = Detector.build(X)
    v = det.register_candidate(final_model, final_thr, metrics)
    det.activate(v)
    return UpdateResult(True, f"modelo v{v} ativado", v, metrics)
