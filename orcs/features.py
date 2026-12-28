"""Transforma ProcInfo em vetor numérico para o modelo de IA.

Schema das features (P1.9)
--------------------------
``FEATURE_NAMES`` mantém os mesmos 10 nomes/ordem da v1, mas os VALORES mudaram
de escala na v2 (log/clip, idade com piso/teto, cmd_len/entropia amortecidos em
processo curto). Mesma dimensionalidade, semântica diferente: modelo treinado
na v1 pontuaria errado em silêncio sobre vetores v2. Por isso o schema é
versionado e o meta do modelo precisa carregar ``FEATURE_META``:

* quem GRAVA modelo (detector.register_candidate / updater) deve mesclar
  ``FEATURE_META`` no meta assinado;
* quem CARREGA deve chamar ``require_compatible_meta(meta)`` e, se levantar
  ``FeatureSchemaError``, recusar o modelo com evento de integridade (IA
  desligada, regras seguem) — nunca pontuar com schema divergente;
* baseline gravado na v1 não pode treinar modelo v2 (vetores de outra escala):
  ao migrar, o baseline antigo deve ser descartado/reaprendido.

Meta sem ``feature_schema_version`` é tratado como v1 (incompatível).

Por que processo curto legítimo virava anomalia: snapshot a cada poucos
segundos super-representa processo longevo no baseline; git/compilador nasce,
trabalha com CPU/cmdline longa e morre — idade baixa + cmd_len alto =
"anômalo" sistemático. Correções aqui: idade com piso (abaixo de 2 min é tudo
"novo", sem gradiente), teto de 7 dias, e cmd_len/name_entropy com teto mais
baixo enquanto o processo é jovem. Multiplicar feature por constante NÃO
reduziria peso (o StandardScaler do pipeline cancela escala linear); o que
funciona é compressão não-linear (log/clip) e teto condicional, que é o que
está implementado. Regras heurísticas não são afetadas: comando codificado e
minerador continuam disparando por regra, não pela IA.
"""
from __future__ import annotations

import math

import numpy as np

from .collector import ProcInfo
from .feature_schema import FEATURE_SCHEMA_VERSION
from .rules import SUSPICIOUS_PORTS, in_suspicious_exec_dir

FEATURE_NAMES = [
    "cpu", "mem_pct", "n_conns", "n_remote_ips", "n_threads",
    "log_age", "in_suspicious_dir", "suspicious_port", "cmd_len", "name_entropy",
]

# v1: valores crus (cpu/mem/contagens/cmd_len lineares, log1p(idade) sem teto).
# v2: log/clip em tudo, idade com piso/teto, cmd_len/entropia amortecidos no jovem.
FEATURE_META = {
    "feature_schema_version": FEATURE_SCHEMA_VERSION,
    "feature_names": list(FEATURE_NAMES),
}


class FeatureSchemaError(ValueError):
    """Modelo/meta de outro schema de features: recusar, não pontuar."""


def is_compatible_meta(meta) -> bool:
    if not isinstance(meta, dict):
        return False
    return (meta.get("feature_schema_version") == FEATURE_SCHEMA_VERSION
            and meta.get("feature_names") == FEATURE_NAMES)


def require_compatible_meta(meta) -> None:
    """Levanta FeatureSchemaError se o meta não é do schema atual.

    O chamador (detector) deve transformar isso em evento de integridade e
    seguir sem IA — modelo antigo incompatível nunca pontua vetor novo."""
    if is_compatible_meta(meta):
        return
    got = meta.get("feature_schema_version") if isinstance(meta, dict) else None
    raise FeatureSchemaError(
        f"modelo com schema de features v{got if got is not None else '1 (sem versão)'}; "
        f"o código atual usa v{FEATURE_SCHEMA_VERSION} — modelo recusado, "
        "reaprender baseline e retreinar")


_AGE_FLOOR_S = 120.0                 # abaixo disso é só "novo" (git, compilador)
_AGE_CAP_S = 7 * 24 * 3600.0         # acima de uma semana, idade não distingue mais
_YOUNG_S = 180.0                     # janela em que cmd_len/entropia são amortecidos
_YOUNG_CMD_CAP = math.log1p(200)     # cmdline longa de build não é anomalia por si
_YOUNG_ENTROPY_CAP = 2.75            # nome comum fica abaixo; nome aleatório longo, não


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def _log_clip(value: float, cap: float) -> float:
    return math.log1p(min(max(float(value or 0.0), 0.0), cap))


def vectorize(p: ProcInfo) -> list[float]:
    age = min(max(float(p.age_s or 0.0), _AGE_FLOOR_S), _AGE_CAP_S)
    cmd_len = _log_clip(len(p.cmdline or ""), 4000)
    entropy = _entropy(p.name or "")
    if (p.age_s or 0.0) < _YOUNG_S:
        cmd_len = min(cmd_len, _YOUNG_CMD_CAP)
        entropy = min(entropy, _YOUNG_ENTROPY_CAP)
    return [
        _log_clip(p.cpu, 400.0),                    # cpu_percent passa de 100 em multicore
        _log_clip(p.mem_pct, 100.0),
        _log_clip(p.n_conns, 1000),
        _log_clip(p.n_remote_ips, 1000),
        _log_clip(p.n_threads, 2000),
        math.log1p(age),
        # App legítimo na pasta esperada do AppData não é suspeito nem p/ a IA
        # (mesma isenção da regra; impostor fora da pasta continua 1.0).
        1.0 if in_suspicious_exec_dir(p.exe or "") else 0.0,
        1.0 if set(p.remote_ports) & SUSPICIOUS_PORTS else 0.0,
        cmd_len,
        entropy,
    ]


def matrix(procs: list[ProcInfo]) -> np.ndarray:
    if not procs:
        return np.empty((0, len(FEATURE_NAMES)))
    return np.array([vectorize(p) for p in procs], dtype=float)
