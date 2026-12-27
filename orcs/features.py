"""Transforma ProcInfo em vetor numérico para o modelo de IA."""
from __future__ import annotations

import math

import numpy as np

from .collector import ProcInfo
from .rules import SUSPICIOUS_DIRS, SUSPICIOUS_PORTS

FEATURE_NAMES = [
    "cpu", "mem_pct", "n_conns", "n_remote_ips", "n_threads",
    "log_age", "in_suspicious_dir", "suspicious_port", "cmd_len", "name_entropy",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def vectorize(p: ProcInfo) -> list[float]:
    return [
        p.cpu,
        p.mem_pct,
        float(p.n_conns),
        float(p.n_remote_ips),
        float(p.n_threads),
        math.log1p(p.age_s),
        1.0 if p.exe and SUSPICIOUS_DIRS.search(p.exe) else 0.0,
        1.0 if set(p.remote_ports) & SUSPICIOUS_PORTS else 0.0,
        float(len(p.cmdline)),
        _entropy(p.name),
    ]


def matrix(procs: list[ProcInfo]) -> np.ndarray:
    if not procs:
        return np.empty((0, len(FEATURE_NAMES)))
    return np.array([vectorize(p) for p in procs], dtype=float)
