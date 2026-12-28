"""Detector de anomalias (IsolationForest) com modelos versionados e ASSINADOS.

Regra de ouro: nenhum byte de modelo chega ao ``joblib``/``pickle`` antes de a assinatura ser
verificada, e a verificação usa exatamente os bytes que serão carregados. O limiar de detecção
(``threshold``) mora no arquivo de metadados, que também é assinado: editá-lo para "cegar" o
detector invalida a assinatura.

Arquivos por versão N:  model_vN.joblib, meta_vN.json, model_vN.sig (a assinatura é gravada por
último: uma versão sem .sig nunca vale). ``current.json`` é um ponteiro assinado para a versão
ativa; se ele sumir ou for forjado, o detector volta sozinho para a versão válida mais nova e
registra um evento de integridade (``integrity_events``) para o agente alertar.
"""
from __future__ import annotations

import io
import json
import math
import re
import time
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from . import modelstore as ms
from .features import FEATURE_META, FEATURE_NAMES, FeatureSchemaError, require_compatible_meta
from .signing import (KeyRing, SignatureError, atomic_write, b64d, b64e, model_message,
                      pointer_message, read_regular_file, sha256_hex)

MAX_MODEL_BYTES = 256 * 1024 * 1024

# Abaixo disto, pontuar com n_jobs=-1 custa mais em coordenação do joblib
# (pool de threads a cada ciclo de 5s) do que a floresta em si: a matriz do
# ciclo tem centenas de linhas. Matriz grande (validação do updater, que usa
# o modelo candidato direto) continua paralela. Só muda o objeto em memória;
# o modelo assinado em disco não é tocado, e o resultado é idêntico
# (decision_function é determinístico para a floresta já treinada).
SCORE_SINGLE_THREAD_MAX_ROWS = 2000


class Detector:
    def __init__(self, models_dir, keyring: KeyRing | None = None):
        self.dir = Path(models_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.keys = keyring or KeyRing(self.dir.parent / "keys")
        self.model = None
        self.version = 0
        self.threshold = -0.15  # só vale com modelo carregado; vem do meta assinado
        self.integrity_events: list[str] = []
        self._load_current()

    # ---------------------------------------------------------------- caminhos
    def _path(self, kind: str, version: int) -> Path:
        return {"model": ms.model_path, "meta": ms.meta_path, "sig": ms.sig_path}[kind](self.dir, version)

    def _versions_on_disk(self) -> list[int]:
        return ms.versions_on_disk(self.dir)

    def latest_version_on_disk(self) -> int:
        return ms.latest_version_on_disk(self.dir)

    def drain_events(self) -> list[str]:
        """Entrega (e esvazia) os eventos de integridade, para o agente alertar."""
        ev, self.integrity_events = self.integrity_events, []
        return ev

    # ---------------------------------------------------------------- verificação
    def _read_verified(self, version: int):
        """Devolve (modelo, meta, sha256 do meta) SÓ se tudo estiver assinado e íntegro."""
        model_bytes, meta, meta_sha = ms.verify_bundle(self.dir, self.keys, version, MAX_MODEL_BYTES)
        # Schema de features v2 mudou a ESCALA dos valores (mesmos nomes): modelo
        # legado (sem feature_schema_version) pontuaria vetor novo errado em
        # silêncio. Recusa ANTES do pickle; IA desliga e o baseline é reaprendido.
        try:
            require_compatible_meta(meta)
        except FeatureSchemaError as e:
            raise SignatureError(f"modelo v{version} incompatível: {e}") from e
        # Só agora (assinatura válida) os bytes chegam ao pickle.
        return joblib.load(io.BytesIO(model_bytes)), meta, meta_sha

    def load_candidate(self, version: int):
        """Carrega (modelo, threshold, meta) de uma versão SEM ativá-la.

        Usado pelo updater para revalidar o candidato em quarentena (shadow)
        antes de ativar. Mesma regra de ouro: assinatura verificada antes do
        pickle; versão adulterada levanta SignatureError."""
        model, meta, _ = self._read_verified(version)
        return model, float(meta["threshold"]), meta

    def _read_pointer(self):
        return ms.read_pointer(self.dir)

    def _load_current(self):
        self.model, self.version = None, 0
        versions = self._versions_on_disk()
        ptr, ptr_version = None, None
        try:
            ptr = self._read_pointer()
            if ptr is None:
                if versions:
                    self.integrity_events.append(
                        "o ponteiro do modelo ativo sumiu; usando a versão válida mais recente")
            elif isinstance(ptr.get("version"), int) and not isinstance(ptr.get("version"), bool):
                ptr_version = ptr["version"]
            else:
                self.integrity_events.append("ponteiro do modelo sem versão válida")
        except SignatureError as e:
            self.integrity_events.append(f"ponteiro do modelo inválido: {e}")

        # 1) o ponteiro assinado escolhe a versão ativa (é assim que um rollback persiste)
        if ptr_version is not None:
            try:
                model, meta, meta_sha = self._read_verified(ptr_version)
                self.keys.verify(str(ptr["key_id"]), pointer_message(ptr_version, meta_sha),
                                 b64d(ptr["sig"]))
                self.model, self.version = model, ptr_version
                self.threshold = float(meta["threshold"])
                return
            except (SignatureError, KeyError, TypeError, ValueError) as e:
                self.integrity_events.append(f"ponteiro/modelo v{ptr_version} rejeitado: {e}")
        # 2) sem ponteiro válido: a versão válida mais nova. O limiar vem do meta assinado, então
        #    um ponteiro forjado jamais consegue mudar o comportamento do detector.
        order = versions
        for v in order:
            try:
                model, meta, _ = self._read_verified(v)
            except SignatureError as e:
                self.integrity_events.append(f"modelo v{v} rejeitado: {e}")
                continue
            self.model, self.version, self.threshold = model, v, float(meta["threshold"])
            return
        if versions:
            self.integrity_events.append(
                "nenhum modelo válido encontrado: a detecção por IA está desligada "
                "(as regras continuam ativas)")

    # ---------------------------------------------------------------- escrita
    def register_candidate(self, model, threshold: float, metrics: dict) -> int:
        """Grava e ASSINA uma nova versão. Ainda não a ativa."""
        v = self.latest_version_on_disk() + 1
        buf = io.BytesIO()
        joblib.dump(model, buf)
        model_bytes = buf.getvalue()
        # feature_names + versão do sklearn vão no meta ASSINADO: reordenar
        # FEATURE_NAMES ou trocar o sklearn não muda a pontuação em silêncio
        # (o carregamento confere o schema; a versão fica registrada p/ diagnóstico).
        meta = {**metrics, "version": v, "threshold": float(threshold), "ts": time.time(),
                **FEATURE_META,
                "sklearn_version": sklearn.__version__}
        meta_bytes = json.dumps(meta, indent=2, sort_keys=True).encode("utf-8")
        kid, sig = self.keys.sign(
            model_message(v, sha256_hex(model_bytes), sha256_hex(meta_bytes)))
        atomic_write(self._path("model", v), model_bytes, 0o644)
        atomic_write(self._path("meta", v), meta_bytes, 0o644)
        atomic_write(self._path("sig", v),
                     json.dumps({"version": v, "key_id": kid, "sig": b64e(sig)}).encode(), 0o644)
        return v

    def activate(self, version: int):
        """Ativa uma versão (só se ela passar na verificação). Levanta SignatureError."""
        model, meta, meta_sha = self._read_verified(version)
        kid, sig = self.keys.sign(pointer_message(version, meta_sha))
        atomic_write(self.dir / "current.json",
                     json.dumps({"version": version, "key_id": kid, "sig": b64e(sig)}).encode(),
                     0o644)
        self.model, self.version, self.threshold = model, version, float(meta["threshold"])

    def rollback(self) -> bool:
        """Volta para a versão VÁLIDA anterior (versões adulteradas são puladas)."""
        for v in self._versions_on_disk():
            if v < self.version:
                try:
                    self.activate(v)
                    return True
                except SignatureError as e:
                    self.integrity_events.append(f"modelo v{v} rejeitado no rollback: {e}")
        return False

    # ---------------------------------------------------------------- treino e inferência
    @staticmethod
    def build(X: np.ndarray, contamination: float = 0.01) -> tuple:
        model = make_pipeline(
            StandardScaler(),
            IsolationForest(n_estimators=200, contamination=contamination,
                            random_state=42, n_jobs=-1),
        )
        model.fit(X)
        scores = model.decision_function(X)
        # limiar: percentil baixo do comportamento normal conhecido
        threshold = float(np.percentile(scores, 1.0))
        return model, threshold

    def _forest(self):
        """A IsolationForest dentro do pipeline (ou o próprio modelo, se for
        uma floresta solta). None se a estrutura for outra — aí não mexe."""
        steps = getattr(self.model, "steps", None)
        est = steps[-1][1] if steps else self.model
        return est if hasattr(est, "n_jobs") and hasattr(est, "estimators_") else None

    def score(self, X: np.ndarray) -> np.ndarray:
        if self.model is None or len(X) == 0:
            return np.zeros(len(X))
        forest = self._forest()
        if forest is not None:
            # n_jobs original guardado NA floresta: trocar de modelo
            # (activate/rollback) não herda o ajuste do modelo anterior.
            if not hasattr(forest, "_orcs_n_jobs"):
                forest._orcs_n_jobs = forest.n_jobs
            forest.n_jobs = (1 if len(X) < SCORE_SINGLE_THREAD_MAX_ROWS
                             else forest._orcs_n_jobs)
        return self.model.decision_function(X)

    def is_anomaly(self, X: np.ndarray) -> np.ndarray:
        return self.score(X) < self.threshold
