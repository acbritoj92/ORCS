"""Verificação de modelos assinados SEM carregar o pickle.

Fica separado do ``detector`` de propósito: aqui não se importa scikit-learn nem se executa
``joblib.load``. Quem só precisa SABER se há um modelo íntegro (o painel, a linha de comando)
usa isto e nunca corre o risco de executar código de um arquivo adulterado. O ``Detector`` usa
as mesmas funções e só então carrega o modelo, a partir dos bytes que acabaram de ser verificados.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

from .signing import (KeyRing, SignatureError, b64d, pointer_message, read_regular_file,
                      model_message, sha256_hex)

DEFAULT_MAX_MODEL_BYTES = 256 * 1024 * 1024
MAX_META_BYTES = 1024 * 1024
MAX_SMALL_BYTES = 16 * 1024
_MODEL_FILE = re.compile(r"model_v(\d{1,9})\.joblib")
_META_FILE = re.compile(r"meta_v(\d{1,9})\.json")


def model_path(directory, version: int) -> Path:
    return Path(directory) / f"model_v{version}.joblib"


def meta_path(directory, version: int) -> Path:
    return Path(directory) / f"meta_v{version}.json"


def sig_path(directory, version: int) -> Path:
    return Path(directory) / f"model_v{version}.sig"


def versions_on_disk(directory) -> list[int]:
    """Versões que têm arquivo de modelo, da mais nova para a mais antiga."""
    out = set()
    for p in Path(directory).iterdir():
        m = _MODEL_FILE.fullmatch(p.name)
        if m:
            out.add(int(m.group(1)))
    return sorted(out, reverse=True)


def latest_version_on_disk(directory) -> int:
    found = set(versions_on_disk(directory))
    for p in Path(directory).glob("meta_v*.json"):
        m = _META_FILE.fullmatch(p.name)
        if m:
            found.add(int(m.group(1)))
    return max(found, default=0)


def verify_bundle(directory, keys: KeyRing, version: int,
                  max_model_bytes: int = DEFAULT_MAX_MODEL_BYTES):
    """Confere assinatura e metadados da versão. Devolve (bytes do modelo, meta, sha256 do meta).
    Levanta SignatureError em QUALQUER problema. Nada é desserializado aqui."""
    try:
        model_bytes = read_regular_file(model_path(directory, version), max_model_bytes)
        meta_bytes = read_regular_file(meta_path(directory, version), MAX_META_BYTES)
        sig = json.loads(read_regular_file(sig_path(directory, version), MAX_SMALL_BYTES))
        if not isinstance(sig, dict) or sig.get("version") != version:
            raise SignatureError("a assinatura é de outra versão")
        keys.verify(str(sig["key_id"]),
                    model_message(version, sha256_hex(model_bytes), sha256_hex(meta_bytes)),
                    b64d(sig["sig"]))
        meta = json.loads(meta_bytes)
        thr = meta.get("threshold")
        if meta.get("version") != version or isinstance(thr, bool) \
                or not isinstance(thr, (int, float)) or not math.isfinite(thr):
            raise SignatureError("metadados inconsistentes")
    except SignatureError:
        raise
    except FileNotFoundError as e:
        raise SignatureError(f"arquivo ausente: {Path(e.filename).name}") from e
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SignatureError(f"modelo v{version} ilegível: {e}") from e
    return model_bytes, meta, sha256_hex(meta_bytes)


def read_pointer(directory):
    """O ponteiro (ainda NÃO verificado) ou None se não existir."""
    try:
        data = read_regular_file(Path(directory) / "current.json", MAX_SMALL_BYTES)
    except FileNotFoundError:
        return None
    try:
        ptr = json.loads(data)
    except ValueError as e:
        raise SignatureError(f"ponteiro ilegível: {e}") from e
    if not isinstance(ptr, dict):
        raise SignatureError("ponteiro inválido")
    return ptr


def verify_pointer(keys: KeyRing, ptr: dict, version: int, meta_sha: str) -> None:
    try:
        keys.verify(str(ptr["key_id"]), pointer_message(version, meta_sha), b64d(ptr["sig"]))
    except (KeyError, TypeError, ValueError) as e:
        raise SignatureError(f"ponteiro sem assinatura válida: {e}") from e


def summarize(directory, keys: KeyRing, max_model_bytes: int = DEFAULT_MAX_MODEL_BYTES) -> dict:
    """Situação dos modelos para exibição, com a MESMA regra de escolha do Detector:
    o ponteiro assinado manda; sem ele, vale a versão válida mais nova."""
    directory = Path(directory)
    result = {"active": None, "versions": [], "events": []}
    if not directory.is_dir():
        return result
    versions = versions_on_disk(directory)
    ptr = ptr_version = None
    try:
        ptr = read_pointer(directory)
        if ptr is None:
            if versions:
                result["events"].append("o ponteiro do modelo ativo sumiu")
        elif isinstance(ptr.get("version"), int) and not isinstance(ptr.get("version"), bool):
            ptr_version = ptr["version"]
        else:
            result["events"].append("ponteiro do modelo sem versão válida")
    except SignatureError as e:
        result["events"].append(f"ponteiro do modelo inválido: {e}")

    pointer_ok = False
    best_valid = None
    for v in versions:
        try:
            _, meta, meta_sha = verify_bundle(directory, keys, v, max_model_bytes)
        except SignatureError as e:
            result["versions"].append({"version": v, "ok": False, "reason": str(e)})
            result["events"].append(f"modelo v{v} rejeitado: {e}")
            continue
        result["versions"].append({"version": v, "ok": True, "threshold": float(meta["threshold"]),
                                   "ts": meta.get("ts")})
        if best_valid is None:
            best_valid = v
        if ptr is not None and v == ptr_version:
            try:
                verify_pointer(keys, ptr, v, meta_sha)
                pointer_ok = True
            except SignatureError as e:
                result["events"].append(f"ponteiro do modelo inválido: {e}")
    if pointer_ok:
        result["active"] = ptr_version
    else:
        result["active"] = best_valid
    if versions and result["active"] is None:
        result["events"].append("nenhum modelo válido: a detecção por IA está desligada")
    return result
