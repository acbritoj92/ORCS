"""Integridade do código: manifesto assinado com o hash de cada arquivo executável.

Cobre ``orcs/`` (todos os arquivos, não só .py: um ``.so`` ou ``.pth`` plantado também seria
executado) e ``launcher.py``. Acusa arquivos modificados, ausentes, INESPERADOS (ex.: um
``json.py`` plantado para sequestrar ``import json``) e links simbólicos. ``__pycache__`` é
ignorado: o supervisor executa o agente com ``-X pycache_prefix`` apontando para uma pasta
protegida, então os .pyc de dentro da árvore nunca são lidos.

Limite honesto: a verificação é feita por código que também está em disco. O que sustenta a
cadeia é o sistema de arquivos: a árvore instalada deve pertencer ao root e não ser gravável por
mais ninguém (``check_tree_permissions``).
"""
from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .signing import (KeyRing, SignatureError, atomic_write, b64d, b64e, canonical_json,
                      manifest_message, read_regular_file, sha256_hex)

MANIFEST = "manifest.json"
RUNTIME_DIRS = ("orcs",)
RUNTIME_FILES = ("launcher.py",)
IGNORED_DIRS = {"__pycache__"}
MAX_MANIFEST = 4 * 1024 * 1024


@dataclass(frozen=True)
class Problem:
    kind: str       # modified | missing | unexpected | symlink | bad_signature | no_manifest | perms
    path: str = ""
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.kind}: {self.path}" + (f" ({self.detail})" if self.detail else "")


@dataclass
class IntegrityReport:
    ok: bool
    problems: list = field(default_factory=list)


def _scope(root: Path):
    """Itera (caminho relativo, caminho absoluto, é_link) de tudo o que está no escopo."""
    for name in RUNTIME_FILES:
        p = root / name
        if os.path.lexists(p):
            yield name, p
    for d in RUNTIME_DIRS:
        base = root / d
        if base.is_symlink():
            yield d, base
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(x for x in dirnames if x not in IGNORED_DIRS)
            for dn in list(dirnames):
                if (Path(dirpath) / dn).is_symlink():
                    yield os.path.relpath(Path(dirpath) / dn, root).replace(os.sep, "/"), \
                        Path(dirpath) / dn
                    dirnames.remove(dn)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                yield os.path.relpath(p, root).replace(os.sep, "/"), p


def collect(root) -> tuple[dict[str, str], list[Problem]]:
    root = Path(root)
    files: dict[str, str] = {}
    problems: list[Problem] = []
    for rel, p in _scope(root):
        if p.is_symlink():
            problems.append(Problem("symlink", rel, "links simbólicos não são permitidos"))
            continue
        try:
            files[rel] = sha256_hex(p.read_bytes())
        except OSError as e:
            problems.append(Problem("unreadable", rel, str(e)))
    return files, problems


def sign_manifest(root, keyring: KeyRing) -> dict:
    root = Path(root)
    files, problems = collect(root)
    if problems:
        raise SignatureError("não é possível assinar: " + "; ".join(map(str, problems)))
    kid, sig = keyring.sign(manifest_message(sha256_hex(canonical_json(files))))
    doc = {"format": 1, "files": files, "key_id": kid, "sig": b64e(sig)}
    atomic_write(root / MANIFEST, canonical_json(doc), 0o644)
    return doc


def verify(root, keyring: KeyRing) -> IntegrityReport:
    root = Path(root)
    try:
        import json
        doc = json.loads(read_regular_file(root / MANIFEST, MAX_MANIFEST))
        files = doc["files"]
        if not isinstance(files, dict):
            raise ValueError("files")
        keyring.verify(str(doc["key_id"]), manifest_message(sha256_hex(canonical_json(files))),
                       b64d(doc["sig"]))
    except FileNotFoundError:
        return IntegrityReport(False, [Problem("no_manifest", MANIFEST,
                                               "rode 'integrity build' para criar")])
    except SignatureError as e:
        return IntegrityReport(False, [Problem("bad_signature", MANIFEST, str(e))])
    except (ValueError, KeyError, TypeError) as e:
        return IntegrityReport(False, [Problem("bad_signature", MANIFEST, f"manifesto inválido: {e}")])

    current, problems = collect(root)
    for rel, digest in files.items():
        if rel not in current:
            if not any(p.path == rel for p in problems):
                problems.append(Problem("missing", rel))
        elif current[rel] != digest:
            problems.append(Problem("modified", rel))
    for rel in current:
        if rel not in files:
            problems.append(Problem("unexpected", rel, "arquivo que não está no manifesto"))
    return IntegrityReport(not problems, problems)


# ---------------------------------------------------------------- permissões
def check_tree_permissions(root, trusted_uids=(0,), check_ancestors: bool = False) -> list[Problem]:
    """A árvore instalada tem de ser de um dono confiável e não gravável por grupo/outros.
    (No Windows isso é feito com ACLs pelo instalador; aqui não há verificação.)"""
    if os.name != "posix":
        return []
    root = Path(root)
    problems: list[Problem] = []

    def check(path: Path, rel: str):
        try:
            st = os.lstat(path)
        except OSError as e:
            problems.append(Problem("perms", rel, str(e)))
            return
        if st.st_uid not in trusted_uids:
            problems.append(Problem("perms", rel, f"dono inesperado (uid {st.st_uid})"))
        if not stat.S_ISLNK(st.st_mode) and st.st_mode & 0o022:
            problems.append(Problem("perms", rel, f"gravável por grupo/outros ({oct(st.st_mode & 0o777)})"))

    check(root, ".")
    manifest = root / MANIFEST
    if os.path.lexists(manifest):
        check(manifest, MANIFEST)
    for rel, p in _scope(root):
        check(p, rel)
    for dirpath, dirnames, _ in os.walk(root / RUNTIME_DIRS[0], followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        check(Path(dirpath), os.path.relpath(dirpath, root))
    if check_ancestors:
        for anc in root.resolve().parents:
            st = os.lstat(anc)
            if st.st_uid not in trusted_uids and st.st_uid != 0:
                problems.append(Problem("perms", str(anc), f"dono inesperado (uid {st.st_uid})"))
            if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
                problems.append(Problem("perms", str(anc), "diretório pai gravável por outros"))
    return problems


def fix_tree_permissions(root, uid: int | None = None, gid: int | None = None) -> None:
    """Dono = uid/gid (padrão: usuário atual), diretórios 755, arquivos 644."""
    if os.name != "posix":
        return
    uid = os.geteuid() if uid is None else uid
    gid = os.getegid() if gid is None else gid
    root = Path(root)
    targets = [root] + [p for _, p in _scope(root)]
    for dirpath, dirnames, _ in os.walk(root / RUNTIME_DIRS[0], followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        targets.append(Path(dirpath))
    if os.path.lexists(root / MANIFEST):
        targets.append(root / MANIFEST)
    for p in targets:
        if p.is_symlink():
            continue
        os.chown(p, uid, gid)
        os.chmod(p, 0o755 if p.is_dir() else 0o644)


def copy_runtime(src_root, dst_root) -> list[str]:
    """Copia só o que é necessário para executar (sem testes, sem __pycache__)."""
    src_root, dst_root = Path(src_root), Path(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    copied = []
    for rel, p in _scope(src_root):
        if p.is_symlink() or p.is_dir():
            continue
        dst = dst_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(p, dst)
        copied.append(rel)
    return copied
