"""Identidade forte de processo e allowlist por caminho/hash (P1.6, melhoria 11).

Formatos de entrada da allowlist
--------------------------------
``nome``                 legado: casa só o nome do processo (``discord.exe``).
``path:/caminho/abs``    casa o caminho exato do executável, normalizado.
``sha256:<64 hex>``      casa o SHA-256 do arquivo do executável.

Semântica (compatibilidade): **qualquer entrada que casar permite**. Adicionar uma
entrada forte (``path:``/``sha256:``) NÃO revoga uma entrada legada por nome que já
exista para o mesmo programa — para obter a garantia forte é preciso remover a
entrada por nome. O nome sozinho é fraco por desenho: qualquer malware renomeado
para o nome permitido passa. Prefira ``path:`` e, quando o binário é estável,
``sha256:`` (atualização do programa muda o hash e exige nova entrada — é o preço
da garantia).

Falha é sempre negativa: entrada inválida, executável ilegível/ausente/apagado ou
hash que não confere simplesmente não permitem. Nada aqui levanta exceção para o
chamador do ciclo de detecção, exceto ``normalize_allow_entry`` (que valida na
fronteira, ao gravar a entrada).

Sem dependências novas: só biblioteca padrão.
"""
from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
import threading
from dataclasses import dataclass

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")
_MAX_EXE_BYTES = 512 * 1024 * 1024     # acima disso não hasheia (anti-DoS); falha = negativo
_CACHE_MAX = 512

# Cache de hash por (caminho normalizado, mtime_ns, tamanho): trocar o arquivo
# muda mtime/tamanho e invalida sozinho. Limitado para não crescer sem fim.
_hash_cache: dict[tuple[str, int, int], str] = {}
_hash_lock = threading.Lock()


def _is_windows_path(p: str) -> bool:
    return bool(_DRIVE_RE.match(p)) or p.startswith("\\\\") or "\\" in p


def normalize_exe_path(path: str) -> str:
    """Normaliza um caminho de executável para comparação exata.

    Windows (drive/UNC/barras invertidas): barras viram ``/`` e tudo vai para
    minúsculas, porque o sistema de arquivos não distingue caixa. POSIX: caixa
    preservada. Remove o sufixo ``" (deleted)"`` que o Linux anexa a exe apagado
    (o caminho continua sendo o do arquivo que rodava; o hash, esse sim, falha).
    ``.``/``..`` são resolvidos lexicalmente, sem tocar o disco (sem symlink)."""
    p = (path or "").strip().strip('"').strip("'")
    if p.endswith(" (deleted)"):
        p = p[: -len(" (deleted)")]
    if not p:
        return ""
    if _is_windows_path(p):
        p = p.replace("\\", "/")
        p = posixpath.normpath(p)
        return p.lower()
    return posixpath.normpath(p)


def normalize_allow_entry(entry: str) -> str:
    """Valida e normaliza uma entrada da allowlist. Levanta ``ValueError`` se inválida.

    Use ao GRAVAR a entrada (CLI/store); na leitura, ``is_allowed`` ignora entradas
    inválidas em vez de derrubar o ciclo."""
    if not isinstance(entry, str):
        raise ValueError("entrada da allowlist precisa ser texto")
    s = entry.strip()
    if not s:
        raise ValueError("entrada da allowlist vazia")
    low = s.lower()
    if low.startswith("sha256:"):
        digest = low[len("sha256:"):].strip()
        if not _SHA256_RE.match(digest):
            raise ValueError("sha256: precisa de exatamente 64 caracteres hexadecimais")
        return "sha256:" + digest
    if low.startswith("path:"):
        raw = s[len("path:"):].strip()
        norm = normalize_exe_path(raw)
        if not (norm.startswith("/") or _DRIVE_RE.match(raw) or raw.startswith("\\\\")):
            raise ValueError("path: precisa de um caminho absoluto")
        return "path:" + norm
    if _DRIVE_RE.match(s) or s.startswith("\\\\") or s.startswith("/"):
        # Caminho absoluto sem prefixo: era inútil como "nome"; vira path: explícito.
        return "path:" + normalize_exe_path(s)
    if ":" in s:
        raise ValueError(f"prefixo desconhecido na allowlist: {s.split(':', 1)[0]!r} "
                         "(use nome, path:/absoluto ou sha256:<hex>)")
    # Legado: nome puro. Se vier com pastas relativas, fica só o nome do arquivo.
    name = s.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    if not name:
        raise ValueError("entrada da allowlist vazia")
    return name


def exe_sha256(path: str) -> str | None:
    """SHA-256 do executável, ou ``None`` se não der para ler com segurança.

    Leitura segura: só arquivo regular, tamanho com teto, sem seguir symlink
    (quando o SO oferece ``O_NOFOLLOW`` — o ``exe`` do coletor já vem resolvido),
    e o resultado só entra no cache se mtime/tamanho não mudaram durante a leitura.
    Qualquer falha devolve ``None`` (negativo), nunca exceção."""
    norm = normalize_exe_path(path)
    if not norm or (path or "").rstrip().endswith("(deleted)"):
        return None
    # Para abrir, usa o caminho original (caixa real no POSIX); a chave do cache é
    # o normalizado. No Windows o original também abre (caixa não importa).
    raw = (path or "").strip().strip('"').strip("'")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(raw, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_EXE_BYTES:
            return None
        key = (norm, st.st_mtime_ns, st.st_size)
        with _hash_lock:
            hit = _hash_cache.get(key)
        if hit is not None:
            return hit
        h = hashlib.sha256()
        read = 0
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            read += len(chunk)
            if read > _MAX_EXE_BYTES:
                return None
            h.update(chunk)
        st2 = os.fstat(fd)
        if read != st.st_size or (st2.st_mtime_ns, st2.st_size) != (st.st_mtime_ns, st.st_size):
            return None                     # mudou durante a leitura: não confia, não cacheia
        digest = h.hexdigest()
        with _hash_lock:
            if len(_hash_cache) >= _CACHE_MAX:
                _hash_cache.clear()
            _hash_cache[key] = digest
        return digest
    except OSError:
        return None
    finally:
        os.close(fd)


@dataclass(frozen=True)
class ProcessIdentity:
    """Quem é o processo, além do nome: (pid, create_time) distingue reuso de PID;
    exe/ppid distinguem impostor com o mesmo nome."""
    pid: int
    create_time: float | None
    name: str
    exe: str                 # normalizado ("" se desconhecido)
    ppid: int | None = None
    sha256: str | None = None

    def key(self) -> tuple:
        """Chave de agrupamento/resposta: PID reaproveitado tem create_time diferente."""
        return (self.pid, self.create_time)

    def as_dict(self) -> dict:
        return {"pid": self.pid, "create_time": self.create_time, "name": self.name,
                "exe": self.exe, "ppid": self.ppid, "sha256": self.sha256}


def process_identity(proc, *, with_hash: bool = False) -> ProcessIdentity:
    """Identidade de um ``ProcInfo`` (ou qualquer objeto com os mesmos atributos).

    ``with_hash`` é opt-in: hashear todo exe a cada ciclo custa disco; só vale
    quando há entrada ``sha256:`` ou ao registrar um incidente."""
    exe = getattr(proc, "exe", "") or ""
    return ProcessIdentity(
        pid=int(getattr(proc, "pid", 0) or 0),
        create_time=getattr(proc, "create_time", None),
        name=(getattr(proc, "name", "") or "").lower(),
        exe=normalize_exe_path(exe),
        ppid=getattr(proc, "ppid", None),
        sha256=exe_sha256(exe) if with_hash and exe else None,
    )


def is_allowed(proc, allow) -> bool:
    """O processo está na allowlist? Qualquer entrada que casar permite (compat).

    Entradas inválidas são ignoradas (negativo para aquela entrada). O hash só é
    calculado se houver alguma entrada ``sha256:`` — allowlist só de nomes/caminhos
    não toca o disco."""
    if not allow:
        return False
    name = (getattr(proc, "name", "") or "").strip().lower()
    exe = getattr(proc, "exe", "") or ""
    exe_norm = normalize_exe_path(exe)
    exe_base = exe_norm.rsplit("/", 1)[-1] if exe_norm else ""
    digest: str | None = None
    digest_done = False
    for entry in allow:
        try:
            e = normalize_allow_entry(entry)
        except (ValueError, TypeError):
            continue
        if e.startswith("path:"):
            if exe_norm and exe_norm == e[len("path:"):]:
                return True
        elif e.startswith("sha256:"):
            if not exe:
                continue
            if not digest_done:
                digest, digest_done = exe_sha256(exe), True
            if digest is not None and digest == e[len("sha256:"):]:
                return True
        elif name and e == name:
            return True
        elif not name and exe_base and e == exe_base:
            # Sem nome do SO, o nome do arquivo é o melhor que há (ainda fraco).
            return True
    return False
