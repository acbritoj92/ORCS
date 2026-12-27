"""Log de auditoria à prova de adulteração (cadeia de hashes com HMAC).

Cada entrada guarda o MAC da anterior e é autenticada com um segredo que só o dono do diretório
de chaves lê. Quem editar, apagar do meio ou reordenar entradas quebra a cadeia, e quem não tem o
segredo não consegue recalcular os MACs. O que ela NÃO detecta sozinha: cortar o FIM do arquivo
(as entradas restantes continuam válidas). Para isso existe a âncora (``anchor()``): guarde o
valor em outro lugar (e-mail, outro computador) e passe-o ao verificar depois.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .signing import KeyRing, KeyringError, canonical_json

try:  # POSIX
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

GENESIS = "0" * 64
_FIELDS = ("i", "ts", "event", "data", "prev")


@dataclass
class AuditReport:
    ok: bool
    entries: int
    problems: list = field(default_factory=list)
    head: str = ""        # âncora "indice:mac" da última entrada válida


class AuditLog:
    def __init__(self, directory, keyring: KeyRing | None = None):
        self.dir = Path(directory)
        self.path = self.dir / "audit.log"
        self.keys = keyring or KeyRing(self.dir / "keys")

    # ---------------------------------------------------------------- internos
    @staticmethod
    def _mac(key: bytes, entry: dict) -> str:
        body = {k: entry[k] for k in _FIELDS}
        return hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()

    @contextmanager
    def _locked(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        f = os.fdopen(fd, "a+b")
        try:
            if fcntl:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            else:  # pragma: no cover - Windows
                f.seek(0)
                while True:
                    try:
                        msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                        break
                    except OSError:
                        time.sleep(0.05)
            yield f
        finally:
            try:
                if fcntl:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
            finally:
                f.close()

    @staticmethod
    def _parse(line: bytes):
        try:
            e = json.loads(line)
            if isinstance(e, dict) and all(k in e for k in (*_FIELDS, "mac")) \
                    and isinstance(e["i"], int):
                return e
        except ValueError:
            pass
        return None

    def _last(self, f) -> tuple[int, str]:
        """(índice, mac) da última entrada legível. Lê só o final do arquivo no caso comum."""
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return -1, GENESIS
        tail = min(size, 65536)
        f.seek(size - tail)
        lines = [ln for ln in f.read().split(b"\n") if ln.strip()]
        for ln in reversed(lines):
            e = self._parse(ln)
            if e:
                return e["i"], e["mac"]
        f.seek(0)  # caminho raro: final ilegível, varre o arquivo todo
        last = (-1, GENESIS)
        for ln in f.read().split(b"\n"):
            e = self._parse(ln)
            if e:
                last = (e["i"], e["mac"])
        return last

    # ---------------------------------------------------------------- API
    def append(self, event: str, **data) -> dict:
        key = self.keys.secret("audit.key")
        data = json.loads(json.dumps(data, default=str))  # forma canônica estável
        with self._locked() as f:
            idx, prev = self._last(f)
            entry = {"i": idx + 1, "ts": round(time.time(), 3), "event": str(event),
                     "data": data, "prev": prev}
            entry["mac"] = self._mac(key, entry)
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            f.seek(0, os.SEEK_END)
            if f.tell() > 0:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    # Escrita anterior interrompida (queda de energia, kill -9): fecha a linha
                    # quebrada. Sem isto, a entrada nova seria colada nela e se perderia.
                    line = b"\n" + line
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [e for e in (self._parse(ln) for ln in self.path.read_bytes().split(b"\n")
                            if ln.strip()) if e]

    def anchor(self) -> str:
        rep = self.verify()
        return rep.head

    def verify(self, anchor: str | None = None) -> AuditReport:
        try:
            key = self.keys.secret("audit.key", create=False)
        except KeyringError as e:
            if not self.path.exists():
                return AuditReport(True, 0)
            return AuditReport(False, 0, [f"não é possível verificar: {e}"])
        if not self.path.exists():
            return AuditReport(anchor is None, 0,
                               [] if anchor is None else ["o log de auditoria não existe mais"])
        problems: list[str] = []
        prev, expected_i, count, macs = GENESIS, 0, 0, {}
        raw_lines = self.path.read_bytes().split(b"\n")
        for lineno, raw in enumerate(raw_lines, 1):
            if not raw.strip():
                continue
            e = self._parse(raw)
            if e is None:
                problems.append(f"linha {lineno}: ilegível ou incompleta")
                continue
            if not hmac.compare_digest(self._mac(key, e), str(e["mac"])):
                problems.append(f"linha {lineno}: conteúdo adulterado (MAC inválido)")
                continue
            if e["prev"] != prev:
                problems.append(f"linha {lineno}: cadeia quebrada "
                                "(entradas removidas, inseridas ou reordenadas)")
            elif e["i"] != expected_i:
                problems.append(f"linha {lineno}: numeração fora de ordem")
            prev, expected_i = e["mac"], e["i"] + 1   # ressincroniza: um defeito = um problema
            macs[e["i"]] = e["mac"]
            count += 1
        head = f"{expected_i - 1}:{prev}" if count else ""
        if anchor:
            try:
                i_txt, mac = anchor.split(":", 1)
                if macs.get(int(i_txt)) != mac:
                    problems.append("a âncora não confere: o log foi cortado ou substituído")
            except ValueError:
                problems.append("âncora em formato inválido (esperado 'indice:mac')")
        return AuditReport(not problems, count, problems, head)
