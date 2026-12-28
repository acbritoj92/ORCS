"""Log de auditoria à prova de adulteração (cadeia de hashes com HMAC) com rotação.

Cada entrada guarda o MAC da anterior e é autenticada com um segredo que só o dono do diretório
de chaves lê. Quem editar, apagar do meio ou reordenar entradas quebra a cadeia, e quem não tem o
segredo não consegue recalcular os MACs. O que ela NÃO detecta sozinha: cortar o FIM do arquivo
(as entradas restantes continuam válidas). Para isso existe a âncora (``anchor()``): guarde o
valor em outro lugar (e-mail, outro computador) e passe-o ao verificar depois.

Rotação (v0.11.0): o segmento ativo é ``audit.log``; os rotacionados são ``audit.log.1``
(o mais recente), ``audit.log.2`` etc. A numeração (``i``) e a cadeia (``prev``) NÃO reiniciam
na rotação: a primeira entrada do segmento novo é um marcador ``audit_segment_start``,
encadeado no MAC da última entrada do segmento anterior, registrando o motivo da rotação e —
quando a retenção poda segmentos antigos — a âncora (``indice:mac``) de cada segmento podado.
Assim ``verify()`` valida TODOS os segmentos retidos como uma cadeia só, e a poda não apaga a
prova de que aquele trecho existiu até aquela âncora (o conteúdo podado, claro, não volta).

Limite honesto da poda: se o segmento retido mais antigo não começa no índice 0, o elo
``prev`` da primeira entrada retida aponta para um segmento que já saiu — esse elo específico
não é reverificável (o MAC da própria entrada, sim: o conteúdo dela continua autenticado).
Uma âncora externa anterior à poda também não confere mais: ``verify(anchor=...)`` aponta
isso como problema em vez de fingir que conferiu.

Configuração (construtor ou variáveis de ambiente; valor inválido no ambiente cai no padrão,
valor inválido no construtor é erro de programação e levanta ``ValueError``):

  ORCS_AUDIT_MAX_BYTES       tamanho que dispara rotação      (padrão 5 MB; 0 desliga)
  ORCS_AUDIT_MAX_AGE_DAYS    idade do segmento que rotaciona  (padrão 90 dias; 0 desliga)
  ORCS_AUDIT_KEEP_SEGMENTS   segmentos rotacionados retidos   (padrão 5; teto de disco
                             ≈ (retidos + 1) × tamanho máximo, mais uma entrada de folga)
  ORCS_AUDIT_RETENTION_DAYS  poda rotacionado mais velho que  (padrão 365 dias; 0 desliga)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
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
_SEGMENT_RE = re.compile(r"^audit\.log\.(\d+)$")

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_AGE_DAYS = 90.0
DEFAULT_KEEP_SEGMENTS = 5
DEFAULT_RETENTION_DAYS = 365.0


@dataclass
class AuditReport:
    ok: bool
    entries: int
    problems: list = field(default_factory=list)
    head: str = ""        # âncora "indice:mac" da última entrada válida
    segments: int = 0     # segmentos (ativo + rotacionados) examinados


def _env_number(name: str, default, cast):
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        return cast(str(raw).strip())
    except (TypeError, ValueError):
        return default      # ambiente inválido não derruba o agente: vale o padrão


class AuditLog:
    def __init__(self, directory, keyring: KeyRing | None = None, *,
                 max_bytes: int | None = None, max_age_days: float | None = None,
                 keep_segments: int | None = None, retention_days: float | None = None,
                 now_fn=None):
        self.dir = Path(directory)
        self.path = self.dir / "audit.log"
        self.lock_path = self.dir / "audit.lock"
        self.keys = keyring or KeyRing(self.dir / "keys")
        self._now = now_fn or time.time
        self.max_bytes = self._config(
            max_bytes, "ORCS_AUDIT_MAX_BYTES", DEFAULT_MAX_BYTES, int, minimum=0)
        self.max_age_days = self._config(
            max_age_days, "ORCS_AUDIT_MAX_AGE_DAYS", DEFAULT_MAX_AGE_DAYS, float, minimum=0)
        self.keep_segments = self._config(
            keep_segments, "ORCS_AUDIT_KEEP_SEGMENTS", DEFAULT_KEEP_SEGMENTS, int, minimum=0)
        self.retention_days = self._config(
            retention_days, "ORCS_AUDIT_RETENTION_DAYS", DEFAULT_RETENTION_DAYS, float, minimum=0)

    @staticmethod
    def _config(explicit, env_name, default, cast, *, minimum):
        if explicit is None:
            value = _env_number(env_name, default, cast)
            return value if value >= minimum else default
        value = cast(explicit)
        if value < minimum:
            raise ValueError(f"{env_name}: valor não pode ser menor que {minimum} (veio {value})")
        return value

    # ---------------------------------------------------------------- segmentos
    def _segment_path(self, n: int) -> Path:
        return self.dir / f"audit.log.{n}"

    def segments(self) -> list[Path]:
        """Segmentos existentes, do mais antigo ao ativo (ordem da cadeia)."""
        rotated = []
        try:
            names = os.listdir(self.dir)
        except OSError:
            names = []
        for name in names:
            m = _SEGMENT_RE.match(name)
            if m and int(m.group(1)) >= 1:
                rotated.append((int(m.group(1)), self.dir / name))
        rotated.sort(reverse=True)          # .5 (antigo) ... .1 (recente)
        out = [p for _, p in rotated]
        if self.path.exists() or self.path.is_symlink():
            out.append(self.path)
        return out

    # ---------------------------------------------------------------- internos
    @staticmethod
    def _mac(key: bytes, entry: dict) -> str:
        body = {k: entry[k] for k in _FIELDS}
        return hmac.new(key, canonical_json(body), hashlib.sha256).hexdigest()

    @contextmanager
    def _locked(self):
        """Trava exclusiva num arquivo próprio (``audit.lock``).

        A trava NÃO fica no ``audit.log``: na rotação o ativo é renomeado, e quem
        abrisse o caminho depois travaria outro inode — dois escritores sem se
        excluir. O lockfile nunca é renomeado nem apagado. ``O_NOFOLLOW``: link
        plantado no lugar dele faz a escrita falhar fechada, não seguir o link.
        """
        self.dir.mkdir(parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.lock_path, flags, 0o600)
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
            yield
        finally:
            try:
                if fcntl:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                else:  # pragma: no cover - Windows
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                f.close()

    @contextmanager
    def _read_locked(self):
        """Trava compartilhada de leitura, se o lockfile já existe (sem criá-lo:
        verificar não é escrever). Evita ler no meio de uma rotação."""
        if fcntl is None or not self.lock_path.exists():
            yield
            return
        try:
            fd = os.open(self.lock_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            yield
            return
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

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

    def _last_in_file(self, path: Path) -> tuple[int, str] | None:
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                if size == 0:
                    return None
                tail = min(size, 65536)
                f.seek(size - tail)
                lines = [ln for ln in f.read().split(b"\n") if ln.strip()]
                for ln in reversed(lines):
                    e = self._parse(ln)
                    if e:
                        return e["i"], e["mac"]
                f.seek(0)  # caminho raro: final ilegível, varre o arquivo todo
                last = None
                for ln in f.read().split(b"\n"):
                    e = self._parse(ln)
                    if e:
                        last = (e["i"], e["mac"])
                return last
        except OSError:
            return None

    def _last(self) -> tuple[int, str]:
        """(índice, mac) da última entrada da cadeia, olhando os segmentos do
        mais novo ao mais antigo (ativo vazio pós-rotação herda do rotacionado)."""
        for path in reversed(self.segments()):
            last = self._last_in_file(path)
            if last:
                return last
        return -1, GENESIS

    def _first_ts(self, path: Path) -> float | None:
        try:
            with open(path, "rb") as f:
                for ln in f:
                    e = self._parse(ln)
                    if e and isinstance(e.get("ts"), (int, float)):
                        return float(e["ts"])
                    if ln.strip():
                        return None
        except OSError:
            pass
        return None

    def _rotation_reason(self, incoming_bytes: int, now: float) -> str | None:
        try:
            size = self.path.stat().st_size if self.path.exists() else 0
        except OSError:
            size = 0
        if size == 0:
            return None                     # segmento vazio nunca rotaciona (sem loop)
        if self.max_bytes and size + incoming_bytes > self.max_bytes:
            return "tamanho"
        if self.max_age_days:
            first = self._first_ts(self.path)
            if first is not None and now - first > self.max_age_days * 86400:
                return "idade"
        return None

    def _segment_last_ts(self, path: Path, now: float) -> float:
        """Instante da última entrada do segmento (mtime se ilegível)."""
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                tail = min(size, 65536)
                f.seek(size - tail)
                for ln in reversed([x for x in f.read().split(b"\n") if x.strip()]):
                    e = self._parse(ln)
                    if e and isinstance(e.get("ts"), (int, float)):
                        return float(e["ts"])
        except OSError:
            pass
        try:
            return path.stat().st_mtime
        except OSError:
            return now

    def _prune_candidates(self, now: float) -> list[Path]:
        """Rotacionados que a retenção poda NESTA rotação (já contando o deslocamento:
        o ativo vira .1 e todos descem um número).

        Só poda um trecho CONTÍNUO a partir do mais antigo: podar um segmento do
        meio abriria um buraco na cadeia retida. Se o mais antigo ainda deve ficar,
        nenhum mais novo sai por idade nesta rotação."""
        existing = [p for p in self.segments() if p != self.path]   # antigo -> recente
        doomed = []
        for p in existing:
            n = int(_SEGMENT_RE.match(p.name).group(1))
            over_count = n + 1 > self.keep_segments
            over_age = bool(self.retention_days) and \
                now - self._segment_last_ts(p, now) > self.retention_days * 86400
            if over_count or over_age:
                doomed.append(p)
            else:
                break
        if self.keep_segments == 0:
            # Nada retido: o próprio ativo rotacionado é podado (âncora no marcador).
            doomed.append(self.path)
        return doomed

    def _entries_in(self, path: Path) -> list[dict]:
        try:
            raw = path.read_bytes()
        except OSError:
            return []
        return [e for e in (self._parse(ln) for ln in raw.split(b"\n") if ln.strip()) if e]

    def _rotate_locked(self, key: bytes, reason: str, now: float) -> dict | None:
        """Rotaciona o ativo e grava o marcador de início do segmento novo.
        Chamado com a trava exclusiva. Devolve o marcador (ou None se nada a rotacionar)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return None
        idx, prev = self._last()
        doomed = self._prune_candidates(now)
        pruned = []
        for p in doomed:
            last = self._last_in_file(p)
            pruned.append({"segment": p.name,
                           "head": f"{last[0]}:{last[1]}" if last else ""})
        # Desloca do mais antigo para o mais novo: .n -> .(n+1), sem sobrescrever
        # quem ainda não desceu. os.replace sobre link simbólico substitui o LINK,
        # nunca o alvo dele.
        existing = sorted(
            (int(_SEGMENT_RE.match(p.name).group(1)) for p in self.segments() if p != self.path),
            reverse=True)
        for n in existing:
            src, dst = self._segment_path(n), self._segment_path(n + 1)
            if src in doomed:
                src.unlink(missing_ok=True)
            else:
                os.replace(src, dst)
        if self.keep_segments == 0:
            self.path.unlink(missing_ok=True)
        else:
            os.replace(self.path, self._segment_path(1))
        marker = {"i": idx + 1, "ts": round(now, 3), "event": "audit_segment_start",
                  "data": {"reason": reason, "previous_head": f"{idx}:{prev}",
                           "pruned": pruned},
                  "prev": prev}
        marker["mac"] = self._mac(key, marker)
        self._write_line(marker)
        return marker

    def _write_line(self, entry: dict) -> None:
        line = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        with os.fdopen(fd, "a+b") as f:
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

    # ---------------------------------------------------------------- API
    def append(self, event: str, **data) -> dict:
        key = self.keys.secret("audit.key")
        data = json.loads(json.dumps(data, default=str))  # forma canônica estável
        with self._locked():
            now = self._now()
            # Estimativa do tamanho da linha para decidir a rotação ANTES de escrever:
            # a entrada nunca é partida entre segmentos.
            probe = json.dumps({"event": str(event), "data": data},
                               sort_keys=True, separators=(",", ":")).encode()
            reason = self._rotation_reason(len(probe) + 176, now)   # + i/ts/prev/mac
            if reason:
                self._rotate_locked(key, reason, now)
            idx, prev = self._last()
            entry = {"i": idx + 1, "ts": round(now, 3), "event": str(event),
                     "data": data, "prev": prev}
            entry["mac"] = self._mac(key, entry)
            self._write_line(entry)
        return entry

    def rotate(self, reason: str = "manual") -> dict | None:
        """Rotação manual (``orcs audit rotate``). None se o ativo está vazio/inexistente."""
        key = self.keys.secret("audit.key")
        with self._locked():
            return self._rotate_locked(key, str(reason), self._now())

    def entries(self) -> list[dict]:
        """Todas as entradas retidas, na ordem da cadeia (segmentos antigos primeiro)."""
        with self._read_locked():
            out: list[dict] = []
            for path in self.segments():
                out.extend(self._entries_in(path))
            return out

    def anchor(self) -> str:
        rep = self.verify()
        return rep.head

    def verify(self, anchor: str | None = None) -> AuditReport:
        with self._read_locked():
            return self._verify_locked(anchor)

    def _verify_locked(self, anchor: str | None = None) -> AuditReport:
        segments = self.segments()
        try:
            key = self.keys.secret("audit.key", create=False)
        except KeyringError as e:
            if not segments:
                return AuditReport(True, 0)
            return AuditReport(False, 0, [f"não é possível verificar: {e}"],
                               segments=len(segments))
        if not segments:
            return AuditReport(anchor is None, 0,
                               [] if anchor is None else ["o log de auditoria não existe mais"])
        problems: list[str] = []
        # Segmento rotacionado sem o seguinte (.2 sem .1) ou sem ativo: buraco na
        # retenção que a cadeia também denuncia, mas dito com todas as letras.
        numbers = sorted(int(_SEGMENT_RE.match(p.name).group(1))
                         for p in segments if p != self.path)
        if numbers and numbers != list(range(1, max(numbers) + 1)):
            problems.append("segmento de auditoria ausente no meio da retenção "
                            f"(presentes: {', '.join('audit.log.' + str(n) for n in numbers)})")
        if numbers and self.path not in segments:
            problems.append("segmento ativo (audit.log) ausente, só restaram rotacionados")
        prev, expected_i, count, macs = GENESIS, 0, 0, {}
        first_index = None
        for path in segments:
            try:
                raw_lines = path.read_bytes().split(b"\n")
            except OSError as e:
                problems.append(f"{path.name}: ilegível ({e})")
                continue
            for lineno, raw in enumerate(raw_lines, 1):
                if not raw.strip():
                    continue
                where = f"linha {lineno}" if len(segments) == 1 else f"{path.name} linha {lineno}"
                e = self._parse(raw)
                if e is None:
                    problems.append(f"{where}: ilegível ou incompleta")
                    continue
                if not hmac.compare_digest(self._mac(key, e), str(e["mac"])):
                    problems.append(f"{where}: conteúdo adulterado (MAC inválido)")
                    continue
                if first_index is None:
                    first_index = e["i"]
                    if e["i"] != 0:
                        # Começo podado pela retenção: o MAC desta entrada autentica o
                        # conteúdo dela; o elo prev para o segmento podado é o limite
                        # documentado no topo do módulo. Ressincroniza sem acusar.
                        prev, expected_i = e["prev"], e["i"]
                if e["prev"] != prev:
                    problems.append(f"{where}: cadeia quebrada "
                                    "(entradas removidas, inseridas ou reordenadas)")
                elif e["i"] != expected_i:
                    problems.append(f"{where}: numeração fora de ordem")
                prev, expected_i = e["mac"], e["i"] + 1   # ressincroniza: um defeito = um problema
                macs[e["i"]] = e["mac"]
                count += 1
        head = f"{expected_i - 1}:{prev}" if count else ""
        if anchor:
            try:
                i_txt, mac = anchor.split(":", 1)
                anchor_i = int(i_txt)
                if anchor_i in macs:
                    if macs[anchor_i] != mac:
                        problems.append("a âncora não confere: o log foi cortado ou substituído")
                elif first_index is not None and anchor_i < first_index:
                    problems.append("a âncora é anterior à retenção atual: o trecho dela já "
                                    "foi podado e não dá mais para conferir")
                else:
                    problems.append("a âncora não confere: o log foi cortado ou substituído")
            except ValueError:
                problems.append("âncora em formato inválido (esperado 'indice:mac')")
        return AuditReport(not problems, count, problems, head, segments=len(segments))
