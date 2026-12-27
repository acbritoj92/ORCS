"""Monitor de ransomware.

Combina cinco sinais, porque nenhum deles sozinho é confiável:
  1. Arquivos-isca (canários): ninguém legítimo mexe neles. Se um muda, some ou é renomeado,
     é alerta crítico imediato.
  2. Mudança em massa: muitos arquivos alterados/criados/apagados em poucos segundos.
  3. Entropia: arquivo de texto/dados que de repente parece aleatório (foi criptografado).
  4. Renomeação típica: "foto.jpg" vira "foto.jpg.locked", ou aparecem extensões conhecidas.
  5. Bilhete de resgate: criação de arquivos como "HOW_TO_DECRYPT.txt".

Só vira incidente crítico (gatilho de resposta) com evidência combinada. Mudança em massa
sozinha (ex.: um `git checkout` ou uma atualização) gera, no máximo, aviso: não age.

Depois de um incidente, tenta atribuir a culpa a processos que escrevem muito em disco e
têm arquivos abertos (ou diretório de trabalho) dentro das pastas vigiadas.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path

import psutil

KNOWN_RANSOM_EXTS = {
    ".locked", ".encrypted", ".crypt", ".crypted", ".lockbit", ".wncry", ".wcry", ".ryk",
    ".conti", ".akira", ".blackcat", ".zepto", ".cerber", ".locky", ".crab", ".djvu",
    ".petya", ".hive", ".royal", ".basta", ".rhysida", ".babyk", ".medusa", ".ransom",
}
NOTE_NAME = re.compile(
    r"(how[ _-]?to[ _-]?(decrypt|recover|restore)|decrypt[ _-]?(instructions|files|my)|"
    r"restore[ _-]?(my[ _-]?)?files|recover[ _-]?(your|my)[ _-]?files|"
    r"read[ _-]?me[ _-]?(to[ _-]?)?(decrypt|restore)|your[ _-]?files[ _-]?(are|have)|ransom)",
    re.IGNORECASE)
NOTE_EXTS = {".txt", ".html", ".hta", ".url", ".png", ".rtf"}
# Formatos que já são naturalmente "aleatórios": entropia alta neles é normal.
HIGH_ENTROPY_OK = {
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".zst", ".jpg", ".jpeg", ".png", ".gif",
    ".webp", ".heic", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".m4a", ".flac", ".ogg", ".pdf",
    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".jar", ".whl", ".apk", ".pyc", ".joblib",
    ".parquet", ".iso", ".dmg", ".woff", ".woff2",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".cache", ".tox"}
ENTROPY_BYTES = 4096
ENTROPY_MIN_SIZE = 512
ENTROPY_THRESHOLD = 7.5

CANARY_NAMES = ("AAA_orcs_isca_NAO_APAGAR.docx", "zzz_orcs_isca_NAO_APAGAR.xlsx")
CANARY_TEXT = ("Arquivo-isca do ORCS. Não apague nem edite: ele serve para detectar "
               "ransomware. Se este arquivo mudar, o ORCS dispara o alerta.\n")


def entropy(data: bytes) -> float:
    """Entropia de Shannon em bits por byte (0 a 8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _file_entropy(path: str) -> float | None:
    try:
        if os.path.getsize(path) < ENTROPY_MIN_SIZE:
            return None
        with open(path, "rb") as f:
            return entropy(f.read(ENTROPY_BYTES))
    except OSError:
        return None


@dataclass
class RansomIncident:
    severity: int                     # 3 = aviso, 5 = crítico
    score: int
    reasons: list = field(default_factory=list)
    files: list = field(default_factory=list)
    canary_hit: bool = False
    suspects: list = field(default_factory=list)   # [{"pid", "name", "writes"}]

    def summary(self) -> str:
        return "; ".join(self.reasons)


class RansomwareMonitor:
    def __init__(self, watch_dirs, state_dir: Path | None = None, window_s: float = 15.0,
                 mass_threshold: int = 30, max_files: int = 50000,
                 cooldown_s: float = 20.0):
        self.dirs = [str(Path(d).resolve()) for d in watch_dirs]
        self.window_s = window_s
        self.mass_threshold = mass_threshold
        self.max_files = max_files
        self.cooldown_s = cooldown_s
        self.state_dir = Path(state_dir) if state_dir else None
        self._snap: dict[str, tuple[int, int]] = {}
        self._events: deque = deque()          # (ts, changed, high_entropy, renamed, notes, ext_hits)
        self._canaries: dict[str, str] = {}    # caminho -> sha256 esperado
        self._canary_seen: dict[str, str] = {}  # último estado já reportado (evita repetir)
        self._last_incident = 0.0
        self._io_prev: dict[int, int] = {}
        self._io_delta: dict[int, int] = {}
        self._recent_files: deque = deque(maxlen=200)

    # ------------------------------------------------------------ varredura
    def _scan(self) -> dict[str, tuple[int, int]]:
        snap: dict[str, tuple[int, int]] = {}
        stack = list(self.dirs)
        while stack and len(snap) < self.max_files:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            if e.is_dir(follow_symlinks=False):
                                if e.name not in SKIP_DIRS:
                                    stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                st = e.stat(follow_symlinks=False)
                                snap[e.path] = (st.st_mtime_ns, st.st_size)
                        except OSError:
                            continue
            except OSError:
                continue
        return snap

    def baseline(self):
        """Fotografa o estado atual como referência. Chamar depois de deploy_canaries()."""
        self._snap = self._scan()
        self._events.clear()
        self.sample_io()

    # ------------------------------------------------------------ canários
    def deploy_canaries(self) -> list[str]:
        created = []
        for d in self.dirs:
            for name in CANARY_NAMES:
                p = os.path.join(d, name)
                if not os.path.exists(p):
                    try:
                        with open(p, "w", encoding="utf-8") as f:
                            f.write(CANARY_TEXT * 20)
                    except OSError:
                        continue
                    created.append(p)
                self._canaries[p] = self._hash(p)
                self._canary_seen[p] = self._canaries[p]
        self._save_canaries()
        return created

    @staticmethod
    def _hash(path: str) -> str:
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return ""

    def _save_canaries(self):
        if self.state_dir:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            (self.state_dir / "canaries.json").write_text(json.dumps(self._canaries))

    def _check_canaries(self) -> list[str]:
        """Canários cujo estado mudou desde a última vez que foi reportado (cada violação, 1x)."""
        hit = []
        for path in self._canaries:
            current = self._hash(path) if os.path.exists(path) else ""
            if current != self._canary_seen.get(path):
                hit.append(path)
                self._canary_seen[path] = current
        return hit

    # ------------------------------------------------------------ atribuição
    def sample_io(self):
        """Mede quanto cada processo escreveu desde a última chamada."""
        seen = {}
        for p in psutil.process_iter():
            try:
                io = p.io_counters()
                seen[p.pid] = getattr(io, "write_chars", None) or io.write_bytes
            except (psutil.Error, AttributeError, OSError):
                continue
        # Na fotografia inicial, o que já foi escrito é "passado": delta 0. Depois dela, um processo
        # visto pela primeira vez NASCEU há pouco (entre duas consultas): tudo o que ele escreveu
        # conta como recente. Sem isso, ransomware rápido escaparia da atribuição.
        first = not self._io_prev
        self._io_delta = {pid: v - self._io_prev.get(pid, v if first else 0)
                          for pid, v in seen.items()}
        self._io_prev = seen

    def _under_watch(self, path: str) -> bool:
        return any(path == d or path.startswith(d + os.sep) for d in self.dirs)

    def attribute(self, limit: int = 5, min_delta: int = 1024) -> list[dict]:
        out = []
        me = os.getpid()
        for pid, delta in self._io_delta.items():
            if delta < min_delta or pid == me:
                continue
            try:
                p = psutil.Process(pid)
                touching = False
                try:
                    touching = any(self._under_watch(f.path) for f in p.open_files())
                except (psutil.Error, OSError):
                    pass
                if not touching:
                    try:
                        touching = self._under_watch(p.cwd())
                    except (psutil.Error, OSError):
                        pass
                if touching:
                    out.append({"pid": pid, "name": p.name(), "writes": delta})
            except psutil.Error:
                continue
        out.sort(key=lambda s: s["writes"], reverse=True)
        return out[:limit]

    # ------------------------------------------------------------ detecção
    def poll(self, now: float | None = None) -> RansomIncident | None:
        now = time.time() if now is None else now
        new = self._scan()
        old = self._snap
        created = new.keys() - old.keys()
        deleted = old.keys() - new.keys()
        modified = [p for p in new.keys() & old.keys() if new[p] != old[p]]
        self._snap = new
        self.sample_io()

        # --- sinais deste ciclo ---
        high_entropy = 0
        for p in list(modified) + list(created):
            ext = os.path.splitext(p)[1].lower()
            if ext in HIGH_ENTROPY_OK:
                continue
            e = _file_entropy(p)
            if e is not None and e >= ENTROPY_THRESHOLD:
                high_entropy += 1

        deleted_set = set(deleted)
        renamed = 0
        ext_hits = 0
        notes = 0
        for p in created:
            base, ext = os.path.splitext(p)
            if ext.lower() in KNOWN_RANSOM_EXTS:
                ext_hits += 1
            if base in deleted_set:          # "a.txt" apagado, "a.txt.xyz" criado
                renamed += 1
            name = os.path.basename(p)
            if NOTE_NAME.search(name) and os.path.splitext(name)[1].lower() in NOTE_EXTS:
                notes += 1

        changed = len(created) + len(deleted) + len(modified)
        touched = list(created)[:3] + modified[:3] + list(deleted)[:3]
        for t in touched:
            self._recent_files.append(t)
        self._events.append((now, changed, high_entropy, renamed, notes, ext_hits))
        while self._events and now - self._events[0][0] > self.window_s:
            self._events.popleft()

        # --- janela deslizante ---
        tot_changed = sum(e[1] for e in self._events)
        tot_entropy = sum(e[2] for e in self._events)
        tot_renamed = sum(e[3] for e in self._events)
        tot_notes = sum(e[4] for e in self._events)
        tot_ext = sum(e[5] for e in self._events)

        canary_hits = self._check_canaries()
        score = 0
        reasons: list[str] = []
        if canary_hits:
            score += 100
            reasons.append(f"arquivo-isca violado ({len(canary_hits)})")
        if tot_notes:
            score += 40
            reasons.append(f"bilhete de resgate criado ({tot_notes})")
        if tot_ext >= 3:
            score += 30
            reasons.append(f"{tot_ext} arquivos com extensão típica de ransomware")
        if tot_renamed >= 5:
            score += 40
            reasons.append(f"{tot_renamed} arquivos renomeados com extensão acrescentada")
        if tot_entropy >= 10:
            score += 50
            reasons.append(f"{tot_entropy} arquivos viraram dados aleatórios (criptografia)")
        elif tot_entropy >= 5:
            score += 25
            reasons.append(f"{tot_entropy} arquivos com entropia alta")
        if tot_changed >= self.mass_threshold:
            score += 20
            reasons.append(f"{tot_changed} arquivos alterados em {self.window_s:.0f}s")

        if score < 40:
            return None
        severity = 5 if (canary_hits or score >= 70) else 3
        if now - self._last_incident < self.cooldown_s and not canary_hits:
            return None
        self._last_incident = now
        return RansomIncident(
            severity=severity, score=score, reasons=reasons,
            files=list(self._recent_files)[-10:], canary_hit=bool(canary_hits),
            suspects=self.attribute() if severity >= 5 else [])
