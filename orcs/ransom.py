"""Monitor de ransomware.

Combina cinco sinais, porque nenhum deles sozinho é confiável:
  1. Arquivos-isca (canários): ninguém legítimo mexe neles. Se um muda, some ou é renomeado,
     é alerta crítico imediato. Os nomes são aleatórios por instalação (persistidos) e o
     conteúdo é um documento Office válido para a extensão.
  2. Mudança em massa: muitos arquivos alterados/criados/apagados em poucos segundos.
  3. Entropia: arquivo de texto/dados que de repente parece aleatório (foi criptografado).
     Amostra início, meio e fim do arquivo, para pegar criptografia intermitente ou que
     preserva o cabeçalho.
  4. Renomeação típica: "foto.jpg" vira "foto.jpg.locked", ou aparecem extensões conhecidas.
  5. Bilhete de resgate: criação de arquivos como "HOW_TO_DECRYPT.txt".

Dois horizontes de observação: uma janela curta (15s, explosão rápida) e uma janela longa
(10 min, low-and-slow: poucos arquivos por vez, mas sem parar). Cada sinal vale o maior
dos dois horizontes — nunca a soma, para o mesmo arquivo não contar duas vezes. Só vira
incidente crítico (gatilho de resposta) com evidência combinada ou sustentada. Mudança em
massa sozinha (ex.: um `git checkout` ou uma atualização) nunca passa de aviso: na prática
nem isso, porque o teto do sinal de massa fica abaixo do limiar de incidente.

Um aviso (severidade 3) não consome os eventos da janela longa: se o ataque continua, o
acúmulo escala para crítico. Mas o mesmo acúmulo não repete o aviso — só reavisa se houver
evidência nova relevante ou escalação, e sempre respeitando o cooldown. Um incidente
crítico consome os eventos: reincidência exige evidência nova.

Depois de um incidente, tenta atribuir a culpa a processos que escrevem muito em disco e
têm arquivos abertos (ou diretório de trabalho) dentro das pastas vigiadas. Só o suspeito
dominante (muito à frente dos demais) é marcado como tal; os outros vão como fracos, para
a resposta não suspender editor/sync/backup junto com o culpado.

Performance (revisão 27/12, item 13): a varredura completa usa cache de
listagem por diretório (mtime do diretório inalterado = mesmas entradas; o
conteúdo de cada arquivo continua conferido por stat a cada varredura, porque
modificar arquivo não muda o mtime da pasta). E se a varredura completa ficar
cara (acima do orçamento) numa pasta quieta, ela espaça adaptativamente — mas
o canário, que é barato e é o sinal crítico, é conferido em TODO poll, e
qualquer atividade detectada volta o ritmo ao normal na hora. Detecção de
massa/entropia pode atrasar até o teto do espaçamento só nesse cenário
(varredura cara + quietude); canário nunca atrasa.
"""
from __future__ import annotations

import hashlib
import io
import json
import logging
import math
import os
import re
import secrets
import time
import zipfile
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

import psutil

log = logging.getLogger("orcs.ransom")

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
ENTROPY_BYTES = 4096          # tamanho de cada amostra (início/meio/fim)
ENTROPY_BLOCK_BYTES = 1024    # sub-bloco avaliado dentro da amostra (pega bloco cifrado curto)
ENTROPY_MIN_SIZE = 512
ENTROPY_THRESHOLD = 7.5

# Nomes antigos, fixos e previsíveis. Só servem para reconhecer/migrar instalações velhas:
# canários novos têm nome aleatório por instalação, persistido em canaries.json.
LEGACY_CANARY_NAMES = ("AAA_orcs_isca_NAO_APAGAR.docx", "zzz_orcs_isca_NAO_APAGAR.xlsx")
CANARY_TEXT = ("Arquivo-isca do ORCS. Não apague nem edite: ele serve para detectar "
               "ransomware. Se este arquivo mudar, o ORCS dispara o alerta.")
_CANARY_DOC_WORDS = ("relatorio", "orcamento", "contrato", "ata_reuniao", "proposta",
                     "levantamento", "memorando", "cronograma")
_CANARY_SHEET_WORDS = ("planilha_custos", "controle_estoque", "fluxo_caixa", "inventario",
                       "levantamento_precos", "controle_pedidos", "balancete")


def entropy(data: bytes) -> float:
    """Entropia de Shannon em bits por byte (0 a 8)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _entropy_sample_offsets(size: int) -> list[int]:
    """Deslocamentos das amostras de entropia: início, meio e fim, sem ler o arquivo todo."""
    if size <= ENTROPY_BYTES:
        return [0]
    return sorted({0, (size - ENTROPY_BYTES) // 2, size - ENTROPY_BYTES})


def _file_entropy(path: str) -> float | None:
    """Maior entropia de bloco encontrada em amostras do início, meio e fim do arquivo.

    Avaliar bloco a bloco (e não a média do arquivo) é o que pega criptografia
    intermitente e a que preserva o cabeçalho: basta um trecho cifrado numa amostra.
    Para ao atingir o limiar, porque quem chama só compara com ele.
    """
    try:
        size = os.path.getsize(path)
        if size < ENTROPY_MIN_SIZE:
            return None
        best = 0.0
        with open(path, "rb") as f:
            for offset in _entropy_sample_offsets(size):
                f.seek(offset)
                sample = f.read(ENTROPY_BYTES)
                for start in range(0, len(sample), ENTROPY_BLOCK_BYTES):
                    block = sample[start:start + ENTROPY_BLOCK_BYTES]
                    if len(block) < ENTROPY_MIN_SIZE:
                        continue
                    best = max(best, entropy(block))
                    if best >= ENTROPY_THRESHOLD:
                        return best
        return best
    except OSError:
        return None


# ------------------------------------------------------------------ canários: conteúdo
def _zip_bytes(parts: list[tuple[str, str]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in parts:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 0o600 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, text.encode("utf-8"))
    return buf.getvalue()


def _canary_token(name: str) -> str:
    m = re.search(r"_([0-9a-f]{6,})\.[^.]+$", name)
    return m.group(1) if m else hashlib.sha256(name.encode()).hexdigest()[:8]


def _canary_bytes(name: str) -> bytes:
    """Documento Office mínimo e válido para a extensão (.docx/.xlsx são zip).

    O código da instalação vai dentro do texto: o hash do canário é único por
    instalação, então restaurar um conteúdo "padrão" conhecido não esconde a violação.
    Recriar com o mesmo nome gera os mesmos bytes (e o mesmo hash).
    """
    text = f"{CANARY_TEXT} Código de verificação: {_canary_token(name)}."
    esc = _xml_escape(text)
    if name.lower().endswith(".xlsx"):
        return _zip_bytes([
            ("[Content_Types].xml",
             '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
             '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
             '</Types>'),
            ("_rels/.rels",
             '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
             '</Relationships>'),
            ("xl/workbook.xml",
             '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
             'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
             '<sheets><sheet name="Planilha1" sheetId="1" r:id="rId1"/></sheets></workbook>'),
            ("xl/_rels/workbook.xml.rels",
             '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
             '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
             '</Relationships>'),
            ("xl/worksheets/sheet1.xml",
             '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
             f'<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{esc}</t></is></c></row></sheetData>'
             '</worksheet>'),
        ])
    return _zip_bytes([
        ("[Content_Types].xml",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/xml"/>'
         '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
         '</Types>'),
        ("_rels/.rels",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
         '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
         '</Relationships>'),
        ("word/document.xml",
         '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
         '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
         f'<w:body><w:p><w:r><w:t>{esc}</w:t></w:r></w:p></w:body></w:document>'),
    ])


def _generate_canary_names() -> list[str]:
    """Par de nomes plausíveis, um no começo e um no fim da ordem alfabética da pasta
    (ransomware que varre em ordem tropeça cedo num deles), com sufixo aleatório para
    não entrar em lista fixa de "arquivos a pular" de malware."""
    first = f"00_{secrets.choice(_CANARY_DOC_WORDS)}_{secrets.token_hex(3)}.docx"
    last = f"zz_{secrets.choice(_CANARY_SHEET_WORDS)}_{secrets.token_hex(3)}.xlsx"
    return [first, last]


@dataclass
class RansomIncident:
    severity: int                     # 3 = aviso, 5 = crítico
    score: int
    reasons: list = field(default_factory=list)
    files: list = field(default_factory=list)
    canary_hit: bool = False
    # [{"pid", "name", "writes", "dominant", "confidence", "create_time", ...}]
    # Só quem tem dominant=True deve ser suspenso automaticamente.
    suspects: list = field(default_factory=list)

    def summary(self) -> str:
        return "; ".join(self.reasons)


# Incremento mínimo de evidência nova (na janela longa) para repetir um aviso sev 3.
_REWARN_INCREMENT = {"changed": 30, "entropy": 5, "renamed": 5, "notes": 1, "ext": 3}


def _mark_dominant(suspects: list[dict]) -> list[dict]:
    """Marca o suspeito dominante numa lista já ordenada por escritas (desc).

    Dominante = escreveu >= 3x o segundo colocado OU >= 70% das escritas de todos os
    suspeitos que tocaram as pastas vigiadas. Sem dominância clara, ninguém é marcado:
    suspender todos é fogo amigo (editor, sync e backup escrevem junto).
    `confidence` é a fatia das escritas do suspeito entre os suspeitos (0..1).
    """
    total = sum(s["writes"] for s in suspects)
    shares = [(s["writes"] / total) if total else 0.0 for s in suspects]
    for s, share in zip(suspects, shares):
        s["confidence"] = round(share, 3)
        s["dominant"] = False
        s["suspend_recommended"] = False
    if suspects:
        top = suspects[0]
        second = suspects[1]["writes"] if len(suspects) > 1 else 0
        if top["writes"] >= 3 * second or shares[0] >= 0.70:
            top["dominant"] = True
            top["suspend_recommended"] = True
    return suspects


class RansomwareMonitor:
    def __init__(self, watch_dirs, state_dir: Path | None = None, window_s: float = 15.0,
                 mass_threshold: int = 30, max_files: int = 50000,
                 cooldown_s: float = 20.0, long_window_s: float = 600.0,
                 scan_budget_s: float = 1.0, max_scan_interval_s: float = 30.0,
                 dir_cache_ttl_s: float = 60.0):
        self.dirs = [str(Path(d).resolve()) for d in watch_dirs]
        self.window_s = window_s
        self.long_window_s = max(float(long_window_s), float(window_s))
        self.mass_threshold = mass_threshold
        self.max_files = max_files
        self.cooldown_s = cooldown_s
        # Backoff adaptativo da varredura completa (ver docstring do módulo):
        # só espaça se um poll completo custar mais que o orçamento E estiver
        # quieto; o teto limita o atraso máximo dos sinais de massa/entropia.
        self.scan_budget_s = float(scan_budget_s)
        self.max_scan_interval_s = float(max_scan_interval_s)
        self.dir_cache_ttl_s = float(dir_cache_ttl_s)
        self._scan_interval_s = 0.0        # 0 = varredura completa em todo poll
        self._next_full_scan_at = 0.0
        self.last_scan_s = 0.0             # duração do último poll completo
        self.full_scans = 0
        self.skipped_polls = 0             # polls só-canário (backoff ativo)
        # pasta -> (mtime_ns, instante do cache, ((caminho, é_dir, é_arquivo), ...))
        self._dir_cache: dict[str, tuple] = {}
        self.state_dir = Path(state_dir) if state_dir else None
        self._snap: dict[str, tuple[int, int]] = {}
        # (ts, changed, high_entropy, renamed, notes, ext_hits) — retidos pela janela longa
        self._events: deque = deque()
        self._canaries: dict[str, str] = {}     # caminho vigiado -> sha256 esperado
        self._canary_seen: dict[str, str] = {}  # último estado já reportado (evita repetir)
        self._canary_names: dict[str, list[str]] = {}   # pasta -> nomes desta instalação
        self._saved_canaries: dict[str, str] = {}       # todos os hashes persistidos
        self._canary_state_loaded = False
        self._last_incident = 0.0
        self._reported_warning: dict | None = None  # retrato do último aviso sev 3
        self._io_prev: dict[int, int] = {}
        self._io_delta: dict[int, int] = {}
        self._recent_files: deque = deque(maxlen=200)
        # Hash persistido é lido já na subida: canário adulterado/apagado enquanto o
        # agente estava desligado tem de aparecer no primeiro poll, não virar baseline.
        self._load_canary_state()

    # ------------------------------------------------------------ varredura
    def _list_dir(self, d: str, now: float):
        """Entradas de uma pasta: ((caminho, nome, é_dir, é_arquivo), ...).

        Cache por mtime do diretório: criar/apagar/renomear entrada muda o
        mtime da pasta, então mtime igual = mesma listagem (sem scandir).
        Modificar o CONTEÚDO de um arquivo não muda o mtime da pasta — por
        isso o stat de cada arquivo continua sendo feito em toda varredura.
        O TTL limita o estrago de sistemas de arquivos com mtime grosseiro
        (ex.: FAT, resolução de 2s): passado o TTL, relista mesmo sem mudança."""
        try:
            mtime_ns = os.stat(d).st_mtime_ns
        except OSError:
            self._dir_cache.pop(d, None)
            return ()
        hit = self._dir_cache.get(d)
        if hit is not None and hit[0] == mtime_ns and now - hit[1] < self.dir_cache_ttl_s:
            return hit[2]
        entries = []
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        entries.append((e.path, e.name,
                                        e.is_dir(follow_symlinks=False),
                                        e.is_file(follow_symlinks=False)))
                    except OSError:
                        continue
        except OSError:
            self._dir_cache.pop(d, None)
            return ()
        entries = tuple(entries)
        self._dir_cache[d] = (mtime_ns, now, entries)
        return entries

    def _scan(self, now: float | None = None) -> dict[str, tuple[int, int]]:
        now = time.time() if now is None else now
        snap: dict[str, tuple[int, int]] = {}
        stack = list(self.dirs)
        visited = set()
        while stack and len(snap) < self.max_files:
            d = stack.pop()
            if d in visited:
                continue
            visited.add(d)
            for path, name, is_dir, is_file in self._list_dir(d, now):
                if is_dir:
                    if name not in SKIP_DIRS:
                        stack.append(path)
                elif is_file:
                    try:
                        st = os.stat(path, follow_symlinks=False)
                    except OSError:
                        continue
                    snap[path] = (st.st_mtime_ns, st.st_size)
                    if len(snap) >= self.max_files:
                        break
        # Pasta que sumiu/saiu da vigia não fica no cache para sempre. Só poda
        # quando a varredura foi completa (sem bater no teto de arquivos):
        # com teto, pastas não visitadas ainda existem e o cache delas vale.
        if len(snap) < self.max_files:
            for d in list(self._dir_cache):
                if d not in visited:
                    del self._dir_cache[d]
        return snap

    def baseline(self):
        """Fotografa o estado atual como referência. Chamar depois de deploy_canaries()."""
        self._dir_cache.clear()
        self._scan_interval_s = 0.0
        self._next_full_scan_at = 0.0
        self._snap = self._scan()
        self._events.clear()
        self._reported_warning = None
        self.sample_io()

    # ------------------------------------------------------------ canários
    def _under_watch(self, path: str) -> bool:
        return any(path == d or path.startswith(d + os.sep) for d in self.dirs)

    @staticmethod
    def _normalize_path(path: str) -> str:
        p = Path(path).expanduser()
        try:
            return str(p.parent.resolve() / p.name)
        except OSError:
            return str(p)

    def _load_canary_state(self):
        """Lê canaries.json (formato v2 ou o antigo dict caminho->hash).

        Hash salvo vira o esperado e também o "já visto": se o arquivo em disco difere
        (adulterado) ou sumiu durante o desligamento, o primeiro poll acusa. Estado
        corrompido não derruba o monitor: é preservado como .corrupt e recomeça vazio.
        """
        if self._canary_state_loaded:
            return
        self._canary_state_loaded = True
        if not self.state_dir:
            return
        state_file = self.state_dir / "canaries.json"
        try:
            raw = state_file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        except OSError as e:
            log.warning("não consegui ler %s: %s", state_file, e)
            return
        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("estado de canários não é um objeto JSON")
            if "canaries" in data or "names" in data:      # formato v2
                canaries = data.get("canaries") or {}
                names = data.get("names") or {}
                if not isinstance(canaries, dict) or not isinstance(names, dict):
                    raise ValueError("estado de canários v2 malformado")
            else:                                          # formato antigo: path -> hash
                canaries, names = data, {}
        except ValueError as e:
            log.warning("estado de canários ilegível (%s); preservando cópia e recomeçando", e)
            try:
                backup = state_file.with_name(
                    f"canaries.json.corrupt-{secrets.token_hex(3)}")
                os.replace(state_file, backup)
            except OSError:
                pass
            return
        for path, digest in canaries.items():
            if isinstance(path, str) and isinstance(digest, str) and digest:
                self._saved_canaries[self._normalize_path(path)] = digest
        for folder, folder_names in names.items():
            if isinstance(folder, str) and isinstance(folder_names, list):
                valid = [n for n in folder_names
                         if isinstance(n, str) and n and os.path.basename(n) == n]
                if valid:
                    try:
                        key = str(Path(folder).expanduser().resolve())
                    except OSError:
                        key = folder
                    self._canary_names[key] = valid
        for path, digest in self._saved_canaries.items():
            if self._under_watch(path):
                self._canaries[path] = digest
                self._canary_seen.setdefault(path, digest)

    def deploy_canaries(self) -> list[str]:
        """Garante os canários nas pastas vigiadas e devolve os caminhos criados agora.

        Canário já conhecido (hash persistido ou desta execução) nunca é re-baselineado
        nem recriado: se foi adulterado ou apagado, o esperado continua o antigo e o
        primeiro poll gera o alerta. Só arquivo novo (ou pré-existente sem hash salvo,
        colisão improvável com nome aleatório) é adotado como referência.
        """
        self._load_canary_state()
        created = []
        for d in self.dirs:
            names = self._canary_names.get(d)
            if not names:
                names = _generate_canary_names()
                self._canary_names[d] = names
            for name in names:
                p = os.path.join(d, name)
                expected = self._canaries.get(p) or self._saved_canaries.get(p)
                if expected:
                    self._canaries[p] = expected
                    self._saved_canaries[p] = expected
                    self._canary_seen.setdefault(p, expected)
                    continue
                if os.path.exists(p):
                    digest = self._hash(p)
                    if not digest:
                        continue
                else:
                    content = _canary_bytes(name)
                    try:
                        with open(p, "xb") as f:
                            f.write(content)
                    except OSError as e:
                        log.warning("não consegui criar canário em %s: %s", p, e)
                        continue
                    digest = hashlib.sha256(content).hexdigest()
                    created.append(p)
                self._canaries[p] = digest
                self._saved_canaries[p] = digest
                self._canary_seen[p] = digest
        # Canários salvos sob pasta vigiada que não estão nos nomes atuais (ex.: formato
        # antigo, nomes fixos) continuam vigiados: migrar não pode apagar evidência.
        for path, digest in self._saved_canaries.items():
            if self._under_watch(path):
                self._canaries.setdefault(path, digest)
                self._canary_seen.setdefault(path, digest)
        self._save_canaries()
        return created

    @staticmethod
    def _hash(path: str) -> str:
        try:
            with open(path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except OSError:
            return ""

    def _save_canaries(self) -> bool:
        """Grava o estado (v2: nomes por pasta + hash por caminho) de forma atômica:
        temporário no mesmo diretório, fsync e os.replace. Falha não derruba o monitor
        (os canários desta execução seguem vigiados em memória), só é registrada."""
        if not self.state_dir:
            return False
        payload = json.dumps(
            {"version": 2, "names": self._canary_names,
             "canaries": self._saved_canaries},
            ensure_ascii=False, sort_keys=True)
        tmp = None
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.state_dir / f".canaries.json.tmp-{os.getpid()}-{secrets.token_hex(4)}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_dir / "canaries.json")
            tmp = None
            try:                                   # fsync do diretório (durabilidade)
                dfd = os.open(self.state_dir, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
            return True
        except OSError as e:
            log.warning("não consegui gravar o estado dos canários: %s", e)
            return False
        finally:
            if tmp is not None:
                try:
                    tmp.unlink()
                except OSError:
                    pass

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
                counters = p.io_counters()
                seen[p.pid] = getattr(counters, "write_chars", None) or counters.write_bytes
            except (psutil.Error, AttributeError, OSError):
                continue
        # Na fotografia inicial, o que já foi escrito é "passado": delta 0. Depois dela, um processo
        # visto pela primeira vez NASCEU há pouco (entre duas consultas): tudo o que ele escreveu
        # conta como recente. Sem isso, ransomware rápido escaparia da atribuição.
        first = not self._io_prev
        self._io_delta = {pid: v - self._io_prev.get(pid, v if first else 0)
                          for pid, v in seen.items()}
        self._io_prev = seen

    def attribute(self, limit: int = 5, min_delta: int = 1024) -> list[dict]:
        """Suspeitos ordenados por escritas, com o dominante marcado (se houver).

        Formato: {"pid", "name", "writes"} de sempre, mais "dominant" (bool),
        "suspend_recommended" (bool, mesmo valor), "confidence" (fatia das escritas
        entre os suspeitos) e "create_time" quando obtível — identidade (pid,
        create_time) para a resposta não suspender um pid reciclado. Quem responde
        deve suspender só dominant=True; os demais são contexto do alerta.
        A dominância é calculada sobre todos os candidatos, antes do corte `limit`.
        """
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
                    entry = {"pid": pid, "name": p.name(), "writes": delta}
                    try:
                        entry["create_time"] = p.create_time()
                    except (psutil.Error, OSError):
                        pass
                    out.append(entry)
            except psutil.Error:
                continue
        out.sort(key=lambda s: s["writes"], reverse=True)
        return _mark_dominant(out)[:limit]

    # ------------------------------------------------------------ detecção
    def _duration_label(self, seconds: float) -> str:
        if seconds >= 60:
            minutes = seconds / 60
            return f"{minutes:.0f} min" if minutes == int(minutes) else f"{minutes:.1f} min"
        return f"{seconds:.0f}s"

    def _signal_scores(self, totals: dict, long: bool) -> dict[str, tuple[int, str]]:
        """Pontos por sinal num horizonte. A janela longa tem limiares de contagem
        maiores para o nível crítico, mas taxa muito menor: é o que pega o
        low-and-slow sem transformar atividade legítima espalhada em incidente.
        Massa tem teto de 20 nos dois horizontes — sozinha, nunca vira incidente."""
        n = totals
        scores: dict[str, tuple[int, str]] = {}
        if long:
            span = self._duration_label(self.long_window_s)
            if n["notes"] >= 3:
                scores["notes"] = (60, f"{n['notes']} bilhetes de resgate criados em {span}")
            elif n["notes"]:
                scores["notes"] = (40, f"bilhete de resgate criado ({n['notes']})")
            if n["ext"] >= 20:
                scores["ext"] = (70, f"{n['ext']} arquivos com extensão típica de "
                                     f"ransomware em {span}")
            elif n["ext"] >= 8:
                scores["ext"] = (45, f"{n['ext']} arquivos com extensão típica de "
                                     f"ransomware em {span}")
            elif n["ext"] >= 3:
                scores["ext"] = (30, f"{n['ext']} arquivos com extensão típica de ransomware")
            if n["renamed"] >= 12:
                scores["renamed"] = (55, f"{n['renamed']} arquivos renomeados com extensão "
                                         f"acrescentada em {span}")
            elif n["renamed"] >= 5:
                scores["renamed"] = (40, f"{n['renamed']} arquivos renomeados com extensão "
                                         f"acrescentada")
            if n["entropy"] >= 20:
                scores["entropy"] = (70, f"{n['entropy']} arquivos viraram dados aleatórios "
                                         f"em {span} (criptografia lenta)")
            elif n["entropy"] >= 10:
                scores["entropy"] = (50, f"{n['entropy']} arquivos viraram dados aleatórios "
                                         f"(criptografia)")
            elif n["entropy"] >= 5:
                scores["entropy"] = (25, f"{n['entropy']} arquivos com entropia alta")
            if n["changed"] >= 120:
                scores["changed"] = (20, f"{n['changed']} arquivos alterados em {span}")
            elif n["changed"] >= 60:
                scores["changed"] = (10, f"{n['changed']} arquivos alterados em {span}")
        else:
            if n["notes"]:
                scores["notes"] = (40, f"bilhete de resgate criado ({n['notes']})")
            if n["ext"] >= 3:
                scores["ext"] = (30, f"{n['ext']} arquivos com extensão típica de ransomware")
            if n["renamed"] >= 5:
                scores["renamed"] = (40, f"{n['renamed']} arquivos renomeados com extensão "
                                         f"acrescentada")
            if n["entropy"] >= 10:
                scores["entropy"] = (50, f"{n['entropy']} arquivos viraram dados aleatórios "
                                         f"(criptografia)")
            elif n["entropy"] >= 5:
                scores["entropy"] = (25, f"{n['entropy']} arquivos com entropia alta")
            if n["changed"] >= self.mass_threshold:
                scores["changed"] = (20, f"{n['changed']} arquivos alterados em "
                                         f"{self._duration_label(self.window_s)}")
        return scores

    @staticmethod
    def _totals(events) -> dict:
        return {
            "changed": sum(e[1] for e in events),
            "entropy": sum(e[2] for e in events),
            "renamed": sum(e[3] for e in events),
            "notes": sum(e[4] for e in events),
            "ext": sum(e[5] for e in events),
        }

    def poll(self, now: float | None = None) -> RansomIncident | None:
        """Um poll. Completo por padrão; só-canário quando o backoff adaptativo
        espaçou a varredura (cara + quieta). O canário é conferido sempre."""
        now = time.time() if now is None else now
        if now < self._next_full_scan_at:
            return self._poll_canary_only(now)
        t0 = time.perf_counter()
        incident, changed = self._poll_full(now)
        duration = time.perf_counter() - t0
        self.last_scan_s = duration
        self.full_scans += 1
        if changed > 0 or incident is not None or duration <= self.scan_budget_s:
            # Atividade (ou varredura barata): ritmo normal, sem espaçar.
            # Espaçamento só existe para pasta quieta com varredura cara.
            self._scan_interval_s = 0.0
        else:
            # Alvo: a varredura custar no máximo ~10% do tempo, com teto.
            self._scan_interval_s = min(self.max_scan_interval_s, duration / 0.10)
            log.info("ransomware: varredura completa custou %.2fs numa pasta quieta; "
                     "espaçando para %.0fs (canários seguem a cada poll)",
                     duration, self._scan_interval_s)
        self._next_full_scan_at = now + self._scan_interval_s
        return incident

    def perf_stats(self) -> dict:
        """Números da varredura para status/doctor (ver agent.cycle_metrics)."""
        return {"last_scan_ms": round(self.last_scan_s * 1000, 1),
                "scan_interval_s": round(self._scan_interval_s, 1),
                "full_scans": self.full_scans, "skipped_polls": self.skipped_polls,
                "files": len(self._snap), "dirs_cached": len(self._dir_cache)}

    def _poll_canary_only(self, now: float) -> RansomIncident | None:
        """Poll barato durante o backoff: só os canários (poucos arquivos).
        Violação aqui é o mesmo incidente crítico do poll completo, consome os
        eventos acumulados e cancela o espaçamento — o próximo poll é completo."""
        self.skipped_polls += 1
        hits = self._check_canaries()
        if not hits:
            return None
        self._scan_interval_s = 0.0
        self._next_full_scan_at = 0.0
        self._last_incident = now
        self._events.clear()
        self._reported_warning = None
        self.sample_io()    # atribuição com delta fresco, cobrindo o espaçamento
        return RansomIncident(
            severity=5, score=100,
            reasons=[f"arquivo-isca violado ({len(hits)})"],
            files=list(hits)[:10], canary_hit=True, suspects=self.attribute())

    def _poll_full(self, now: float):
        """Varredura completa + sinais. Devolve (incidente|None, arquivos mudados)."""
        new = self._scan(now)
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
        while self._events and now - self._events[0][0] > self.long_window_s:
            self._events.popleft()

        # --- dois horizontes; cada sinal vale o maior, nunca a soma (sem dupla contagem) ---
        long_totals = self._totals(self._events)
        short_totals = self._totals(
            e for e in self._events if now - e[0] <= self.window_s)
        short_scores = self._signal_scores(short_totals, long=False)
        long_scores = self._signal_scores(long_totals, long=True)
        score = 0
        reasons: list[str] = []
        for signal in ("notes", "ext", "renamed", "entropy", "changed"):
            best = max(short_scores.get(signal, (0, "")), long_scores.get(signal, (0, "")),
                       key=lambda item: item[0])
            if best[0]:
                score += best[0]
                reasons.append(best[1])

        canary_hits = self._check_canaries()
        if canary_hits:
            score += 100
            reasons.insert(0, f"arquivo-isca violado ({len(canary_hits)})")

        if score < 40:
            self._reported_warning = None    # acúmulo zerou/esfriou: próximo aviso é novo
            return None, changed
        severity = 5 if (canary_hits or score >= 70) else 3
        if now - self._last_incident < self.cooldown_s and not canary_hits:
            return None, changed             # evidência fica na janela; emite ao sair do cooldown
        if severity == 3 and self._reported_warning is not None:
            # Mesmo acúmulo da janela longa não repete o aviso: só com evidência nova
            # relevante (ou escalação para crítico, que não passa por aqui).
            prev = self._reported_warning
            grew = score >= prev["score"] + 20 or any(
                long_totals[k] - prev["totals"][k] >= _REWARN_INCREMENT[k]
                for k in _REWARN_INCREMENT)
            if not grew:
                return None, changed
        self._last_incident = now
        if severity >= 5:
            # Incidente crítico consome os eventos: os mesmos arquivos não geram outro
            # incidente depois do cooldown; reincidência exige evidência nova.
            self._events.clear()
            self._reported_warning = None
        else:
            self._reported_warning = {"score": score, "totals": dict(long_totals)}
        return RansomIncident(
            severity=severity, score=score, reasons=reasons,
            files=list(self._recent_files)[-10:], canary_hit=bool(canary_hits),
            suspects=self.attribute() if severity >= 5 else []), changed
