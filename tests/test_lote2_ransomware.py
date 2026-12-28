"""Testes do LOTE 2 do monitor de ransomware (revisão 27/12, item P1.11 / melhoria 13).

Cobre: janela longa low-and-slow, entropia em início/meio/fim (cabeçalho preservado e
criptografia intermitente), canários com nome aleatório persistido + conteúdo Office
válido + hash lido na subida (restart com canário adulterado/apagado, migração do
formato antigo, escrita atômica) e atribuição só do suspeito dominante.

Tudo em pastas temporárias; nenhum arquivo real é criptografado.
"""
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from orcs.ransom import (
    LEGACY_CANARY_NAMES,
    RansomwareMonitor,
    _canary_bytes,
    _entropy_sample_offsets,
    _file_entropy,
    _generate_canary_names,
    _mark_dominant,
    entropy,
)

LOREM = ("Relatório mensal de vendas. Cliente pagou a fatura, pedido enviado, estoque "
         "atualizado. ") * 25
T0 = 1_000_000.0   # relógio simulado dos polls (longe do cooldown inicial)


def make_docs(d: Path, n=60, ext=".txt"):
    d.mkdir(parents=True, exist_ok=True)
    paths = []
    for i in range(n):
        p = d / f"documento_{i:03d}{ext}"
        p.write_text(LOREM + f" #{i}", encoding="utf-8")
        paths.append(p)
    return paths


def monitor(d: Path, state_dir=None, canaries=False, **kw):
    m = RansomwareMonitor([d], state_dir=state_dir, **kw)
    if canaries:
        m.deploy_canaries()
    m.baseline()
    return m


def encrypt_in_place(paths):
    for p in paths:
        p.write_bytes(os.urandom(2048))


# ------------------------------------------------------------ janela longa
def test_low_and_slow_in_place_accumulates_and_escalates(tmp_path):
    """4 arquivos a cada 20s: a janela curta (15s) nunca vê mais de 4, mas a longa
    acumula — aviso ao cruzar 10, sem repetir o mesmo aviso, e crítico ao chegar a 20."""
    files = make_docs(tmp_path / "w", 40)
    m = monitor(tmp_path / "w")
    results = []
    for batch in range(5):
        encrypt_in_place(files[batch * 4:(batch + 1) * 4])
        results.append(m.poll(now=T0 + batch * 20))
    assert results[0] is None and results[1] is None          # 4 e 8: ainda fraco
    assert results[2] is not None and results[2].severity == 3   # 12 acumulados: aviso
    assert results[3] is None                                 # mesmo acúmulo: não repete
    assert results[4] is not None and results[4].severity == 5   # 20 acumulados: crítico
    assert "10 min" in results[4].summary()
    # Crítico consome os eventos: os mesmos arquivos não geram outro incidente.
    assert m.poll(now=T0 + 200) is None


def test_low_and_slow_with_rename_is_critical_via_long_window(tmp_path):
    """4 renomeados p/ .locked a cada 20s: cada lote sozinho fica abaixo do limiar
    (extensão típica = 30), dois lotes na janela longa combinam os sinais."""
    files = make_docs(tmp_path / "w", 20)
    m = monitor(tmp_path / "w")
    for p in files[:4]:
        p.write_bytes(os.urandom(2048))
        p.rename(str(p) + ".locked")
    assert m.poll(now=T0) is None
    for p in files[4:8]:
        p.write_bytes(os.urandom(2048))
        p.rename(str(p) + ".locked")
    inc = m.poll(now=T0 + 20)      # janela curta só enxerga o segundo lote
    assert inc is not None and inc.severity == 5, inc
    assert "10 min" in inc.summary()


def test_mass_alone_over_long_window_never_becomes_incident(tmp_path):
    """Massa sozinha continua sem resposta automática (nem aviso): 160 edições de texto
    espalhadas em 10 min têm teto de 20 pontos, abaixo do limiar de 40."""
    files = make_docs(tmp_path / "w", 40)
    m = monitor(tmp_path / "w")
    for batch in range(4):
        for p in files:
            p.write_text(LOREM + f" revisado {batch} " * 40, encoding="utf-8")
        assert m.poll(now=T0 + batch * 60) is None


def test_cooldown_blocks_and_evidence_is_not_lost(tmp_path):
    files = make_docs(tmp_path / "w", 60)
    m = monitor(tmp_path / "w")                    # cooldown padrão: 20s
    encrypt_in_place(files[:20])
    inc = m.poll(now=T0)
    assert inc is not None and inc.severity == 5
    encrypt_in_place(files[20:40])
    assert m.poll(now=T0 + 5) is None              # dentro do cooldown: segura
    inc2 = m.poll(now=T0 + 25)                     # evidência retida emite ao sair
    assert inc2 is not None and inc2.severity == 5
    assert m.poll(now=T0 + 100) is None            # e não repete depois de consumida


def test_long_window_expires_old_weak_signals(tmp_path):
    """Sinal fraco velho (>10 min) não soma com sinal novo: sem memória infinita."""
    files = make_docs(tmp_path / "w", 20)
    m = monitor(tmp_path / "w")
    encrypt_in_place(files[:8])
    assert m.poll(now=T0) is None                  # 8 de entropia: 25 pontos
    encrypt_in_place(files[8:16])
    # 11 min depois, os 8 primeiros expiraram: continua 8, não vira 16.
    assert m.poll(now=T0 + 660) is None


# ------------------------------------------------------------ entropia amostrada
def test_entropy_detects_preserved_header(tmp_path):
    """Cabeçalho de texto intacto + corpo cifrado: os primeiros 4 KB são texto puro
    (o desenho antigo não via nada), a amostra do meio/fim pega."""
    p = tmp_path / "doc.txt"
    header = (LOREM * 4).encode()[:4096]
    assert entropy(header) < 5.0
    p.write_bytes(header + os.urandom(64 * 1024))
    assert _file_entropy(str(p)) >= 7.5


def test_entropy_detects_intermittent_middle_block(tmp_path):
    p = tmp_path / "doc.txt"
    text = (LOREM * 200).encode()
    middle = len(text) // 2
    p.write_bytes(text[:middle] + os.urandom(8192) + text[middle:])
    assert _file_entropy(str(p)) >= 7.5


def test_entropy_samples_large_file_without_reading_it_all(tmp_path):
    p = tmp_path / "grande.txt"
    with open(p, "wb") as f:
        f.write((LOREM * 4).encode()[:4096])       # cabeçalho texto
        f.seek(20 * 1024 * 1024)                   # arquivo grande, corpo esparso
        f.write(os.urandom(8192))                  # trecho cifrado no fim
    offsets = _entropy_sample_offsets(p.stat().st_size)
    assert len(offsets) == 3 and offsets[0] == 0 and offsets[-1] > 20 * 1024 * 1024 - 8192
    assert _file_entropy(str(p)) >= 7.5


def test_entropy_plain_text_stays_low(tmp_path):
    p = tmp_path / "doc.txt"
    p.write_text(LOREM * 100, encoding="utf-8")
    assert _file_entropy(str(p)) < 5.0
    small = tmp_path / "pequeno.txt"
    small.write_bytes(os.urandom(100))
    assert _file_entropy(str(small)) is None       # abaixo do tamanho mínimo


def test_header_preserved_encryption_triggers_poll(tmp_path):
    files = make_docs(tmp_path / "w", 20)
    m = monitor(tmp_path / "w")
    header = (LOREM * 4).encode()[:4096]
    for p in files:
        p.write_bytes(header + os.urandom(16384))
    inc = m.poll(now=T0)
    assert inc is not None and inc.severity == 5, inc
    assert "aleatórios" in inc.summary()


# ------------------------------------------------------------ canários
def test_canary_names_are_random_and_plausible():
    pairs = [tuple(_generate_canary_names()) for _ in range(30)]
    assert len(set(pairs)) > 25                    # aleatórios, não uma lista fixa
    for first, last in pairs:
        assert first.startswith("00_") and first.endswith(".docx")
        assert last.startswith("zz_") and last.endswith(".xlsx")
        assert "orcs" not in first and "isca" not in first
        assert first not in LEGACY_CANARY_NAMES and last not in LEGACY_CANARY_NAMES


def test_canary_content_is_valid_office_zip(tmp_path):
    make_docs(tmp_path / "w", 3)
    m = monitor(tmp_path / "w", state_dir=tmp_path / "state", canaries=True)
    assert len(m._canaries) == 2
    for path in m._canaries:
        assert zipfile.is_zipfile(path)
        with zipfile.ZipFile(path) as z:
            assert "[Content_Types].xml" in z.namelist()
            for part in z.namelist():              # todo XML do pacote é bem-formado
                ElementTree.fromstring(z.read(part))
            main = "word/document.xml" if path.endswith(".docx") else "xl/worksheets/sheet1.xml"
            assert "Arquivo-isca do ORCS" in z.read(main).decode("utf-8")
    # Recriar com o mesmo nome gera os mesmos bytes (hash estável por instalação).
    name = Path(next(iter(m._canaries))).name
    assert hashlib.sha256(_canary_bytes(name)).hexdigest() in m._canaries.values()


def test_canary_state_persists_names_and_hashes(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    make_docs(watch, 3)
    m1 = monitor(watch, state_dir=state, canaries=True)
    data = json.loads((state / "canaries.json").read_text(encoding="utf-8"))
    assert data["version"] == 2
    assert data["canaries"] == m1._canaries
    assert sorted(data["names"].values())[0] == sorted(
        Path(p).name for p in m1._canaries)
    assert not list(state.glob(".canaries.json.tmp-*"))   # escrita atômica sem resíduo
    # Restart íntegro: mesmos nomes, nenhum canário recriado, silêncio no poll.
    m2 = RansomwareMonitor([watch], state_dir=state)
    assert m2.deploy_canaries() == []
    assert m2._canaries == m1._canaries
    m2.baseline()
    assert m2.poll(now=T0) is None


def test_restart_with_tampered_canary_alerts_on_first_poll(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    make_docs(watch, 3)
    m1 = monitor(watch, state_dir=state, canaries=True)
    canary = next(iter(m1._canaries))
    expected = m1._canaries[canary]
    Path(canary).write_bytes(os.urandom(512))      # adulterado com o agente desligado
    tampered = Path(canary).read_bytes()

    m2 = RansomwareMonitor([watch], state_dir=state)
    created = m2.deploy_canaries()
    assert canary not in created                   # não recria nem sobrescreve
    assert Path(canary).read_bytes() == tampered   # evidência preservada
    assert m2._canaries[canary] == expected        # esperado continua o hash antigo
    saved = json.loads((state / "canaries.json").read_text(encoding="utf-8"))
    assert saved["canaries"][canary] == expected   # estado não foi re-baselineado
    m2.baseline()
    inc = m2.poll(now=T0)
    assert inc is not None and inc.severity == 5 and inc.canary_hit
    assert m2.poll(now=T0 + 60) is None            # uma vez só


def test_restart_with_deleted_canary_alerts_on_first_poll(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    make_docs(watch, 3)
    m1 = monitor(watch, state_dir=state, canaries=True)
    canary = next(iter(m1._canaries))
    os.remove(canary)                              # apagado com o agente desligado

    m2 = RansomwareMonitor([watch], state_dir=state)
    assert canary not in m2.deploy_canaries()      # deploy não ressuscita o canário
    assert not os.path.exists(canary)
    m2.baseline()
    inc = m2.poll(now=T0)
    assert inc is not None and inc.severity == 5 and inc.canary_hit


def test_redeploy_same_monitor_does_not_rebaseline(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    make_docs(watch, 3)
    m = monitor(watch, state_dir=state, canaries=True)
    canary = next(iter(m._canaries))
    Path(canary).write_bytes(os.urandom(512))
    assert m.deploy_canaries() == []               # segundo deploy não adota o novo hash
    inc = m.poll(now=T0)
    assert inc is not None and inc.canary_hit


def test_legacy_canaries_json_is_migrated_and_still_watched(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    watch.mkdir(parents=True)
    state.mkdir(parents=True)
    legacy = {}
    for name in LEGACY_CANARY_NAMES:               # instalação antiga: texto em .docx
        p = watch / name
        p.write_text("Arquivo-isca do ORCS.\n" * 20, encoding="utf-8")
        legacy[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    (state / "canaries.json").write_text(json.dumps(legacy), encoding="utf-8")
    # Um dos canários antigos foi adulterado antes da migração.
    victim = watch / LEGACY_CANARY_NAMES[0]
    victim.write_bytes(os.urandom(512))

    m = RansomwareMonitor([watch], state_dir=state)
    m.deploy_canaries()
    assert m._canaries[str(victim)] == legacy[str(victim)]   # hash antigo preservado
    assert len(m._canaries) == 4                   # 2 antigos vigiados + 2 novos aleatórios
    data = json.loads((state / "canaries.json").read_text(encoding="utf-8"))
    assert data["version"] == 2 and data["canaries"][str(victim)] == legacy[str(victim)]
    m.baseline()
    inc = m.poll(now=T0)
    assert inc is not None and inc.canary_hit


def test_corrupt_canary_state_does_not_crash_and_is_preserved(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    watch.mkdir(parents=True)
    state.mkdir(parents=True)
    (state / "canaries.json").write_text("{quebrado", encoding="utf-8")
    m = RansomwareMonitor([watch], state_dir=state)
    created = m.deploy_canaries()
    assert len(created) == 2
    assert list(state.glob("canaries.json.corrupt-*"))       # cópia preservada
    m.baseline()
    assert m.poll(now=T0) is None


def test_atomic_save_failure_keeps_previous_state(tmp_path):
    watch, state = tmp_path / "w", tmp_path / "state"
    m = monitor(watch, state_dir=state, canaries=True)
    before = (state / "canaries.json").read_text(encoding="utf-8")
    with mock.patch("orcs.ransom.os.replace", side_effect=OSError("disco cheio")):
        assert m._save_canaries() is False         # falha registrada, sem derrubar
    assert (state / "canaries.json").read_text(encoding="utf-8") == before
    assert not list(state.glob(".canaries.json.tmp-*"))


# ------------------------------------------------------------ atribuição dominante
def _suspects(*writes):
    return [{"pid": 1000 + i, "name": f"p{i}", "writes": w} for i, w in enumerate(writes)]


def test_dominant_by_ratio():
    out = _mark_dominant(_suspects(300, 100, 100, 100))   # 3x o segundo, 50% do total
    assert [s["dominant"] for s in out] == [True, False, False, False]
    assert out[0]["suspend_recommended"] is True
    assert out[0]["confidence"] == 0.5


def test_dominant_by_share():
    out = _mark_dominant(_suspects(700, 300))             # 70% do total, sem 3x
    assert out[0]["dominant"] is True and out[1]["dominant"] is False
    assert out[0]["confidence"] == 0.7


def test_no_dominant_when_ambiguous():
    out = _mark_dominant(_suspects(10000, 9000))          # editor/sync junto: ninguém
    assert not any(s["dominant"] for s in out)
    assert not any(s["suspend_recommended"] for s in out)


def test_single_suspect_is_dominant():
    out = _mark_dominant(_suspects(5000))
    assert out[0]["dominant"] is True and out[0]["confidence"] == 1.0
    assert _mark_dominant([]) == []


def test_attribute_marks_only_dominant_real_process(tmp_path):
    watch = tmp_path / "w"
    make_docs(watch, 3)
    m = monitor(watch)
    procs = [subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(30)"],
                              cwd=watch, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) for _ in range(2)]
    try:
        m._io_delta = {procs[0].pid: 100_000, procs[1].pid: 2_000}
        out = m.attribute()
        assert [s["pid"] for s in out] == [procs[0].pid, procs[1].pid]
        assert out[0]["dominant"] is True and out[0]["suspend_recommended"] is True
        assert out[1]["dominant"] is False
        assert out[0]["confidence"] >= 0.98
        assert out[0]["create_time"] > 0          # identidade p/ não suspender pid reciclado
        # Escritas parecidas: nenhum dominante, mesmo cortando a lista em 1.
        m._io_delta = {procs[0].pid: 10_000, procs[1].pid: 9_000}
        out = m.attribute(limit=1)
        assert len(out) == 1 and out[0]["dominant"] is False
    finally:
        for p in procs:
            p.kill()
            p.wait(timeout=5)
