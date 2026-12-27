"""Testes do monitor de ransomware.

Nenhum arquivo real é criptografado: tudo acontece em pastas temporárias, com dados aleatórios
simulando o efeito da criptografia.
"""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import psutil

from orcs.agent import Agent
from orcs.isolation import DryRunner, NetworkIsolator
from orcs.ransom import RansomwareMonitor, entropy
from orcs.store import Store

LOREM = ("Relatório mensal de vendas. Cliente pagou a fatura, pedido enviado, estoque "
         "atualizado. ") * 25


def make_docs(d: Path, n=60, ext=".txt"):
    d.mkdir(parents=True, exist_ok=True)
    paths = []
    for i in range(n):
        p = d / f"documento_{i:03d}{ext}"
        p.write_text(LOREM + f" #{i}", encoding="utf-8")
        paths.append(p)
    return paths


def monitor(d: Path, canaries=False, **kw):
    m = RansomwareMonitor([d], **kw)
    if canaries:
        m.deploy_canaries()
    m.baseline()
    return m


def _stopped(pid, want=True, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if (psutil.Process(pid).status() == psutil.STATUS_STOPPED) == want:
                return True
        except psutil.NoSuchProcess:
            return False
        time.sleep(0.03)
    return False


# ---------------------------------------------------------------- entropia
def test_entropy_sanity():
    assert entropy(b"") == 0.0
    assert entropy(b"aaaa" * 500) == 0.0
    assert entropy(LOREM.encode()) < 5.0
    assert entropy(os.urandom(4096)) > 7.8


# ---------------------------------------------------------------- NÃO deve disparar
def test_normal_edits_do_not_trigger(tmp_path):
    files = make_docs(tmp_path / "w", 60)
    m = monitor(tmp_path / "w")
    for p in files:                       # edição em massa legítima (texto continua texto)
        p.write_text(LOREM + " revisado " * 40, encoding="utf-8")
    assert m.poll() is None


def test_git_checkout_like_rewrite_does_not_trigger(tmp_path):
    files = make_docs(tmp_path / "w", 120, ext=".py")
    m = monitor(tmp_path / "w")
    for i, p in enumerate(files):
        p.write_text(f"# versão nova {i}\n" + "def f():\n    return 1\n" * 60)
    assert m.poll() is None


def test_compressed_files_do_not_count_as_encryption(tmp_path):
    d = tmp_path / "w"
    d.mkdir()
    m = monitor(d)
    for i in range(60):                   # fotos/zips são aleatórios por natureza
        (d / f"foto_{i}.jpg").write_bytes(os.urandom(4096))
        (d / f"pacote_{i}.zip").write_bytes(os.urandom(4096))
    assert m.poll() is None


def test_empty_and_missing_dirs_are_safe(tmp_path):
    m = RansomwareMonitor([tmp_path / "nao_existe"])
    m.baseline()
    assert m.poll() is None


# ---------------------------------------------------------------- DEVE disparar
def test_encryption_with_rename_is_critical(tmp_path):
    files = make_docs(tmp_path / "w", 40)
    m = monitor(tmp_path / "w")
    for p in files:                       # criptografa e renomeia, como ransomware típico
        p.write_bytes(os.urandom(2048))
        p.rename(str(p) + ".locked")
    inc = m.poll()
    assert inc is not None and inc.severity == 5
    text = inc.summary()
    assert "aleatórios" in text and "renomeados" in text and "extensão típica" in text


def test_in_place_encryption_without_rename_is_detected(tmp_path):
    files = make_docs(tmp_path / "w", 40)
    m = monitor(tmp_path / "w")
    for p in files:                       # sobrescreve no lugar, sem renomear
        p.write_bytes(os.urandom(2048))
    inc = m.poll()
    assert inc is not None and inc.severity == 5, inc


def test_ransom_note_alone_is_only_a_warning(tmp_path):
    make_docs(tmp_path / "w", 10)
    m = monitor(tmp_path / "w")
    (tmp_path / "w" / "HOW_TO_DECRYPT_FILES.txt").write_text("pague em bitcoin")
    inc = m.poll()
    assert inc is not None and inc.severity == 3   # aviso: não aciona resposta automática
    assert "resgate" in inc.summary()


def test_canary_triggers_immediately_and_only_once(tmp_path):
    make_docs(tmp_path / "w", 5)
    m = monitor(tmp_path / "w", canaries=True)
    canary = [p for p in m._canaries][0]
    assert os.path.exists(canary)
    assert m.poll() is None                         # sem mexer: silêncio
    Path(canary).write_bytes(os.urandom(512))       # um único arquivo-isca alterado
    inc = m.poll()
    assert inc is not None and inc.severity == 5 and inc.canary_hit
    assert m.poll() is None                         # não repete o mesmo alerta
    os.remove([p for p in m._canaries][1])          # outra violação: alerta de novo
    inc2 = m.poll()
    assert inc2 is not None and inc2.canary_hit


def test_canary_deleted_or_renamed(tmp_path):
    make_docs(tmp_path / "w", 3)
    m = monitor(tmp_path / "w", canaries=True)
    c = [p for p in m._canaries][0]
    os.rename(c, c + ".locked")
    inc = m.poll()
    assert inc is not None and inc.canary_hit


# ---------------------------------------------------------------- processo real
SIM = """
import os, sys, time
d = sys.argv[1]
os.chdir(d)
for f in sorted(x for x in os.listdir(d) if x.endswith(".txt")):
    n = os.path.getsize(f)
    with open(f, "wb") as o:
        o.write(os.urandom(max(n, 2048)))
    os.rename(f, f + ".locked")
    time.sleep(0.1)
time.sleep(60)
"""


def _start_sim(tmp_path, watch):
    script = tmp_path / "scripts" / "sim_ransom.py"      # fora da pasta vigiada
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(SIM)
    return subprocess.Popen([sys.executable, "-I", str(script), str(watch)],
                            start_new_session=True, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def _kill_group(proc):
    for sig in (signal.SIGCONT, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
    proc.wait(timeout=5)


def test_real_process_is_attributed(tmp_path):
    watch = tmp_path / "w"
    make_docs(watch, 80)
    m = monitor(watch)
    sim = _start_sim(tmp_path, watch)
    try:
        inc, end = None, time.time() + 20
        while inc is None and time.time() < end:
            time.sleep(0.2)
            inc = m.poll()
            if inc is not None and inc.severity < 5:
                inc = None
        assert inc is not None, "ransomware simulado não foi detectado"
        assert sim.pid in [s["pid"] for s in inc.suspects], inc.suspects
    finally:
        _kill_group(sim)


def test_agent_suspends_process_and_isolates_network(tmp_path):
    watch = tmp_path / "w"
    make_docs(watch, 80)
    iso = NetworkIsolator(tmp_path / "iso", os_name="linux", runner=DryRunner())
    ag = Agent(store=Store(tmp_path / "db"), auto_respond=True, watch_dirs=[watch],
               auto_isolate=True, isolator=iso)
    sim = _start_sim(tmp_path, watch)
    try:
        out, end = None, time.time() + 20
        while time.time() < end:
            time.sleep(0.2)
            out = ag.ransom_poll_once()
            if out and out["severidade"] >= 5:
                break
        assert out and out["severidade"] >= 5, "incidente crítico não ocorreu"
        assert _stopped(sim.pid, True), "processo do ransomware deveria estar suspenso"
        assert iso.is_active(), "rede deveria estar isolada"
        assert ["nft", "add", "table", "inet", "orcs_isolation"] in iso.runner.commands
        acts = [a[2] for a in ag.store.recent_actions(10)]
        assert "suspend(ransomware)" in acts and "isolate(ransomware)" in acts
    finally:
        _kill_group(sim)


def test_agent_without_auto_flags_only_alerts(tmp_path):
    watch = tmp_path / "w"
    make_docs(watch, 80)
    iso = NetworkIsolator(tmp_path / "iso", os_name="linux", runner=DryRunner())
    ag = Agent(store=Store(tmp_path / "db"), auto_respond=False, watch_dirs=[watch],
               auto_isolate=False, isolator=iso)
    sim = _start_sim(tmp_path, watch)
    try:
        out, end = None, time.time() + 20
        while time.time() < end:
            time.sleep(0.2)
            out = ag.ransom_poll_once()
            if out and out["severidade"] >= 5:
                break
        assert out and out["severidade"] >= 5
        assert _stopped(sim.pid, False, timeout=0.5), "sem --auto-respond nada deve ser suspenso"
        assert not iso.is_active() and iso.runner.commands == []
        assert any(a[3] == "ransomware" or a[4] == "ransomware"
                   for a in ag.store.recent_alerts()), "o alerta deve ficar registrado"
    finally:
        _kill_group(sim)


def test_process_born_between_two_polls_is_still_attributed(tmp_path):
    """Regressão: com poucas consultas por segundo, o ransomware nasce e já começa a criptografar
    ENTRE duas consultas. Na primeira vez que o processo é visto, tudo o que ele escreveu até ali
    precisa contar (antes contava zero e ele escapava da suspensão)."""
    watch = tmp_path / "w"
    make_docs(watch, 80)
    m = monitor(watch)                       # baseline: o processo ainda não existe
    sim = _start_sim(tmp_path, watch)
    try:
        time.sleep(1.6)                      # nenhuma consulta enquanto ele já criptografa
        inc = m.poll()
        assert inc is not None and inc.severity == 5, inc
        assert sim.pid in [s["pid"] for s in inc.suspects], inc.suspects
    finally:
        _kill_group(sim)
