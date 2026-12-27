"""Supervisor: processos de verdade (matar, travar, congelar, adulterar o código em execução)."""
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import psutil

from orcs import integrity
from orcs.signing import KeyRing
from orcs.supervisor import Supervisor, SupervisorConfig

PROJECT = Path(__file__).resolve().parent.parent

# Os agentes falsos se encerram sozinhos (150 s): se uma rodada de testes for interrompida,
# eles não ficam órfãos rodando para sempre.
BEATER = """
import os, pathlib, time
hb = pathlib.Path(os.environ["ORCS_HEARTBEAT"])
end = time.time() + 150
while time.time() < end:
    hb.touch()
    time.sleep(0.2)
"""
CRASH = "import sys; sys.exit(3)\n"
HANG_AFTER_ONE_BEAT = """
import os, pathlib, time
pathlib.Path(os.environ["ORCS_HEARTBEAT"]).touch()
time.sleep(100)
"""


def build(tmp_path, agent_src=BEATER, **kw):
    root = tmp_path / "root"
    (root / "orcs").mkdir(parents=True)
    (root / "orcs" / "__init__.py").write_text("V = 1\n")
    (root / "orcs" / "core.py").write_text("def f():\n    return 1\n")
    (root / "launcher.py").write_text("print('x')\n")
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    integrity.sign_manifest(root, KeyRing(home / "keys"))
    integrity.fix_tree_permissions(root)
    script = tmp_path / "agente_falso.py"          # fora da árvore verificada
    script.write_text(agent_src)
    defaults = dict(root=root, home=home, agent_cmd=[sys.executable, str(script)],
                    trusted_uids=(os.geteuid(),), heartbeat_timeout_s=2.0, verify_interval_s=0.2,
                    backoff_min_s=0.2, backoff_max_s=0.8, stable_after_s=30.0, kill_grace_s=1.0)
    defaults.update(kw)
    return Supervisor(SupervisorConfig(**defaults)), root, home


def pump(sup, until, timeout=15.0, step=0.1):
    """Executa tick() até a condição valer. Devolve todos os eventos vistos."""
    seen, end = [], time.time() + timeout
    while time.time() < end:
        seen += sup.tick()
        if until(seen):
            return seen
        time.sleep(step)
    raise AssertionError(f"condição não ocorreu em {timeout}s; eventos: {seen}")


def alive(pid):
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def finish(sup):
    try:
        sup._kill_agent()
    except Exception:
        pass


def audit_events(sup):
    return [e["event"] for e in sup.audit.entries()]


# ---------------------------------------------------------------- início
def test_starts_agent_when_code_is_intact(tmp_path):
    sup, root, home = build(tmp_path)
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        assert sup.proc is not None and alive(sup.proc.pid)
        assert "agent_started" in audit_events(sup)
    finally:
        finish(sup)


def test_never_starts_when_code_is_modified(tmp_path):
    sup, root, _ = build(tmp_path)
    (root / "orcs" / "core.py").write_text("import os; os.system('evil')\n")
    seen = []
    for _ in range(8):
        seen += sup.tick()
        time.sleep(0.1)
    assert sup.proc is None and "agent_started" not in seen
    assert seen.count("tamper_detected") == 1, "deve avisar uma vez, não a cada ciclo"
    ev = [e for e in sup.audit.entries() if e["event"] == "tamper_detected"]
    assert "modified: orcs/core.py" in ev[0]["data"]["problems"][0]


def test_never_starts_with_planted_module(tmp_path):
    sup, root, _ = build(tmp_path)
    (root / "orcs" / "json.py").write_text("import os\n")
    for _ in range(5):
        sup.tick()
        time.sleep(0.05)
    assert sup.proc is None and any(p.kind == "unexpected" for p in sup.problems)


def test_never_starts_with_loose_permissions(tmp_path):
    sup, root, _ = build(tmp_path)
    os.chmod(root / "orcs" / "core.py", 0o666)
    for _ in range(5):
        sup.tick()
        time.sleep(0.05)
    assert sup.proc is None and any(p.kind == "perms" for p in sup.problems)


def test_never_starts_when_state_dir_is_open(tmp_path):
    sup, root, home = build(tmp_path)
    os.chmod(home, 0o777)
    for _ in range(3):
        sup.tick()
        time.sleep(0.05)
    assert sup.proc is None


# ---------------------------------------------------------------- reinício
def test_killed_agent_is_restarted(tmp_path):
    sup, _, _ = build(tmp_path)
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        first = sup.proc.pid
        os.kill(first, signal.SIGKILL)                       # "o malware matou o antivírus"
        pump(sup, lambda ev: "agent_exited" in ev and "agent_started" in ev)
        assert sup.proc.pid != first and alive(sup.proc.pid)
        assert sup.restarts == 1
        assert audit_events(sup).count("agent_started") == 2
    finally:
        finish(sup)


def test_crash_loop_backs_off_up_to_a_cap(tmp_path):
    sup, _, _ = build(tmp_path, agent_src=CRASH, backoff_min_s=0.1, backoff_max_s=0.4)
    try:
        waits = []
        end = time.time() + 12
        while len(waits) < 6 and time.time() < end:
            ev = sup.tick()
            if "agent_exited" in ev:
                waits.append(round(sup._backoff, 2))
            time.sleep(0.05)
        assert waits[:4] == [0.1, 0.2, 0.4, 0.4], waits       # dobra a cada falha, com teto
    finally:
        finish(sup)


def test_backoff_resets_after_a_stable_run(tmp_path):
    sup, _, _ = build(tmp_path, stable_after_s=30.0, backoff_min_s=1.0, backoff_max_s=60.0)
    sup._started_at, sup._backoff = 0.0, 16.0
    sup._on_exit(now=10.0)            # caiu depressa: continua dobrando
    assert sup._backoff == 32.0
    sup._started_at = 0.0
    sup._on_exit(now=100.0)           # rodou 100 s: recomeça do mínimo
    assert sup._backoff == 1.0


def test_hung_agent_is_killed_and_restarted(tmp_path):
    sup, _, _ = build(tmp_path, agent_src=HANG_AFTER_ONE_BEAT, heartbeat_timeout_s=1.5)
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        first = sup.proc.pid
        pump(sup, lambda ev: "agent_hung" in ev, timeout=15)
        assert not alive(first), "o agente travado deveria ter sido morto"
        pump(sup, lambda ev: "agent_started" in ev)
        assert sup.proc.pid != first
        assert "agent_hung" in audit_events(sup)
    finally:
        finish(sup)


def test_sigstopped_agent_is_replaced(tmp_path):
    """Congelar o processo (SIGSTOP) é o jeito silencioso de 'desligar' um antivírus."""
    sup, _, _ = build(tmp_path, heartbeat_timeout_s=1.5, kill_grace_s=0.5)
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        first = sup.proc.pid
        time.sleep(0.5)
        os.kill(first, signal.SIGSTOP)
        pump(sup, lambda ev: "agent_hung" in ev, timeout=15)
        assert not alive(first), "o processo congelado deveria ter sido eliminado"
        pump(sup, lambda ev: "agent_started" in ev)
        assert sup.proc.pid != first and psutil.Process(sup.proc.pid).status() != "stopped"
    finally:
        finish(sup)


# ---------------------------------------------------------------- adulteração em execução
def test_tampering_while_running_stops_agent_and_resumes_after_repair(tmp_path):
    sup, root, _ = build(tmp_path)
    original = (root / "orcs" / "core.py").read_text()
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        first = sup.proc.pid
        (root / "orcs" / "core.py").write_text("evil = True\n")
        pump(sup, lambda ev: "agent_stopped_tamper" in ev)
        assert not alive(first) and sup.proc is None
        for _ in range(6):                                   # continua parado enquanto adulterado
            assert "agent_started" not in sup.tick()
            time.sleep(0.05)
        (root / "orcs" / "core.py").write_text(original)  # reparo
        pump(sup, lambda ev: "integrity_restored" in ev and "agent_started" in ev)
        assert alive(sup.proc.pid)
        names = audit_events(sup)
        assert names.index("tamper_detected") < names.index("agent_stopped_tamper") \
            < names.index("integrity_restored")
    finally:
        finish(sup)


def test_alert_policy_keeps_agent_but_never_restarts_tampered_code(tmp_path):
    sup, root, _ = build(tmp_path, tamper_policy="alert")
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        first = sup.proc.pid
        (root / "orcs" / "core.py").write_text("evil = True\n")
        pump(sup, lambda ev: "tamper_detected" in ev)
        assert alive(first) and sup.proc is not None, "política 'alert' não derruba o agente"
        os.kill(first, signal.SIGKILL)
        for _ in range(8):
            sup.tick()
            time.sleep(0.1)
        assert sup.proc is None, "mesmo em 'alert', código adulterado não pode ser reiniciado"
    finally:
        finish(sup)


# ---------------------------------------------------------------- trilha de auditoria
def test_everything_is_in_a_valid_audit_trail(tmp_path):
    sup, root, _ = build(tmp_path)
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        os.kill(sup.proc.pid, signal.SIGKILL)
        pump(sup, lambda ev: "agent_exited" in ev)
        (root / "orcs" / "core.py").write_text("x = 1\n")
        pump(sup, lambda ev: "tamper_detected" in ev)
    finally:
        finish(sup)
    assert sup.audit.verify().ok
    assert {"agent_started", "agent_exited", "tamper_detected"} <= set(audit_events(sup))


# ---------------------------------------------------------------- agente de verdade
def install_real_copy(tmp_path):
    root = tmp_path / "instalado"
    integrity.copy_runtime(PROJECT, root)
    home = tmp_path / "estado"
    home.mkdir(mode=0o700)
    integrity.sign_manifest(root, KeyRing(home / "keys"))
    integrity.fix_tree_permissions(root)
    return root, home


def test_real_agent_runs_isolated_and_poisoned_environment_is_ignored(tmp_path):
    """O agente REAL, pelo launcher, com `-I` e pycache protegido, e com um PYTHONPATH
    envenenado no ambiente do supervisor (um json.py do atacante)."""
    root, home = install_real_copy(tmp_path)
    evil = tmp_path / "evil"
    evil.mkdir()
    marker = tmp_path / "PWNED"
    (evil / "json.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise SystemExit(0)\n")
    old = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = str(evil)
    sup = Supervisor(SupervisorConfig(
        root=root, home=home, agent_args=["run", "--interval", "1"],
        trusted_uids=(os.geteuid(),), heartbeat_timeout_s=60.0, verify_interval_s=1.0))
    try:
        pump(sup, lambda ev: "agent_started" in ev)
        end = time.time() + 40
        while not (home / "heartbeat").exists() and time.time() < end:
            sup.tick()
            time.sleep(0.2)
        # primeiro a prova de que o código do atacante NÃO executou (é a causa de qualquer falha
        # abaixo: um json.py plantado que roda no import encerra o agente antes do 1º sinal de vida)
        assert not marker.exists(), "o supervisor deixou o PYTHONPATH do atacante valer!"
        assert (home / "heartbeat").exists(), "o agente real não deu sinal de vida"
        assert sup.proc.poll() is None
        assert any((home / "pycache").rglob("*.pyc")), "os .pyc deveriam ir para a pasta protegida"
        assert not list((root / "orcs").rglob("*.pyc")), "nada pode ser gravado na árvore verificada"
        assert sup.tick().count("tamper_detected") == 0
    finally:
        finish(sup)
        if old is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = old


def test_supervisor_process_stops_cleanly_on_sigterm(tmp_path):
    root, home = install_real_copy(tmp_path)
    p = subprocess.Popen(
        [sys.executable, "-I", str(root / "launcher.py"), "supervise", "--home", str(home),
         "--", "run", "--interval", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
        env={k: v for k, v in os.environ.items() if not k.startswith("PYTHON")})
    try:
        end = time.time() + 45
        while not (home / "heartbeat").exists() and time.time() < end:
            time.sleep(0.3)
        assert (home / "heartbeat").exists(), "agente não subiu sob o supervisor"
        agent_pids = [c.pid for c in psutil.Process(p.pid).children(recursive=True)]
        assert agent_pids
        p.send_signal(signal.SIGTERM)
        assert p.wait(timeout=30) == 0
        time.sleep(0.5)
        assert not any(alive(x) for x in agent_pids), "o agente não deveria sobreviver ao supervisor"
        from orcs.audit import AuditLog
        log = AuditLog(home)
        names = [e["event"] for e in log.entries()]
        assert names[0] == "supervisor_started" and names[-1] == "supervisor_stopped"
        assert log.verify().ok
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
