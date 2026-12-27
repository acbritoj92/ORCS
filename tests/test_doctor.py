"""doctor e selftest: dizem a verdade (inclusive quando algo está quebrado) e não mudam nada."""
import importlib.util
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

from orcs import collector, doctor, netrules
from orcs.audit import AuditLog
from test_dashboard import healthy, listing

ROOT = Path(__file__).resolve().parent.parent


def by_name(checks):
    return {c.name: c for c in checks}


def seed_baseline(home, n=600):
    from orcs.store import Store
    s = Store(home)
    for i in range(n):
        s.add_baseline("n", [float(i)])


def test_doctor_on_missing_home_does_not_crash_and_explains(tmp_path):
    checks = doctor.run_doctor(tmp_path / "nada", root=tmp_path)
    c = by_name(checks)
    assert c["Pasta de dados"].level == doctor.WARN and "learn" in c["Pasta de dados"].fix
    assert "como resolver" in doctor.format_checks(checks)


def test_doctor_healthy_installation_has_no_failures(tmp_path):
    home, root = healthy(tmp_path)
    seed_baseline(home)
    checks = by_name(doctor.run_doctor(home, root=root))
    assert not [c for c in checks.values() if c.level == doctor.FAIL], checks
    for name in ("Código", "Modelo de IA", "Auditoria", "Aprendizado", "Agente", "Chaves", "Pasta de dados"):
        assert checks[name].level == doctor.OK, (name, checks[name])


def test_doctor_never_writes(tmp_path):
    home, root = healthy(tmp_path)
    before = listing(home)
    doctor.run_doctor(home, root=root)
    assert listing(home) == before


def test_doctor_flags_each_kind_of_damage(tmp_path):
    home, root = healthy(tmp_path)
    seed_baseline(home)
    # código adulterado
    (root / "orcs" / "rules.py").write_text("# x\n")
    assert by_name(doctor.run_doctor(home, root=root))["Código"].level == doctor.FAIL
    # agente parado
    old = time.time() + 600
    assert by_name(doctor.run_doctor(home, root=root, now=old))["Agente"].level == doctor.FAIL
    # permissão aberta na pasta de dados
    if os.name == "posix":
        os.chmod(home, 0o755)
        assert by_name(doctor.run_doctor(home, root=root))["Pasta de dados"].level == doctor.FAIL
        os.chmod(home, 0o700)
    # modelo adulterado
    m = next((home / "models").glob("model_v*.joblib"))
    m.write_bytes(b"lixo")
    assert by_name(doctor.run_doctor(home, root=root))["Modelo de IA"].level == doctor.FAIL
    # auditoria quebrada
    log = AuditLog(home)
    log.append("x")
    log.path.write_bytes(log.path.read_bytes().replace(b'"event"', b'"evento"', 1))
    assert by_name(doctor.run_doctor(home, root=root))["Auditoria"].level == doctor.FAIL


def test_doctor_flags_missing_dependency(tmp_path):
    real = importlib.util.find_spec
    importlib.util.find_spec = lambda name, *a, **k: None if name == "sklearn" else real(name, *a, **k)
    try:
        c = by_name(doctor.run_doctor(tmp_path / "x", root=tmp_path))
    finally:
        importlib.util.find_spec = real
    assert c["Dependências"].level == doctor.FAIL and "sklearn" in c["Dependências"].message


def test_doctor_cli_exit_code_reflects_failures(tmp_path):
    env = dict(os.environ, ORCS_HOME=str(tmp_path / "h"))
    r = subprocess.run([sys.executable, "-m", "orcs", "doctor"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "ok," in r.stdout          # só avisos: nada quebrado
    (tmp_path / "ok").mkdir()
    home, root = healthy(tmp_path / "ok", with_model=False)
    (root / "orcs" / "rules.py").write_text("# x\n")
    r = subprocess.run([sys.executable, "-I", str(root / "launcher.py"), "doctor", "--home", str(home)],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "FALHA" in r.stdout, r.stdout + r.stderr


# ---------------------------------------------------------------- selftest
def test_selftest_passes_on_a_working_machine_and_leaves_nothing_behind():
    if not shutil.which("bash"):
        raise unittest.SkipTest("sem bash")
    before = {p for p in Path("/tmp").glob("orcs_selftest_*")} if os.name == "posix" else set()
    res = doctor.run_selftest()
    failed = [(n, d) for n, ok, d in res if not ok]
    assert not failed, failed
    assert len(res) >= 7
    assert {p for p in Path("/tmp").glob("orcs_selftest_*")} == before, "sobrou pasta temporária"
    if shutil.which("nft"):
        assert "orcs_ipblock" not in subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout


def test_selftest_is_not_vacuous_it_fails_when_protection_is_broken():
    real_eval, real_snap = netrules.evaluate, collector.snapshot_processes
    netrules.evaluate = lambda p: []
    try:
        res = {n: ok for n, ok, _ in doctor.run_selftest()}
    finally:
        netrules.evaluate = real_eval
    assert res["Regra: shell segurando uma conexão é detectado"] is False or not shutil.which("bash")
    collector.snapshot_processes = lambda: []
    try:
        res = {n: ok for n, ok, _ in doctor.run_selftest()}
    finally:
        collector.snapshot_processes = real_snap
    assert res["Coletor enxerga conexões reais de outros processos"] is False


def test_selftest_real_firewall_blocks_and_cleans_up():
    from orcs.isolation import is_admin
    if not is_admin() or not (shutil.which("nft") or shutil.which("iptables")):
        raise unittest.SkipTest("precisa de root e nft/iptables")
    if subprocess.run(["unshare", "--net", "true"], capture_output=True).returncode != 0:
        raise unittest.SkipTest("sem namespace de rede")
    # roda dentro de um namespace descartável: o firewall do host nunca é tocado
    code = ("import sys; sys.path.insert(0, %r); from orcs import doctor; "
            "r = doctor.run_selftest(firewall=True); print(doctor.format_selftest(r)); "
            "sys.exit(0 if all(ok for _, ok, _ in r) else 1)" % str(ROOT))
    up = ("import fcntl,socket,struct;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
          "r=fcntl.ioctl(s,0x8913,struct.pack('16sH14x',b'lo',0));f=struct.unpack('16sH14x',r)[1];"
          "fcntl.ioctl(s,0x8914,struct.pack('16sH14x',b'lo',f|1))")   # sobe o loopback do namespace
    p = subprocess.run(["unshare", "--net", sys.executable, "-c", up + "\n" + code],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "Firewall REAL" in p.stdout and "pulado" not in p.stdout.split("Firewall REAL")[1].splitlines()[0]
