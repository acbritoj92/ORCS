"""Instalação como serviço: arquivos gerados (systemd, launchd, Windows) e instalador.

systemd: o arquivo é validado com `systemd-analyze verify` (se existir). launchd e Windows:
só conferência de sintaxe e conteúdo, NUNCA foram executados em máquinas reais.
"""
import os
import plistlib
import shutil
import subprocess
import sys
import xml.dom.minidom
from pathlib import Path

from orcs import integrity, service
from orcs.audit import AuditLog
from orcs.signing import KeyRing

PROJECT = Path(__file__).resolve().parent.parent


def spec_for(tmp_path, **kw):
    base = dict(install_dir=str(tmp_path / "opt" / "orcs"), home=str(tmp_path / "var"),
                python=sys.executable, watch=[], auto_respond=False, auto_isolate=False)
    base.update(kw)
    return service.ServiceSpec(**base)


def real_install(tmp_path, **kw):
    spec = spec_for(tmp_path)
    runner = service.DryRunner()
    res = service.install(spec, os_name="linux", runner=runner, unit_dir=str(tmp_path / "units"),
                          source_root=PROJECT, require_admin=False,
                          trusted_uids=(os.geteuid(),), **kw)
    return spec, runner, res


# ---------------------------------------------------------------- systemd
def test_systemd_unit_runs_the_supervisor_not_the_agent(tmp_path):
    spec = spec_for(tmp_path, auto_respond=True, watch=[str(tmp_path / "docs")])
    unit = service.systemd_unit(spec)
    assert "ExecStart=" in unit and '"supervise"' in unit and '"-I"' in unit
    assert "pycache_prefix=" in unit
    assert '"--", "run"' in unit.replace('" "', '", "'), unit        # args do agente vêm após "--"
    assert "Restart=always" in unit and "UMask=0077" in unit
    assert "ProtectSystem=strict" in unit and "NoNewPrivileges=yes" in unit
    assert f'"{spec.home}"' in unit.split("ReadWritePaths=")[1].splitlines()[0]


def test_systemd_quoting_of_spaces_percent_and_dollar(tmp_path):
    spec = spec_for(tmp_path, watch=["/home/ana/Meus Documentos", "/srv/100%$dados", '/tmp/aspa"x'])
    unit = service.systemd_unit(spec)
    line = [ln for ln in unit.splitlines() if ln.startswith("ExecStart=")][0]
    assert '"/home/ana/Meus Documentos"' in line               # um argumento só, apesar do espaço
    assert '"/srv/100%%$$dados"' in line                       # % e $ dobrados (não são expandidos)
    assert '"/tmp/aspa\\"x"' in line


def test_directive_injection_through_paths_is_rejected(tmp_path):
    for bad in ("/ok\nExecStartPre=/bin/sh -c evil", "/ok\rUser=nobody", "/ok\x00"):
        spec = spec_for(tmp_path, watch=[bad])
        try:
            service.systemd_unit(spec)
            assert False, f"deveria recusar {bad!r}"
        except ValueError:
            pass
    spec = spec_for(tmp_path, home="/var/lib/x\nExecStartPre=/evil")
    res = service.install(spec, os_name="linux", dry_run=True)
    assert not res.ok and not res.files


def test_invalid_timeout_and_policy_are_rejected(tmp_path):
    for kw in ({"isolate_timeout": 5}, {"isolate_timeout": 10 ** 9}, {"tamper_policy": "ignorar"}):
        res = service.install(spec_for(tmp_path, **kw), os_name="linux", dry_run=True)
        assert not res.ok, kw


def _verify_unit(path):
    p = subprocess.run(["systemd-analyze", "verify", "--man=no", str(path)],
                       capture_output=True, text=True, timeout=60)
    return p.returncode, (p.stdout + p.stderr).strip()


def test_systemd_analyze_accepts_the_unit_and_rejects_a_broken_one(tmp_path):
    if not shutil.which("systemd-analyze"):
        raise __import__("unittest").SkipTest("sem systemd-analyze")
    (tmp_path / "opt" / "orcs").mkdir(parents=True)
    (tmp_path / "opt" / "orcs" / "launcher.py").write_text("")
    spec = spec_for(tmp_path, auto_respond=True, auto_isolate=True,
                    watch=["/home/ana/Meus Documentos", "/srv/dados"])
    good = tmp_path / "orcs.service"
    good.write_text(service.systemd_unit(spec))
    bad = tmp_path / "quebrado.service"
    bad.write_text(good.read_text().replace("Restart=always", "RestartSegundos=muito\nProtectSistema=sim"))
    rc_bad, out_bad = _verify_unit(bad)
    if "RestartSegundos" not in out_bad and "Unknown" not in out_bad:
        raise __import__("unittest").SkipTest("systemd-analyze não reclama nem de arquivo quebrado aqui")
    rc, out = _verify_unit(good)
    assert rc == 0 and "Unknown" not in out and "error" not in out.lower(), out


# ---------------------------------------------------------------- launchd e Windows (só sintaxe)
def test_launchd_plist_roundtrip(tmp_path):
    spec = spec_for(tmp_path, watch=["/Users/ana/Documentos"], auto_isolate=True)
    d = plistlib.loads(service.launchd_plist(spec))
    assert d["Label"] == "com.orcs.agent" and d["KeepAlive"] is True and d["RunAtLoad"] is True
    assert d["UserName"] == "root" and d["EnvironmentVariables"]["ORCS_HOME"] == spec.home
    args = d["ProgramArguments"]
    assert args[1:3] == ["-I", "-X"] and "supervise" in args and args.index("--") > args.index("supervise")
    assert "/Users/ana/Documentos" in args


def test_windows_task_xml_is_well_formed_and_restarts(tmp_path):
    spec = service.ServiceSpec(install_dir=r"C:\Program Files\ORCS", home=r"C:\ProgramData\ORCS",
                               python=r"C:\Python313\python.exe", watch=[r"C:\Users\Ana\Meus Documentos"],
                               auto_respond=True)
    xml_text = service.windows_task_xml(spec)
    doc = xml.dom.minidom.parseString(
        xml_text.replace('encoding="UTF-16"', 'encoding="UTF-8"').encode("utf-8"))
    text = lambda tag: doc.getElementsByTagName(tag)[0].firstChild.data
    assert text("UserId") == "S-1-5-18" and text("RunLevel") == "HighestAvailable"
    assert text("Count") == "999" and text("Interval") == "PT1M" and text("ExecutionTimeLimit") == "PT0S"
    assert doc.getElementsByTagName("BootTrigger")
    assert text("Command") == r"C:\Python313\python.exe"
    args = text("Arguments")
    assert '"C:\\Program Files\\ORCS\\launcher.py"' in args      # caminho com espaço, entre aspas
    assert '"C:\\Users\\Ana\\Meus Documentos"' in args and "supervise" in args
    if shutil.which("xmllint"):
        f = tmp_path / "t.xml"
        f.write_bytes(xml_text.encode("utf-16"))
        p = subprocess.run(["xmllint", "--noout", str(f)], capture_output=True, text=True)
        assert p.returncode == 0, p.stderr


def test_windows_xml_escapes_special_characters(tmp_path):
    spec = service.ServiceSpec(install_dir=r"C:\Prog", home=r"C:\Data", python=r"C:\Py\python.exe",
                               watch=[r"C:\Users\A&B\<docs>"])
    xml_text = service.windows_task_xml(spec)
    assert "A&amp;B" in xml_text and "&lt;docs&gt;" in xml_text
    xml.dom.minidom.parseString(xml_text.replace('encoding="UTF-16"', 'encoding="UTF-8"').encode())


def test_windows_acl_commands_use_sids_not_localized_names(tmp_path):
    spec = service.ServiceSpec(install_dir=r"C:\Prog", home=r"C:\Data", python="python.exe")
    cmds, _ = service._windows_acl_commands(spec), None
    flat = [" ".join(c) for c in cmds]
    assert all("/inheritance:r" in c for c in flat)
    assert all("*S-1-5-18" in c and "*S-1-5-32-544" in c for c in flat)
    assert "*S-1-5-32-545" not in flat[0], "o estado (chaves/auditoria) não pode ser legível por usuários"


# ---------------------------------------------------------------- instalador
def test_dry_run_changes_nothing_and_shows_the_plan(tmp_path):
    spec = spec_for(tmp_path)
    res = service.install(spec, os_name="linux", dry_run=True, unit_dir=str(tmp_path / "units"))
    assert res.ok and "nada foi alterado" in res.message
    assert ["systemctl", "enable", "--now", "orcs.service"] in res.commands
    assert not (tmp_path / "units").exists() and not Path(spec.home).exists()
    assert not Path(spec.install_dir).exists()


def test_install_copies_signs_secures_and_activates(tmp_path):
    spec, runner, res = real_install(tmp_path)
    assert res.ok, res.message
    inst, home = Path(spec.install_dir), Path(spec.home)
    assert (inst / "launcher.py").exists() and (inst / "orcs" / "supervisor.py").exists()
    assert not (inst / "tests").exists() and not (inst / "README.md").exists()
    assert oct(os.stat(home).st_mode & 0o777) == "0o700"
    keys = KeyRing(home / "keys")
    assert integrity.verify(inst, keys).ok
    assert integrity.check_tree_permissions(inst, (os.geteuid(),), check_ancestors=True) == []
    unit = (tmp_path / "units" / "orcs.service").read_text()
    assert str(inst / "launcher.py") in unit
    assert runner.commands == [["systemctl", "daemon-reload"],
                               ["systemctl", "enable", "--now", "orcs.service"]]
    log = AuditLog(home)
    assert [e["event"] for e in log.entries()] == ["service_installed"] and log.verify().ok


def test_code_changed_after_install_is_caught(tmp_path):
    spec, _, res = real_install(tmp_path)
    assert res.ok
    inst = Path(spec.install_dir)
    keys = KeyRing(Path(spec.home) / "keys")
    (inst / "orcs" / "response.py").write_text("# sabotado depois de instalar\n")
    rep = integrity.verify(inst, keys)
    assert [(p.kind, p.path) for p in rep.problems] == [("modified", "orcs/response.py")]


def test_install_refuses_an_unsafe_tree_without_fix_permissions(tmp_path):
    work = tmp_path / "fonte"
    integrity.copy_runtime(PROJECT, work)
    for p in (work / "orcs" / "agent.py", work / "orcs"):
        os.chmod(p, 0o777)
    spec = spec_for(tmp_path, install_dir=str(work))
    res = service.install(spec, os_name="linux", runner=service.DryRunner(), copy=False,
                          unit_dir=str(tmp_path / "units"), require_admin=False,
                          trusted_uids=(os.geteuid(),))
    assert not res.ok and "não é segura" in res.message and res.problems
    assert not (tmp_path / "units").exists(), "nada do serviço pode ser instalado nesse caso"
    res2 = service.install(spec, os_name="linux", runner=service.DryRunner(), copy=False,
                           fix_permissions=True, unit_dir=str(tmp_path / "units"),
                           require_admin=False, trusted_uids=(os.geteuid(),))
    assert res2.ok, res2.message


def test_install_requires_admin_by_default(tmp_path):
    if os.geteuid() == 0:
        saved = service.is_admin
        service.is_admin = lambda: False
        try:
            res = service.install(spec_for(tmp_path), os_name="linux", unit_dir=str(tmp_path / "u"))
        finally:
            service.is_admin = saved
    else:
        res = service.install(spec_for(tmp_path), os_name="linux", unit_dir=str(tmp_path / "u"))
    assert not res.ok and "administrador" in res.message and not Path(spec_for(tmp_path).home).exists()


def test_failed_activation_command_is_reported(tmp_path):
    class Falha(service.DryRunner):
        def run(self, cmd):
            super().run(cmd)
            return (1, "Failed to enable unit") if "enable" in cmd else (0, "")
    spec = spec_for(tmp_path)
    res = service.install(spec, os_name="linux", runner=Falha(), unit_dir=str(tmp_path / "units"),
                          source_root=PROJECT, require_admin=False, trusted_uids=(os.geteuid(),))
    assert not res.ok and "Failed to enable unit" in res.message


def test_uninstall_keeps_keys_and_audit_unless_purged(tmp_path):
    spec, _, res = real_install(tmp_path)
    assert res.ok
    runner = service.DryRunner()
    out = service.uninstall(spec, os_name="linux", runner=runner, unit_dir=str(tmp_path / "units"),
                            require_admin=False)
    assert out.ok and not (tmp_path / "units" / "orcs.service").exists()
    assert ["systemctl", "disable", "--now", "orcs.service"] in runner.commands
    home = Path(spec.home)
    assert (home / "keys").exists()
    log = AuditLog(home)
    assert [e["event"] for e in log.entries()] == ["service_installed", "service_uninstalling"]
    assert log.verify().ok                       # quem desinstalou e quando fica registrado
    service.uninstall(spec, os_name="linux", runner=runner, unit_dir=str(tmp_path / "units"),
                      purge=True, require_admin=False)
    assert not home.exists()


def test_uninstall_dry_run_changes_nothing(tmp_path):
    spec, _, _ = real_install(tmp_path)
    out = service.uninstall(spec, os_name="linux", dry_run=True, unit_dir=str(tmp_path / "units"))
    assert out.ok and (tmp_path / "units" / "orcs.service").exists()


def test_cli_service_install_dry_run_shows_the_unit(tmp_path):
    env = {**os.environ, "ORCS_HOME": str(tmp_path / "h")}
    p = subprocess.run([sys.executable, "-m", "orcs", "service", "install", "--dry-run",
                        "--install-dir", str(tmp_path / "o"), "--home", str(tmp_path / "v"),
                        "--watch", "/srv/dados", "--auto-respond"],
                       cwd=str(PROJECT), env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "[Service]" in p.stdout and "supervise" in p.stdout and "systemctl enable --now" in p.stdout
    assert not (tmp_path / "v").exists()
