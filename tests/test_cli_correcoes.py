"""Correções restantes da CLI (revisão 27/12): exit codes, --home consistente,
reset de canário, token do failsafe fora do argv, run_all filtrando antes de
importar, netns pulando sem permissão, dependências com faixas e versão."""
import io
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))


def cli(*args, home=None, input_text=None):
    cmd = [sys.executable, "-m", "orcs", *args]
    if home is not None:
        cmd += ["--home", str(home)]
    env = {k: v for k, v in os.environ.items() if k != "ORCS_HOME"}
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                          input=input_text, env=env, timeout=120)


# ------------------------------------------------------------------ --home
def test_resolve_home_precedencia(tmp_path):
    from orcs.__main__ import resolve_home
    svc = tmp_path / "servico"
    svc.mkdir()
    user = tmp_path / "usuario" / ".orcs"
    # serviço sem estado ainda: desenvolvimento continua em ~/.orcs
    assert resolve_home(env={}, service_home=svc, user_home=user) == user
    (svc / "orcs.db").write_bytes(b"")      # serviço instalado com estado: é ele
    assert resolve_home(env={}, service_home=svc, user_home=user) == svc
    assert resolve_home(env={"ORCS_HOME": str(tmp_path / "env")},
                        service_home=svc, user_home=user) == tmp_path / "env"
    assert resolve_home(str(tmp_path / "explicito"), env={"ORCS_HOME": "/x"},
                        service_home=svc, user_home=user) == tmp_path / "explicito"


def test_home_existe_em_todos_os_comandos():
    import argparse
    from orcs.__main__ import build_parser
    leaves = []

    def walk(parser, prefix=""):
        subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        if not subs:
            leaves.append((prefix, parser))
            return
        for name, sub_parser in subs[0].choices.items():
            walk(sub_parser, f"{prefix} {name}".strip())

    walk(build_parser())
    assert len(leaves) >= 25
    sem_home = [name for name, p in leaves
                if "--home" not in {s for a in p._actions for s in a.option_strings}]
    assert sem_home == [], f"comandos sem --home: {sem_home}"


def test_home_antes_e_depois_do_comando(tmp_path):
    home = tmp_path / "estado"
    assert cli("--home", str(home), "status").returncode == 0
    assert (home / "orcs.db").exists()      # status pesado gravou na pasta pedida
    assert cli("status", home=home).returncode == 0
    assert cli("blocks", home=home).returncode == 0


# ------------------------------------------------------------------ exit codes
def test_falhas_da_cli_nao_retornam_zero(tmp_path):
    home = tmp_path / "estado"
    casos = [
        (("rollback",), 1),                                  # sem versão anterior
        (("suspend", "999"), 1),                             # alerta não encontrado
        (("verdict", "999", "confirmado"), 1),
        (("canary-reset", "--yes"), 1),                      # nenhum canário registrado
        (("block", "203.0.113.9", "127.0.0.1", "--dry-run"), 1),   # parcial: 1 recusado
        (("audit", "tail", "-n", "0"), 2),                   # faixa inválida
        (("run", "--interval", "0"), 2),                     # loop ocupado, não
        (("dashboard", "--port", "70000"), 2),
        (("isolate", "--timeout", "5", "--dry-run"), 2),
    ]
    for args, esperado in casos:
        p = cli(*args, home=home)
        assert p.returncode == esperado, (args, p.returncode, p.stdout, p.stderr)
        assert "Traceback" not in p.stderr, (args, p.stderr)


def test_blocks_com_estado_corrompido_falha(tmp_path):
    home = tmp_path / "estado"
    home.mkdir()
    (home / "ipblock.json").write_text("lixo", encoding="utf-8")
    p = cli("blocks", home=home)
    assert p.returncode == 1 and "FALHOU" in p.stdout


def test_keys_trust_arquivo_ruim_sem_traceback(tmp_path):
    bad = tmp_path / "lixo.pub"
    bad.write_text("isso não é uma chave", encoding="utf-8")
    p = cli("keys", "trust", str(bad), home=tmp_path / "estado")
    assert p.returncode == 1 and "FALHOU" in p.stderr and "Traceback" not in p.stderr


# ------------------------------------------------------------------ canário
def _deploy(tmp_path):
    from orcs.ransom import RansomwareMonitor
    home, watch = tmp_path / "estado", tmp_path / "vigiada"
    watch.mkdir()
    monitor = RansomwareMonitor([str(watch)], state_dir=home)
    created = monitor.deploy_canaries()
    assert len(created) == 2
    return home, watch, created


def test_canary_reset_recria_apagado_e_restaura_alterado(tmp_path):
    from orcs.ransom import RansomwareMonitor
    home, watch, created = _deploy(tmp_path)
    os.unlink(created[0])
    Path(created[1]).write_bytes(b"adulterado")
    p = cli("canary-reset", "--yes", home=home)
    assert p.returncode == 0, p.stdout + p.stderr
    assert all(Path(c).is_file() for c in created)
    # restart não alerta mais: hash confere com o estado
    monitor = RansomwareMonitor([str(watch)], state_dir=home)
    monitor.deploy_canaries()
    assert monitor._check_canaries() == []
    # e reset de novo é no-op com sucesso
    p = cli("canary-reset", "--yes", home=home)
    assert p.returncode == 0 and "nada a resetar" in p.stdout
    # ficou registrado na auditoria
    audit = cli("audit", "tail", "-n", "5", home=home)
    assert "canary_reset" in audit.stdout


def test_canary_reset_cancelado_e_symlink_recusado(tmp_path):
    home, watch, created = _deploy(tmp_path)
    os.unlink(created[0])
    p = cli("canary-reset", home=home, input_text="nao\n")
    assert p.returncode == 130 and not Path(created[0]).exists()
    # symlink no lugar da isca: recusa seguir, falha, não cria o alvo
    alvo = tmp_path / "alvo.txt"
    Path(created[0]).symlink_to(alvo)
    p = cli("canary-reset", "--yes", home=home)
    assert p.returncode == 1 and not alvo.exists()


# ------------------------------------------------------------------ failsafe
def test_failsafe_token_fora_do_argv_e_do_ambiente(tmp_path, monkeypatch=None):
    from orcs import isolation
    capturado = {}

    class FakeStdin(io.BytesIO):
        def write(self, data):
            capturado["stdin"] = data
            return super().write(data)

    class FakePopen:
        def __init__(self, cmd, **kw):
            capturado["cmd"], capturado["kw"] = cmd, kw
            self.stdin = FakeStdin()

    real = isolation.subprocess.Popen
    isolation.subprocess.Popen = FakePopen
    try:
        iso = isolation.NetworkIsolator(tmp_path, runner=isolation.DryRunner(),
                                        os_name="linux", backend="nft",
                                        spawn_failsafe=True)
        iso._spawn_failsafe("token-secreto-123", 900)
    finally:
        isolation.subprocess.Popen = real
    cmd, kw = capturado["cmd"], capturado["kw"]
    assert all("token-secreto-123" not in str(a) for a in cmd)
    assert all("token-secreto-123" not in str(v) for v in kw["env"].values())
    assert "-I" in cmd and "LD_PRELOAD" not in kw["env"] and "PYTHONPATH" not in kw["env"]
    assert capturado["stdin"] == b"token-secreto-123\n"   # token só pelo stdin


def test_failsafe_cli_le_token_do_stdin(tmp_path):
    from orcs import __main__ as cli_mod
    recebido = {}
    real = cli_mod.isolation.failsafe_wait_and_restore
    real_stdin = sys.stdin
    cli_mod.isolation.failsafe_wait_and_restore = \
        lambda home, token: recebido.update(home=home, token=token) or True
    try:
        sys.stdin = io.StringIO("token-pelo-stdin\n")
        args = cli_mod.build_parser().parse_args(
            ["failsafe-restore", "--home", str(tmp_path)])
        assert cli_mod._dispatch(args) == 0
        sys.stdin = io.StringIO("")          # sem token: falha, não sucesso
        assert cli_mod._dispatch(args) == 1
    finally:
        cli_mod.isolation.failsafe_wait_and_restore = real
        sys.stdin = real_stdin
    assert recebido == {"home": tmp_path, "token": "token-pelo-stdin"}


# ------------------------------------------------------------------ run_all
def test_run_all_filtra_antes_de_importar(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_all", ROOT / "tests" / "run_all.py")
    run_all = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_all)
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_pesado.py").write_text(
        "import modulo_que_nao_existe_xyz\n\ndef test_pesado():\n    pass\n", encoding="utf-8")
    (tests / "test_leve.py").write_text(
        "def test_leve_ok():\n    pass\n\ndef test_outro():\n    pass\n", encoding="utf-8")
    # filtro por nome de teste: o módulo pesado nem entra na lista (não importa)
    assert run_all.discover(tests, "leve_ok") == [(tests / "test_leve.py", ["test_leve_ok"])]
    # filtro por arquivo: todos os testes dele
    assert run_all.discover(tests, "test_leve") == \
        [(tests / "test_leve.py", ["test_leve_ok", "test_outro"])]
    assert run_all.discover(tests, "nada-disso") == []


def test_run_all_expande_parametrize():
    import importlib.util
    spec = importlib.util.spec_from_file_location("run_all", ROOT / "tests" / "run_all.py")
    run_all = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(run_all)

    class Mark:
        def __init__(self, *args):
            self.name, self.args = "parametrize", args

    def test_x(a, b):
        pass
    test_x.pytestmark = [Mark("a,b", [(1, 2), (3, 4)])]
    assert run_all.cases(test_x) == [{"a": 1, "b": 2}, {"a": 3, "b": 4}]

    def test_y(cmd):
        pass
    test_y.pytestmark = [Mark("cmd", ["x", "y"])]
    assert run_all.cases(test_y) == [{"cmd": "x"}, {"cmd": "y"}]
    assert run_all.cases(lambda: None) == [{}]


def test_run_all_filtro_sem_match_nao_importa_nada():
    p = subprocess.run([sys.executable, str(ROOT / "tests" / "run_all.py"), "zzz-sem-match"],
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and "0 passaram, 0 falharam, 0 pulados" in p.stdout


# ------------------------------------------------------------------ netns
def _probe_runner(resultados):
    chamadas = []

    def runner(cmd):
        chamadas.append(cmd)
        rc, err = resultados[len(chamadas) - 1]
        return subprocess.CompletedProcess(cmd, rc, stdout="", stderr=err)
    return runner


def test_netns_sem_permissao_pula_em_vez_de_falhar():
    from netns_probe import require_netns
    os.environ.pop("ORCS_SKIP_NETNS", None)
    runner = _probe_runner([(0, ""), (1, "Error: Operation not permitted")])
    try:
        require_netns("nft", runner=runner, which=lambda _: "/usr/bin/x")
    except unittest.SkipTest as e:
        assert "sem permissão" in str(e)
    else:
        raise AssertionError("devia pular sem permissão")


def test_netns_erro_que_nao_e_permissao_continua_falha():
    from netns_probe import require_netns
    os.environ.pop("ORCS_SKIP_NETNS", None)
    runner = _probe_runner([(0, ""), (1, "Error: syntax error, unexpected junk")])
    try:
        require_netns("nft", runner=runner, which=lambda _: "/usr/bin/x")
    except AssertionError:
        pass
    else:
        raise AssertionError("erro real do probe não pode virar skip")
    ok = _probe_runner([(0, ""), (0, "")])
    assert require_netns("iptables", runner=ok, which=lambda _: "/usr/bin/x") == "iptables"


# ------------------------------------------------------------------ deps/versão
def test_dependencias_com_faixas_e_sincronizadas():
    req = [ln.strip() for ln in (ROOT / "requirements.txt").read_text().splitlines()
           if ln.strip() and not ln.strip().startswith("#")]
    toml = (ROOT / "pyproject.toml").read_text()
    deps = re.search(r"^dependencies = \[(.*)\]$", toml, re.M).group(1)
    pyproject = re.findall(r'"([^"]+)"', deps)
    assert sorted(req) == sorted(pyproject), (req, pyproject)
    for dep in req:
        assert ">=" in dep and "<" in dep, f"sem faixa segura: {dep}"


def test_versao_0_10_0_sincronizada():
    from orcs import __version__
    assert __version__ == "0.10.0"
    iss = (ROOT / "installer" / "orcs.iss").read_text()
    assert re.search(r'#define AppVer "0\.10\.0"', iss)
    p = subprocess.run([sys.executable, "-m", "orcs", "--version"], cwd=ROOT,
                       capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and p.stdout.strip() == "orcs 0.10.0"
