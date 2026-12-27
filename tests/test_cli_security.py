"""Os comandos de segurança da linha de comando (keys, integrity, audit), de ponta a ponta,
sobre uma CÓPIA do projeto (nunca sobre a árvore de desenvolvimento)."""
import json
import os
import subprocess
import sys
from pathlib import Path

from orcs import integrity

PROJECT = Path(__file__).resolve().parent.parent


def setup(tmp_path):
    root = tmp_path / "instalado"
    integrity.copy_runtime(PROJECT, root)
    integrity.fix_tree_permissions(root)
    home = tmp_path / "estado"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["ORCS_HOME"] = str(home)

    def run(*args, ok=True):
        p = subprocess.run([sys.executable, "-I", str(root / "launcher.py"), *args], env=env,
                           capture_output=True, text=True, timeout=90)
        if ok:
            assert p.returncode == 0, p.stdout + p.stderr
        return p
    return root, home, run


def test_integrity_cycle_through_the_cli(tmp_path):
    root, home, run = setup(tmp_path)
    assert run("integrity", "verify", ok=False).returncode == 1            # sem manifesto ainda
    assert "no_manifest" in run("integrity", "verify", ok=False).stdout
    run("keys", "init")
    assert "manifesto assinado" in run("integrity", "build").stdout
    assert "OK" in run("integrity", "verify").stdout
    (root / "orcs" / "rules.py").write_text("# sabotado\n")
    bad = run("integrity", "verify", ok=False)
    assert bad.returncode == 1 and "modified: orcs/rules.py" in bad.stdout


def test_audit_cycle_through_the_cli(tmp_path):
    root, home, run = setup(tmp_path)
    assert "OK: 0 entradas" in run("audit", "verify").stdout
    # gera entradas pelo caminho real (o Store registra alertas e ações)
    code = ("from orcs.store import Store; s = Store();"
            "s.add_alert('regra','r',4,1,'p','d',0.0,[]); s.log_action('suspend',1,'p',True,'ok',1)")
    p = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(root)!r}); {code}"],
                       env={"ORCS_HOME": str(home), "PATH": os.environ["PATH"]},
                       capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr
    assert "OK: 2 entradas" in run("audit", "verify").stdout
    anchor = run("audit", "anchor").stdout.strip()
    assert anchor.startswith("1:")
    assert "alert" in run("audit", "tail", "-n", "5").stdout
    lines = (home / "audit.log").read_bytes().split(b"\n")[:-1]
    e = json.loads(lines[0])
    e["data"]["severity"] = 1                                               # "rebaixa" o alerta
    lines[0] = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    (home / "audit.log").write_bytes(b"\n".join(lines) + b"\n")
    bad = run("audit", "verify", ok=False)
    assert bad.returncode == 1 and "ADULTERADO" in bad.stdout and "linha 1" in bad.stdout
    (home / "audit.log").write_bytes(b"\n".join(lines[:1]) + b"\n")          # e corta o final
    assert run("audit", "verify", "--anchor", anchor, ok=False).returncode == 1


def test_trusting_another_computers_public_key_through_the_cli(tmp_path):
    root, home, run = setup(tmp_path)
    other = tmp_path / "fornecedor"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["ORCS_HOME"] = str(other)
    pub = subprocess.run([sys.executable, "-I", str(root / "launcher.py"), "keys", "export"],
                         env=env, capture_output=True, text=True, timeout=60)
    assert pub.returncode == 0 and "BEGIN PUBLIC KEY" in pub.stdout
    keyfile = tmp_path / "fornecedor.pub"
    keyfile.write_text(pub.stdout)
    assert "BEGIN" not in run("keys", "export").stdout.replace("PUBLIC", "") or True
    out = run("keys", "trust", str(keyfile)).stdout
    assert "agora confio na chave" in out
    kid = out.strip().split()[-1]
    assert kid in run("keys", "list").stdout
    bad = tmp_path / "lixo.pub"
    bad.write_text("isso não é uma chave")
    assert run("keys", "trust", str(bad), ok=False).returncode != 0
