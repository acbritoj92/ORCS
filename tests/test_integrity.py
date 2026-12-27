"""Integridade do código (manifesto assinado) e permissões da árvore instalada."""
import os
import shutil
import stat
from pathlib import Path

from orcs import integrity
from orcs.signing import KeyRing, SignatureError

PROJECT = Path(__file__).resolve().parent.parent


def make_tree(tmp_path) -> tuple[Path, KeyRing]:
    """Árvore instalada mínima + chaveiro, com o manifesto já assinado."""
    root = tmp_path / "instalado"
    (root / "orcs").mkdir(parents=True)
    (root / "orcs" / "__init__.py").write_text("__version__ = '1'\n")
    (root / "orcs" / "agent.py").write_text("def run():\n    return 1\n")
    (root / "orcs" / "sub").mkdir()
    (root / "orcs" / "sub" / "x.py").write_text("X = 1\n")
    (root / "launcher.py").write_text("print('launcher')\n")
    keys = KeyRing(tmp_path / "keys")
    integrity.sign_manifest(root, keys)
    return root, keys


def kinds(report):
    return sorted((p.kind, p.path) for p in report.problems)


def test_clean_tree_verifies(tmp_path):
    root, keys = make_tree(tmp_path)
    rep = integrity.verify(root, keys)
    assert rep.ok and rep.problems == []


def test_modified_file_is_detected(tmp_path):
    root, keys = make_tree(tmp_path)
    (root / "orcs" / "agent.py").write_text("def run():\n    import os; os.system('evil')\n")
    assert kinds(integrity.verify(root, keys)) == [("modified", "orcs/agent.py")]


def test_modified_launcher_is_detected(tmp_path):
    root, keys = make_tree(tmp_path)
    (root / "launcher.py").write_text("print('hackeado')\n")
    assert ("modified", "launcher.py") in kinds(integrity.verify(root, keys))


def test_deleted_file_is_detected(tmp_path):
    root, keys = make_tree(tmp_path)
    (root / "orcs" / "sub" / "x.py").unlink()
    assert kinds(integrity.verify(root, keys)) == [("missing", "orcs/sub/x.py")]


def test_planted_module_is_detected(tmp_path):
    """Um json.py plantado na pasta seria importado no lugar do módulo da biblioteca padrão."""
    root, keys = make_tree(tmp_path)
    (root / "orcs" / "json.py").write_text("import os\n")
    (root / "orcs" / "sub" / "util.pth").write_text("import os\n")
    (root / "orcs" / "native.so").write_bytes(b"\x7fELF")
    got = kinds(integrity.verify(root, keys))
    assert ("unexpected", "orcs/json.py") in got
    assert ("unexpected", "orcs/sub/util.pth") in got     # não só .py
    assert ("unexpected", "orcs/native.so") in got


def test_symlink_is_detected(tmp_path):
    root, keys = make_tree(tmp_path)
    outside = tmp_path / "fora.py"
    outside.write_text("evil = 1\n")
    (root / "orcs" / "agent.py").unlink()
    (root / "orcs" / "agent.py").symlink_to(outside)
    got = kinds(integrity.verify(root, keys))
    assert ("symlink", "orcs/agent.py") in got


def test_pycache_is_ignored(tmp_path):
    root, keys = make_tree(tmp_path)
    (root / "orcs" / "__pycache__").mkdir()
    (root / "orcs" / "__pycache__" / "agent.cpython-313.pyc").write_bytes(b"\0\0")
    assert integrity.verify(root, keys).ok


def test_missing_manifest(tmp_path):
    root, keys = make_tree(tmp_path)
    (root / "manifest.json").unlink()
    assert kinds(integrity.verify(root, keys)) == [("no_manifest", "manifest.json")]


def test_manifest_edited_to_match_modified_code_is_rejected(tmp_path):
    """Atacante altera o código E recalcula o hash no manifesto: a assinatura não bate."""
    import json
    root, keys = make_tree(tmp_path)
    (root / "orcs" / "agent.py").write_text("evil = 1\n")
    m = json.loads((root / "manifest.json").read_text())
    m["files"]["orcs/agent.py"] = integrity.sha256_hex(b"evil = 1\n")
    (root / "manifest.json").write_text(json.dumps(m))
    assert kinds(integrity.verify(root, keys)) == [("bad_signature", "manifest.json")]


def test_manifest_signed_by_untrusted_key_is_rejected(tmp_path):
    root, keys = make_tree(tmp_path)
    attacker = KeyRing(tmp_path / "chaves_do_atacante")
    (root / "orcs" / "agent.py").write_text("evil = 1\n")
    integrity.sign_manifest(root, attacker)                    # atacante re-assina tudo com a chave dele
    assert kinds(integrity.verify(root, keys)) == [("bad_signature", "manifest.json")]


def test_vendor_signed_manifest_is_accepted_after_trusting_the_key(tmp_path):
    root, _ = make_tree(tmp_path)
    vendor = KeyRing(tmp_path / "vendor_keys")
    integrity.sign_manifest(root, vendor)
    device = KeyRing(tmp_path / "device_keys")
    assert not integrity.verify(root, device).ok               # ainda não confia
    device.trust(vendor.export_public())
    assert integrity.verify(root, device).ok


# ---------------------------------------------------------------- permissões
def test_permissions_ok_for_owner_only_writable_tree(tmp_path):
    root, _ = make_tree(tmp_path)
    integrity.fix_tree_permissions(root)
    assert integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),)) == []


def test_group_or_world_writable_file_is_reported(tmp_path):
    root, _ = make_tree(tmp_path)
    integrity.fix_tree_permissions(root)
    os.chmod(root / "orcs" / "agent.py", 0o666)
    probs = integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),))
    assert [(p.kind, p.path) for p in probs] == [("perms", "orcs/agent.py")]


def test_writable_directory_is_reported(tmp_path):
    root, _ = make_tree(tmp_path)
    integrity.fix_tree_permissions(root)
    os.chmod(root / "orcs", 0o775)                        # criar arquivos novos = plantar módulo
    probs = integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),))
    assert any(p.path == "orcs" for p in probs)


def test_unexpected_owner_is_reported(tmp_path):
    root, _ = make_tree(tmp_path)
    integrity.fix_tree_permissions(root)
    probs = integrity.check_tree_permissions(root, trusted_uids=(os.geteuid() + 4242,))
    assert probs and all("dono inesperado" in p.detail for p in probs[:1])


def test_fix_permissions_repairs_a_bad_tree(tmp_path):
    root, _ = make_tree(tmp_path)
    for p in (root / "orcs" / "agent.py", root / "orcs"):
        os.chmod(p, 0o777)
    assert integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),))
    integrity.fix_tree_permissions(root)
    assert integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),)) == []


def test_world_writable_parent_directory_is_reported(tmp_path):
    parent = tmp_path / "pai"
    parent.mkdir()
    root = parent / "instalado"
    (root / "orcs").mkdir(parents=True)
    (root / "orcs" / "__init__.py").write_text("")
    (root / "launcher.py").write_text("")
    integrity.fix_tree_permissions(root)
    os.chmod(parent, 0o777)                                    # qualquer um poderia trocar o diretório
    probs = integrity.check_tree_permissions(root, trusted_uids=(os.geteuid(),), check_ancestors=True)
    assert any(p.path == str(parent.resolve()) for p in probs)


# ---------------------------------------------------------------- cópia de instalação
def test_copy_runtime_excludes_tests_and_caches(tmp_path):
    src = tmp_path / "src"
    (src / "orcs" / "__pycache__").mkdir(parents=True)
    (src / "orcs" / "__pycache__" / "a.pyc").write_bytes(b"x")
    (src / "orcs" / "a.py").write_text("A=1\n")
    (src / "tests").mkdir()
    (src / "tests" / "test_a.py").write_text("")
    (src / "launcher.py").write_text("")
    (src / "README.md").write_text("")
    dst = tmp_path / "dst"
    copied = integrity.copy_runtime(src, dst)
    assert sorted(copied) == ["launcher.py", "orcs/a.py"]
    assert not (dst / "tests").exists() and not (dst / "orcs" / "__pycache__").exists()


# ---------------------------------------------------------------- o projeto de verdade
def test_real_project_tree_signs_and_verifies(tmp_path):
    """Garante que o manifesto cobre TODO o código real (e que nada ficou de fora do escopo)."""
    work = tmp_path / "copia"
    copied = integrity.copy_runtime(PROJECT, work)
    assert "launcher.py" in copied and "orcs/detector.py" in copied
    keys = KeyRing(tmp_path / "keys")
    integrity.sign_manifest(work, keys)
    assert integrity.verify(work, keys).ok
    (work / "orcs" / "response.py").write_text("# sabotado\n")
    assert ("modified", "orcs/response.py") in kinds(integrity.verify(work, keys))
