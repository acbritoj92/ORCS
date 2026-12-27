"""Executa todos os testes sem precisar de pytest:  python tests/run_all.py [filtro]"""
import inspect
import importlib
import pathlib
import sys
import tempfile
import time
import traceback
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

filtro = sys.argv[1] if len(sys.argv) > 1 else ""
ok = fail = skip = 0
for f in sorted((ROOT / "tests").glob("test_*.py")):
    mod = importlib.import_module(f.stem)
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if not name.startswith("test_") or fn.__module__ != mod.__name__:
            continue
        if filtro and filtro not in f.stem and filtro not in name:
            continue
        t0 = time.time()
        try:
            if "tmp_path" in inspect.signature(fn).parameters:
                fn(pathlib.Path(tempfile.mkdtemp()))
            else:
                fn()
            print(f"PASS  {f.stem}::{name}  ({time.time() - t0:.1f}s)")
            ok += 1
        except unittest.SkipTest as e:
            print(f"SKIP  {f.stem}::{name}  ({e})")
            skip += 1
        except Exception:
            print(f"FAIL  {f.stem}::{name}")
            traceback.print_exc()
            fail += 1
print(f"\n{ok} passaram, {fail} falharam, {skip} pulados")
sys.exit(1 if fail else 0)
