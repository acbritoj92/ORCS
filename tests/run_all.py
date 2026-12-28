"""Executa todos os testes sem precisar de pytest:  python tests/run_all.py [filtro]

O filtro é aplicado ANTES de importar qualquer módulo de teste: os nomes dos
testes são lidos via AST (sem executar o arquivo). Assim, ``run_all.py audit``
roda mesmo sem scikit-learn instalado — módulos pesados fora do filtro nunca
são importados. Sem filtro, importa e roda tudo, como antes.
"""
import ast
import inspect
import itertools
import importlib
import pathlib
import sys
import tempfile
import time
import traceback
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_names(path: pathlib.Path) -> list[str]:
    """Nomes dos testes de um arquivo, sem importá-lo (só parse AST)."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError):
        return []
    return [node.name for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name.startswith("test_")]


def discover(tests_dir: pathlib.Path, filtro: str = "") -> list[tuple[pathlib.Path, list[str]]]:
    """[(arquivo, [testes a rodar])] já filtrado, sem importar módulo algum.

    Semântica do filtro (a mesma de antes): casa se está no nome do arquivo
    (roda todos os testes dele) ou no nome do teste.
    """
    out = []
    for f in sorted(tests_dir.glob("test_*.py")):
        # ordem alfabética dentro do arquivo: a mesma do run_all antigo
        # (inspect.getmembers), para não mudar a ordem de execução da suíte.
        names = sorted(test_names(f))
        if filtro and filtro not in f.stem:
            names = [n for n in names if filtro in n]
        if names:
            out.append((f, names))
    return out


def cases(fn) -> list[dict]:
    """Casos de um teste: [{}] normalmente; expande @pytest.mark.parametrize.

    Sem isto, teste parametrizado era chamado sem argumentos e falhava por
    artefato do runner (o pytest passava). Suporta parametrize empilhado
    (produto cartesiano) e valores simples ou tuplas.
    """
    marks = [m for m in getattr(fn, "pytestmark", [])
             if getattr(m, "name", None) == "parametrize"]
    if not marks:
        return [{}]
    per_mark = []
    for m in marks:
        argnames = [a.strip() for a in str(m.args[0]).split(",")]
        options = []
        for values in m.args[1]:
            if len(argnames) == 1:
                options.append({argnames[0]: values})
            else:
                options.append(dict(zip(argnames, values)))
        per_mark.append(options)
    return [{k: v for combo in product for k, v in combo.items()}
            for product in itertools.product(*per_mark)]


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    filtro = argv[0] if argv else ""
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    ok = fail = skip = 0
    for f, names in discover(ROOT / "tests", filtro):
        try:
            mod = importlib.import_module(f.stem)
        except Exception:
            print(f"FAIL  {f.stem}::<import>")
            traceback.print_exc()
            fail += 1
            continue
        for name in names:
            fn = getattr(mod, name, None)
            if not callable(fn) or getattr(fn, "__module__", None) != mod.__name__:
                continue
            for kwargs in cases(fn):
                label = name if not kwargs else \
                    f"{name}[{','.join(str(v)[:30] for v in kwargs.values())}]"
                t0 = time.time()
                try:
                    if "tmp_path" in inspect.signature(fn).parameters:
                        kwargs = {**kwargs, "tmp_path": pathlib.Path(tempfile.mkdtemp())}
                    fn(**kwargs)
                    print(f"PASS  {f.stem}::{label}  ({time.time() - t0:.1f}s)")
                    ok += 1
                except unittest.SkipTest as e:
                    print(f"SKIP  {f.stem}::{label}  ({e})")
                    skip += 1
                except Exception:
                    print(f"FAIL  {f.stem}::{label}")
                    traceback.print_exc()
                    fail += 1
    print(f"\n{ok} passaram, {fail} falharam, {skip} pulados")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
