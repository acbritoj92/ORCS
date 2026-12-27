"""Ponto de entrada fixo do ORCS.

O supervisor executa:  python -I -X pycache_prefix=<pasta protegida> launcher.py <comando>

O modo isolado (-I) ignora PYTHONPATH/PYTHONSTARTUP e o diretório atual, e o launcher só
acrescenta ao caminho de importação a pasta onde ELE está, a árvore instalada e verificada.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from orcs.__main__ import main  # noqa: E402

if __name__ == "__main__":
    main()
