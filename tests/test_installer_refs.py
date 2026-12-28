"""Garante que o instalador só referencia arquivos que existem no repositório.

Regressão: na limpeza para a versão pública, LEIA-ME-TESTE.txt e
TESTE_WINDOWS.md foram removidos, mas installer/orcs.iss e
pos-instalacao.txt continuaram apontando para eles, quebrando o build.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "installer"


def test_iss_sources_exist():
    iss = (INSTALLER / "orcs.iss").read_text(encoding="utf-8", errors="ignore")
    for source in re.findall(r'Source:\s*"([^"]+)"', iss):
        if source.startswith(".."):
            continue  # gerado pelo build (build/ORCS/...)
        assert (INSTALLER / source).exists(), f"orcs.iss referencia arquivo ausente: {source}"


def test_pos_instalacao_sem_referencia_morta():
    texto = (INSTALLER / "pos-instalacao.txt").read_text(encoding="utf-8", errors="ignore")
    for nome in re.findall(r"[\w.-]+\.(?:md|txt)", texto):
        assert (ROOT / nome).exists() or (INSTALLER / nome).exists(), (
            f"pos-instalacao.txt referencia arquivo ausente: {nome}"
        )
