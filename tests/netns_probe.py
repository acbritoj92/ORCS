"""Probe dos testes reais de namespace de rede.

O probe antigo (``unshare --net true``) passava em container sem CAP_NET_ADMIN e
o cenário falhava ao aplicar a primeira regra — falha de ambiente contada como
falha do produto. Aqui o probe aplica (e remove) uma regra de verdade dentro do
namespace descartável: sem permissão para isso, o teste PULA com o motivo;
erro que não é de permissão continua sendo falha.
"""
import os
import shutil
import subprocess
import unittest

_PERMISSION_MARKERS = ("operation not permitted", "permission denied", "not permitted",
                       "must be root", "cap_net_admin", "you must be root",
                       "permission", "eperm", "eacces")

_PROBE = {
    "nft": "nft add table inet orcs_probe_$$ && nft delete table inet orcs_probe_$$",
    "iptables": "iptables -w 5 -N ORCS_PROBE_$$ && iptables -w 5 -X ORCS_PROBE_$$",
}


def _run(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def is_permission_error(output: str) -> bool:
    text = (output or "").lower()
    return any(marker in text for marker in _PERMISSION_MARKERS)


def require_netns(backend: str | None = None, runner=_run, which=shutil.which):
    """Garante namespace descartável + backend aplicável, ou levanta SkipTest.

    ``backend=None``: usa nft se existir, senão iptables (a mesma preferência do
    código). ``runner``/``which`` injetáveis para testar o próprio probe.
    """
    if os.environ.get("ORCS_SKIP_NETNS"):
        raise unittest.SkipTest("desligado por ORCS_SKIP_NETNS (mutação rápida)")
    if not which("unshare"):
        raise unittest.SkipTest("falta unshare")
    backend = backend or ("nft" if which("nft") else "iptables")
    if not which(backend):
        raise unittest.SkipTest(f"falta {backend}")
    probe = runner(["unshare", "--net", "true"])
    if probe.returncode != 0:
        raise unittest.SkipTest(
            "kernel/container não permite criar namespace de rede: "
            + (probe.stderr or probe.stdout).strip()[:200])
    applied = runner(["unshare", "--net", "sh", "-c", _PROBE[backend]])
    if applied.returncode != 0:
        output = (applied.stderr or "") + (applied.stdout or "")
        if is_permission_error(output):
            raise unittest.SkipTest(
                f"sem permissão para aplicar regra {backend} no namespace "
                f"(ambiente, não o produto): {output.strip()[:200]}")
        raise AssertionError(f"probe {backend} falhou sem ser permissão: {output[:500]}")
    return backend
