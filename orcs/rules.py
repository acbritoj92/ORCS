"""Regras heurísticas (assinaturas de comportamento). Rápidas e explicáveis."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

from .collector import ProcInfo

# Pastas de onde programas legítimos raramente rodam
SUSPICIOUS_DIRS = re.compile(
    r"(/tmp/|/var/tmp/|/dev/shm/|\\temp\\|\\appdata\\local\\temp\\|\\downloads\\|"
    r"\\appdata\\roaming\\|/downloads/)",
    re.IGNORECASE,
)
# Portas muito usadas por shells reversos, mineradores e backdoors comuns
SUSPICIOUS_PORTS = {4444, 5555, 6666, 1337, 31337, 3333, 14444, 9001, 4545, 7777, 12345, 54321}
# Ferramentas que costumam ser abusadas (não são maliciosas por si só)
LOLBINS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe"}
MINER_HINTS = re.compile(r"(xmrig|minerd|stratum\+tcp|cpuminer|nicehash)", re.I)
ENCODED_CMD = re.compile(r"(-enc(odedcommand)?\s|frombase64string|invoke-expression|\biex\b)", re.I)
# Só padrões inequívocos: "bash -i" sozinho é um shell interativo comum, não um ataque.
REVERSE_SHELL = re.compile(r"(/dev/tcp/|bash\s+-i\s*>&|\bnc(at)?\s+(\S+\s+)*-e\s)", re.I)


@dataclass
class Finding:
    rule: str
    severity: int  # 1 baixo .. 5 crítico
    pid: int
    process: str
    detail: str
    remotes: tuple = ()   # IPs remotos envolvidos (para o isolamento não cortar o que importa)


def evaluate(p: ProcInfo) -> list[Finding]:
    out: list[Finding] = []
    path = p.exe or ""
    cmd = p.cmdline or ""

    if path and SUSPICIOUS_DIRS.search(path) and p.n_conns > 0:
        out.append(Finding("exec_em_pasta_suspeita", 3, p.pid, p.name,
                           f"{path} com {p.n_conns} conexão(ões) de rede"))
    if MINER_HINTS.search(cmd) or MINER_HINTS.search(p.name):
        out.append(Finding("possivel_minerador", 4, p.pid, p.name, cmd[:120]))
    if ENCODED_CMD.search(cmd):
        out.append(Finding("comando_ofuscado", 4, p.pid, p.name, cmd[:120]))
    if REVERSE_SHELL.search(cmd):
        out.append(Finding("possivel_shell_reverso", 5, p.pid, p.name, cmd[:120]))
    bad_ports = set(p.remote_ports) & SUSPICIOUS_PORTS
    if bad_ports:
        out.append(Finding("porta_suspeita", 3, p.pid, p.name,
                           f"conectado nas portas {sorted(bad_ports)}"))
    if p.name.lower() in LOLBINS and p.n_remote_ips > 0:
        out.append(Finding("lolbin_com_rede", 3, p.pid, p.name,
                           f"{p.name} falando com {p.n_remote_ips} IP(s)"))
    return out
