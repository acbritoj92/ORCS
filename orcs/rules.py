"""Regras heurísticas (assinaturas de comportamento). Rápidas e explicáveis.

Corpus de FP/FN permanente em ``tests/test_lote2_regras.py`` (melhoria 15):
Discord/Teams/Zoom/Slack rodando da pasta esperada no AppData não são achado;
o mesmo nome fora da pasta esperada (impostor) continua sendo.
"""
from __future__ import annotations

import ipaddress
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

# Mineradores conhecidos e o protocolo de pool, em qualquer transporte.
# ``stratum+ssl``/``stratum+tls`` escapavam do padrão antigo (só +tcp).
MINER_HINTS = re.compile(
    r"(xmrig|minerd|cpuminer|ccminer|cgminer|bfgminer|sgminer|ethminer|gminer|"
    r"lolminer|nbminer|phoenixminer|nanominer|srbminer|xmr-stak|claymore|"
    r"nicehash|stratum\+(tcp|ssl|tls)\b|stratum://)",
    re.I,
)

# Comando codificado. Inequívoco em qualquer contexto: -EncodedCommand (com
# ``:``/``=``/aspas), FromBase64String, Invoke-Expression/iex. As abreviações
# -e/-ec/-enc só contam com powershell/pwsh na linha: ``grep -e padrão`` e
# ``git commit -e`` são uso legítimo e não podem virar alerta. A flag precisa
# ser token exato — ``-ExecutionPolicy`` não casa.
_ENCODED_UNAMBIGUOUS = re.compile(
    r"(--?encodedcommand\b|frombase64string|invoke-expression|\biex\b)", re.I)
_POWERSHELL = re.compile(r"(?<![\w.-])(powershell|pwsh)(\.exe)?(?![\w.-])", re.I)
_PS_ENCODED_FLAG = re.compile(
    r"""(?:^|[\s"'])--?e(?:c|nc|ncodedcommand)?(?=$|[\s"':=])""", re.I)
# Compat: quem importava ENCODED_CMD continua tendo um padrão válido (o amplo).
ENCODED_CMD = re.compile(
    r"(--?e(?:c|nc|ncodedcommand)?(?=$|[\s\"':=])|frombase64string|"
    r"invoke-expression|\biex\b)", re.I)


def has_encoded_command(cmd: str) -> bool:
    if _ENCODED_UNAMBIGUOUS.search(cmd):
        return True
    return bool(_POWERSHELL.search(cmd) and _PS_ENCODED_FLAG.search(cmd))


# Só padrões inequívocos: "bash -i" sozinho é um shell interativo comum, não um ataque.
REVERSE_SHELL = re.compile(r"(/dev/tcp/|bash\s+-i\s*>&|\bnc(at)?\s+(\S+\s+)*-e\s)", re.I)

# Apps legítimos que INSTALAM no AppData (por usuário, sem admin). A isenção da
# regra exec_em_pasta_suspeita exige nome do exe E pasta esperada do app:
# "discord.exe" em Downloads/Roaming continua achado (impostor), e um exe
# genérico dentro da pasta do Discord também (o padrão termina no exe do app).
# Caminhos normalizados: minúsculas, barras "/".
_KNOWN_APP_PATHS: dict[str, re.Pattern] = {
    "discord.exe": re.compile(r"/appdata/local/discord(?:ptb|canary)?/(?:app-[^/]+/)?discord\.exe$"),
    "teams.exe": re.compile(r"/appdata/local/microsoft/teams/(?:current/)?teams\.exe$"),
    "ms-teams.exe": re.compile(r"/appdata/local/microsoft/teams/ms-teams\.exe$"),
    "zoom.exe": re.compile(r"/appdata/roaming/zoom/bin/zoom\.exe$"),
    "slack.exe": re.compile(r"/appdata/local/slack/(?:app-[^/]+/)?slack\.exe$"),
    "spotify.exe": re.compile(r"/appdata/roaming/spotify/spotify\.exe$"),
    "telegram.exe": re.compile(r"/appdata/roaming/telegram desktop/telegram\.exe$"),
    "signal.exe": re.compile(r"/appdata/local/programs/signal-desktop/signal\.exe$"),
    "code.exe": re.compile(r"/appdata/local/programs/microsoft vs code/code\.exe$"),
    "whatsapp.exe": re.compile(r"/appdata/local/whatsapp/whatsapp\.exe$"),
    "notion.exe": re.compile(r"/appdata/local/programs/notion/notion\.exe$"),
    "obsidian.exe": re.compile(r"/appdata/local/programs/obsidian/obsidian\.exe$"),
    "postman.exe": re.compile(r"/appdata/local/postman/(?:app-[^/]+/)?postman\.exe$"),
    "githubdesktop.exe": re.compile(
        r"/appdata/local/githubdesktop/(?:app-[^/]+/)?githubdesktop\.exe$"),
}


def _norm_path(path: str) -> str:
    p = (path or "").strip()
    if p.endswith(" (deleted)"):
        p = p[: -len(" (deleted)")]
    return p.replace("\\", "/").lower()


def is_known_legit_app(exe: str) -> bool:
    """Exe é um app conhecido RODANDO DA PASTA ESPERADA dele no AppData?"""
    norm = _norm_path(exe)
    base = norm.rsplit("/", 1)[-1]
    pat = _KNOWN_APP_PATHS.get(base)
    return bool(pat and pat.search(norm))


def in_suspicious_exec_dir(exe: str) -> bool:
    """Pasta suspeita de verdade: casa SUSPICIOUS_DIRS e não é app legítimo
    conhecido na pasta esperada. Compartilhado com features.py para a IA não
    tratar Discord/Teams como anomalia pelo mesmo motivo já isento na regra."""
    if not exe or not SUSPICIOUS_DIRS.search(exe):
        return False
    return not is_known_legit_app(exe)


def _remote_non_loopback(p: ProcInfo) -> bool:
    """Há conexão com destino fora da própria máquina? Localhost sozinho não é
    "rede" para a regra de pasta suspeita (app local falando consigo mesmo).
    Sem detalhe de conexões (sintético), vale o contador de IPs remotos."""
    conns = p.conns or []
    if conns:
        for _st, _li, _lp, ri, _rp in conns:
            if not ri:
                continue
            try:
                addr = ipaddress.ip_address(ri.split("%")[0])
            except ValueError:
                return True            # destino estranho conta como remoto
            if getattr(addr, "ipv4_mapped", None):
                addr = addr.ipv4_mapped
            if not addr.is_loopback and not addr.is_unspecified:
                return True
        return False
    return p.n_remote_ips > 0


# --- redação de segredos no detail -------------------------------------------
# detail é gravado no banco, mostrado no painel e vai na notificação. Cmdline
# costuma carregar token/senha: nada disso pode persistir. A regra dispara
# igual; só o texto gravado perde o segredo.
_SECRET_KV = re.compile(
    r"(?i)(--?[\w-]*(?:token|password|passwd|senha|secret|api[_-]?key|apikey|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|auth)[\w-]*"
    r"\s*(?:=|:|\s)\s*)(\"[^\"]*\"|'[^']*'|\S+)")
_SECRET_KV_BARE = re.compile(
    r"(?i)\b(token|password|passwd|pwd|senha|secret|api[_-]?key|apikey)\s*[:=]\s*"
    r"(\"[^\"]*\"|'[^']*'|\S+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_URL_USERINFO = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_KNOWN_TOKENS = re.compile(
    r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b")
# Payload codificado longo (base64) também não precisa persistir inteiro.
_LONG_B64 = re.compile(r"\b[A-Za-z0-9+/]{60,}={0,2}\b")


def redact_secrets(text: str) -> str:
    """Remove segredos prováveis de um texto (cmdline) antes de gravar/exibir."""
    out = _URL_USERINFO.sub(r"\1[redigido]@", text or "")
    out = _SECRET_KV.sub(r"\1[redigido]", out)
    out = _SECRET_KV_BARE.sub(r"\1=[redigido]", out)
    out = _BEARER.sub(r"\1 [redigido]", out)
    out = _KNOWN_TOKENS.sub("[redigido]", out)
    out = _LONG_B64.sub("[redigido]", out)
    return out


def _detail(cmd: str) -> str:
    return redact_secrets(cmd)[:120]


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

    if path and in_suspicious_exec_dir(path) and _remote_non_loopback(p):
        out.append(Finding("exec_em_pasta_suspeita", 3, p.pid, p.name,
                           f"{path} com {p.n_conns} conexão(ões) de rede"))
    if MINER_HINTS.search(cmd) or MINER_HINTS.search(p.name):
        out.append(Finding("possivel_minerador", 4, p.pid, p.name, _detail(cmd)))
    if has_encoded_command(cmd):
        out.append(Finding("comando_ofuscado", 4, p.pid, p.name, _detail(cmd)))
    if REVERSE_SHELL.search(cmd):
        out.append(Finding("possivel_shell_reverso", 5, p.pid, p.name, _detail(cmd)))
    bad_ports = set(p.remote_ports) & SUSPICIOUS_PORTS
    if bad_ports:
        out.append(Finding("porta_suspeita", 3, p.pid, p.name,
                           f"conectado nas portas {sorted(bad_ports)}"))
    if p.name.lower() in LOLBINS and p.n_remote_ips > 0:
        out.append(Finding("lolbin_com_rede", 3, p.pid, p.name,
                           f"{p.name} falando com {p.n_remote_ips} IP(s)"))
    return out
