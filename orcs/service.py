"""Instalação como serviço: systemd (Linux), launchd (macOS) e Agendador de Tarefas (Windows).

O serviço executa o SUPERVISOR (que verifica e vigia o agente), nunca o agente direto.

Estado dos testes: o arquivo do systemd é validado com ``systemd-analyze verify`` e os comandos
do instalador são testados em modo simulado. O Windows (XML da tarefa + icacls) e o macOS (plist +
launchctl) têm os arquivos e comandos gerados e conferidos quanto à sintaxe, mas NUNCA foram
executados em máquinas reais: teste com ``--dry-run`` e num computador de laboratório primeiro.
"""
from __future__ import annotations

import os
import plistlib
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from xml.sax.saxutils import escape as xml_escape

from . import integrity
from .audit import AuditLog
from .ipblock import IpBlocker, load_block_state
from .isolation import (CommandRunner, DryRunner, NetworkIsolator, detect_platform, is_admin,
                        load_isolation_state)
from .signing import KeyRing, atomic_write

UNIT_NAME = "orcs.service"
LAUNCHD_LABEL = "com.orcs.agent"
WIN_TASK = "ORCS"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class ServiceSpec:
    install_dir: str
    home: str
    python: str
    watch: list = field(default_factory=list)
    auto_respond: bool = False
    auto_isolate: bool = False
    isolate_timeout: int = 900
    interval: float = 5.0
    tamper_policy: str = "stop"
    net_defense: str = "balanced"
    net_response: str = "graduated"
    notify: bool = True
    isolate_allow: list = field(default_factory=list)

    def agent_args(self) -> list:
        args = ["run", "--interval", str(self.interval)]
        if self.watch:
            args += ["--watch", *map(str, self.watch)]
        if not self.notify:
            args.append("--no-notify")
        if self.auto_respond:
            args.append("--auto-respond")
        if self.auto_isolate:
            args += ["--auto-isolate", "--isolate-timeout", str(int(self.isolate_timeout)),
                     "--net-defense", self.net_defense,
                     "--net-response", self.net_response]
            if self.isolate_allow:
                args += ["--isolate-allow", *map(str, self.isolate_allow)]
        return args

    def validate(self):
        """Nada que vá parar em um arquivo de serviço pode conter quebra de linha ou controle:
        seria injeção de diretivas (ex.: um caminho com '\\nExecStartPre=...')."""
        for v in [self.install_dir, self.home, self.python, self.tamper_policy,
                  *map(str, self.watch)]:
            if _CONTROL.search(str(v)):
                raise ValueError(f"caractere de controle em {str(v)!r}")
        if self.net_defense not in ("off", "balanced", "max"):
            raise ValueError("net_defense deve ser off, balanced ou max")
        if self.net_response not in ("graduated", "isolate", "block"):
            raise ValueError("net_response deve ser graduated, isolate ou block")
        for v in self.isolate_allow:
            if _CONTROL.search(str(v)):
                raise ValueError(f"caractere de controle em {str(v)!r}")
        if self.isolate_allow:
            from .isolation import validate_allow
            validate_allow(self.isolate_allow)          # levanta ValueError se algo não for IP/rede
        if self.tamper_policy not in ("stop", "alert"):
            raise ValueError("tamper_policy deve ser 'stop' ou 'alert'")
        if not (30 <= int(self.isolate_timeout) <= 86400):
            raise ValueError("isolate_timeout deve estar entre 30 e 86400 segundos")


def _join(os_name: str, base: str, name: str) -> str:
    return str(PureWindowsPath(base) / name) if os_name == "windows" else str(PurePosixPath(base) / name)


def default_home(os_name: str) -> str:
    return {"windows": r"C:\ProgramData\ORCS",
            "macos": "/Library/Application Support/ORCS"}.get(os_name, "/var/lib/orcs")


def default_install_dir(os_name: str) -> str:
    return {"windows": r"C:\Program Files\ORCS",
            "macos": "/usr/local/lib/orcs"}.get(os_name, "/opt/orcs")


def supervisor_command(spec: ServiceSpec, os_name: str) -> list:
    return [spec.python, "-I", "-X", f"pycache_prefix={_join(os_name, spec.home, 'pycache')}",
            _join(os_name, spec.install_dir, "launcher.py"), "supervise",
            "--home", spec.home, "--tamper-policy", spec.tamper_policy, "--", *spec.agent_args()]


# ---------------------------------------------------------------- systemd
def _sd_quote(arg: str) -> str:
    """Aspas e escapes do systemd. '%' (especificadores) e '$' (variáveis) precisam ser dobrados."""
    s = str(arg).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{s}"'


def systemd_unit(spec: ServiceSpec) -> str:
    spec.validate()
    exec_start = " ".join(_sd_quote(a) for a in supervisor_command(spec, "linux"))
    rw = " ".join(_sd_quote(p) for p in [spec.home, *spec.watch])
    return f"""[Unit]
Description=ORCS - agente de segurança
After=local-fs.target network.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
ExecStart={exec_start}
Environment={_sd_quote("ORCS_HOME=" + spec.home)}
Restart=always
RestartSec=2
TimeoutStopSec=20
KillMode=control-group
UMask=0077
OOMScoreAdjust=-900
# --- endurecimento: o agente só enxerga e escreve o que precisa ---
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={rw}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_KILL CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE

[Install]
WantedBy=multi-user.target
"""


# ---------------------------------------------------------------- launchd
def launchd_plist(spec: ServiceSpec) -> bytes:
    spec.validate()
    return plistlib.dumps({
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": supervisor_command(spec, "macos"),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "UserName": "root",
        "EnvironmentVariables": {"ORCS_HOME": spec.home},
        "StandardOutPath": _join("macos", spec.home, "agent.out.log"),
        "StandardErrorPath": _join("macos", spec.home, "agent.err.log"),
    })


# ---------------------------------------------------------------- Windows
def windows_task_xml(spec: ServiceSpec) -> str:
    spec.validate()
    cmd = supervisor_command(spec, "windows")
    arguments = subprocess.list2cmdline(cmd[1:])
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>ORCS - agente de segurança</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{xml_escape(cmd[0])}</Command>
      <Arguments>{xml_escape(arguments)}</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def _windows_acl_commands(spec: ServiceSpec) -> list:
    system, admins, users = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"
    return [
        # estado (chaves, auditoria): só SYSTEM e Administradores
        ["icacls", spec.home, "/inheritance:r", "/grant:r",
         f"{system}:(OI)(CI)F", f"{admins}:(OI)(CI)F"],
        # código: SYSTEM e Administradores escrevem; os demais só leem
        ["icacls", spec.install_dir, "/inheritance:r", "/grant:r",
         f"{system}:(OI)(CI)F", f"{admins}:(OI)(CI)F", f"{users}:(OI)(CI)RX"],
    ]


# ---------------------------------------------------------------- instalação
@dataclass
class ServiceResult:
    ok: bool
    message: str
    commands: list = field(default_factory=list)
    files: dict = field(default_factory=dict)
    problems: list = field(default_factory=list)


def _definition(spec: ServiceSpec, os_name: str, unit_dir: str | None):
    """(caminho do arquivo de serviço, conteúdo em bytes, comandos de ativação)."""
    if os_name == "linux":
        path = Path(unit_dir or "/etc/systemd/system") / UNIT_NAME
        return path, systemd_unit(spec).encode(), [
            ["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", UNIT_NAME]]
    if os_name == "macos":
        path = Path(unit_dir or "/Library/LaunchDaemons") / f"{LAUNCHD_LABEL}.plist"
        return path, launchd_plist(spec), [
            ["launchctl", "bootstrap", "system", str(path)],
            ["launchctl", "enable", f"system/{LAUNCHD_LABEL}"]]
    if os_name == "windows":
        path = Path(unit_dir or spec.home) / "orcs_task.xml"
        return path, windows_task_xml(spec).encode("utf-16"), [
            *_windows_acl_commands(spec),
            ["schtasks", "/Create", "/TN", WIN_TASK, "/XML", str(path), "/F"],
            ["schtasks", "/Run", "/TN", WIN_TASK]]
    raise RuntimeError(f"sistema não suportado: {os_name}")


def install(spec: ServiceSpec, *, os_name: str | None = None, runner=None,
            unit_dir: str | None = None, dry_run: bool = False, copy: bool = True,
            fix_permissions: bool = False, source_root=None, require_admin: bool = True,
            trusted_uids: tuple | None = None) -> ServiceResult:
    os_name = os_name or detect_platform()
    try:
        spec.validate()
        path, content, activate = _definition(spec, os_name, unit_dir)
    except (ValueError, RuntimeError) as e:
        return ServiceResult(False, str(e))
    runner = DryRunner() if dry_run else (runner or CommandRunner())
    source_root = Path(source_root or Path(__file__).resolve().parent.parent)
    install_dir = Path(spec.install_dir)
    plan = {str(path): content}
    if dry_run:
        runner_cmds = [list(c) for c in activate]
        return ServiceResult(True, "ensaio: nada foi alterado", runner_cmds, plan)
    if require_admin and not is_admin():
        return ServiceResult(False, "precisa de administrador/root para instalar o serviço")

    home = Path(spec.home)
    home.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(home, 0o700)

    if copy and install_dir.resolve() != source_root.resolve():
        integrity.copy_runtime(source_root, install_dir)
        fix_permissions = True        # cópia nova: dono e modo corretos desde o início
    uids = trusted_uids or ((0,) if is_admin() else (os.geteuid(),))
    if fix_permissions:
        integrity.fix_tree_permissions(install_dir, uid=uids[0],
                                       gid=0 if uids[0] == 0 else os.getegid())
    problems = integrity.check_tree_permissions(install_dir, uids, check_ancestors=True)
    if problems:
        return ServiceResult(False, "a árvore instalada não é segura (use --fix-permissions): "
                             + "; ".join(map(str, problems[:4])), problems=problems)

    keys = KeyRing(home / "keys")
    keys.ensure_local_key()
    integrity.sign_manifest(install_dir, keys)
    rep = integrity.verify(install_dir, keys)
    if not rep.ok:
        return ServiceResult(False, "a verificação pós-instalação falhou: "
                             + "; ".join(map(str, rep.problems[:4])), problems=rep.problems)

    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, content, 0o644)
    done = []
    for cmd in activate:
        rc, out = runner.run(cmd)
        done.append(cmd)
        if rc != 0:
            return ServiceResult(False, f"falhou: {' '.join(cmd)} -> {out or rc}", done, plan)
    AuditLog(home, keyring=keys).append("service_installed", os=os_name, install_dir=str(install_dir),
                                        definition=str(path))
    return ServiceResult(True, "serviço instalado e iniciado", done, plan)


def _firewall_restore_plan(spec: ServiceSpec, os_name: str) -> tuple[list, list]:
    """Comandos de restauração do firewall para o ensaio (dry-run): só leitura do estado,
    nada é executado nem gravado. Devolve (comandos, problemas)."""
    home = Path(spec.home)
    if not home.exists():
        return [], []
    cmds, problems = [], []
    st, err = load_isolation_state(home / "isolation.json")
    if err:
        problems.append(f"estado de isolamento corrompido ({err}): a desinstalação real "
                        "põe em quarentena e limpa as regras próprias")
    elif st and st["active"]:
        iso = NetworkIsolator(home, os_name=os_name, runner=DryRunner(), backend=st["backend"],
                              require_admin=False, spawn_failsafe=False)
        cmds += iso.plan_restore(len(st["allow"]), st["pf_was_enabled"], backend=st["backend"])
    bst, berr = load_block_state(home / "ipblock.json")
    if berr:
        problems.append(f"estado de bloqueio de IPs corrompido ({berr}): a desinstalação "
                        "real põe em quarentena e limpa as regras próprias")
    elif bst and (bst["blocks"] or bst["pending"]):
        blk = IpBlocker(home, os_name=os_name, runner=DryRunner(), require_admin=False,
                        check_system=False, spawn_failsafe=False)
        cmds += blk._plan_clear(bst)
    return cmds, problems


def _restore_firewall(spec: ServiceSpec, os_name: str, runner,
                      require_admin: bool) -> tuple[list, list]:
    """Restaura isolamento e bloqueios de IP (e remove órfãs). Devolve (comandos, falhas).

    Ordem: isolamento primeiro — no Windows o restore importa o backup do firewall, o que
    também desfaz regras de bloqueio criadas depois dele; o desbloqueio em seguida remove o
    que tiver restado. Falha aqui NUNCA é varrida para debaixo do tapete: quem chama recusa
    o purge, porque apagar o estado/backup com ``blockoutbound`` ativo tranca o dono fora.
    """
    home = Path(spec.home)
    done, failures = [], []
    iso = NetworkIsolator(home, os_name=os_name, runner=runner,
                          require_admin=require_admin, spawn_failsafe=False)
    res = iso.restore()
    done += res.commands
    if res.ok:
        rec = iso.reconcile()          # regras órfãs sem estado também saem
        done += rec["commands"]
        if not rec["ok"]:
            failures.append(f"isolamento: {rec['message']}")
    else:
        failures.append(f"isolamento: {res.message}")
    blk = IpBlocker(home, os_name=os_name, runner=runner, require_admin=require_admin,
                    check_system=False, spawn_failsafe=False)
    bres = blk.unblock()
    done += bres.commands
    if bres.ok:
        rec = blk.reconcile()
        done += rec["commands"]
        if not rec["ok"]:
            failures.append(f"bloqueio de IPs: {rec['message']}")
    else:
        failures.append(f"bloqueio de IPs: {bres.message}")
    return done, failures


def uninstall(spec: ServiceSpec, *, os_name: str | None = None, runner=None,
              unit_dir: str | None = None, dry_run: bool = False, purge: bool = False,
              require_admin: bool = True) -> ServiceResult:
    os_name = os_name or detect_platform()
    try:
        path, _, _ = _definition(spec, os_name, unit_dir)
    except (ValueError, RuntimeError) as e:
        return ServiceResult(False, str(e))
    cmds = {
        "linux": [["systemctl", "disable", "--now", UNIT_NAME], ["systemctl", "daemon-reload"]],
        "macos": [["launchctl", "bootout", f"system/{LAUNCHD_LABEL}"]],
        "windows": [["schtasks", "/End", "/TN", WIN_TASK],
                    ["schtasks", "/Delete", "/TN", WIN_TASK, "/F"]],
    }[os_name]
    if dry_run:
        fw_cmds, problems = _firewall_restore_plan(spec, os_name)
        return ServiceResult(True, "ensaio: nada foi alterado",
                             [list(c) for c in cmds] + fw_cmds, {str(path): b""},
                             problems=problems)
    if require_admin and not is_admin():
        return ServiceResult(False, "precisa de administrador/root para remover o serviço")
    runner = runner or CommandRunner()
    # registra ANTES de remover: o histórico sobrevive e mostra quem desinstalou e quando
    try:
        AuditLog(Path(spec.home)).append("service_uninstalling", os=os_name, purge=purge)
    except Exception:  # noqa: BLE001
        pass
    done = []
    for cmd in cmds:
        rc, out = runner.run(cmd)
        done.append(cmd)           # a parada pode falhar se já estava parada: segue adiante
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    if os_name == "linux":
        reload_cmd = ["systemctl", "daemon-reload"]
        runner.run(reload_cmd)
        done.append(reload_cmd)
    # Com o serviço parado (ninguém re-isola), devolve o firewall ao dono ANTES de qualquer
    # purge: apagar estado/backup com isolamento ativo deixaria a rede cortada sem caminho
    # de volta — no Windows, blockoutbound sem o .wfw para importar.
    fw_done, failures = _restore_firewall(spec, os_name, runner, require_admin)
    done += fw_done
    if failures:
        msg = ("serviço removido, mas a restauração do firewall falhou: "
               + "; ".join(failures) + ". Estado e backup preservados em " + spec.home
               + ("; purge NÃO executado" if purge else "")
               + " — restaure o firewall e tente de novo")
        return ServiceResult(False, msg, done, problems=failures)
    if purge:
        import shutil
        shutil.rmtree(spec.home, ignore_errors=True)
    return ServiceResult(True, "serviço removido e firewall restaurado"
                         + (" (estado apagado)" if purge else
                            " (chaves e auditoria preservadas)"), done)


def status(os_name: str | None = None, runner=None) -> ServiceResult:
    os_name = os_name or detect_platform()
    runner = runner or CommandRunner()
    cmd = {"linux": ["systemctl", "is-active", UNIT_NAME],
           "macos": ["launchctl", "print", f"system/{LAUNCHD_LABEL}"],
           "windows": ["schtasks", "/Query", "/TN", WIN_TASK]}[os_name]
    rc, out = runner.run(cmd)
    return ServiceResult(rc == 0, out.splitlines()[0] if out else ("ativo" if rc == 0 else "inativo"), [cmd])
