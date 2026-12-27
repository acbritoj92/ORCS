"""Resposta a incidentes: suspender, retomar e encerrar processos com segurança.

Princípios:
  - Suspender é reversível; encerrar não. O automático só suspende.
  - Processos críticos do sistema e o próprio agente nunca são tocados.
  - Toda ação fica registrada e pode ser desfeita (`resume`).
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass

import psutil

# Nunca tocar nestes (nomes em minúsculas). Matar algum deles derruba o sistema.
PROTECTED_NAMES = {
    "system", "systemd", "init", "launchd", "kernel_task", "kthreadd",
    "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "smss.exe", "svchost.exe", "explorer.exe", "dwm.exe", "sshd", "dbus-daemon",
    "xorg", "gnome-shell", "windowserver", "loginwindow",
}
PROTECTED_PIDS = {0, 1, 4}

AUTO_MIN_SEVERITY = 5  # só ameaças críticas disparam suspensão automática


@dataclass
class ActionResult:
    ok: bool
    action: str
    pid: int
    message: str


def _own_lineage() -> set[int]:
    """PIDs do próprio agente e de TODOS os ancestrais (shell, terminal, sudo...).
    Suspender qualquer um deles congelaria o terminal de quem está usando o agente."""
    pids = {os.getpid()}
    try:
        for a in psutil.Process(os.getpid()).parents():
            pids.add(a.pid)
    except psutil.Error:
        pids.add(os.getppid())
    return pids


def _protected_reason(pid: int, name: str) -> str | None:
    if pid in PROTECTED_PIDS:
        return "PID de sistema"
    if pid in _own_lineage():
        return "é o próprio agente ou um processo que o iniciou (terminal/shell)"
    if name.lower() in PROTECTED_NAMES:
        return f"processo crítico do sistema ({name})"
    return None


def _get(pid: int) -> psutil.Process | None:
    try:
        return psutil.Process(pid)
    except psutil.NoSuchProcess:
        return None


def suspend(pid: int, expected_name: str | None = None) -> ActionResult:
    p = _get(pid)
    if p is None:
        return ActionResult(False, "suspend", pid, "processo não existe mais")
    try:
        name = p.name()
        # Evita agir sobre outro programa que reaproveitou o mesmo PID.
        if expected_name and name.lower() != expected_name.lower():
            return ActionResult(False, "suspend", pid,
                                f"PID agora pertence a '{name}', não '{expected_name}'")
        reason = _protected_reason(pid, name)
        if reason:
            return ActionResult(False, "suspend", pid, f"bloqueado: {reason}")
        p.suspend()
        return ActionResult(True, "suspend", pid, f"'{name}' suspenso")
    except psutil.AccessDenied:
        return ActionResult(False, "suspend", pid, "sem permissão (rode como administrador/root)")
    except psutil.NoSuchProcess:
        return ActionResult(False, "suspend", pid, "processo terminou")


def resume(pid: int) -> ActionResult:
    p = _get(pid)
    if p is None:
        return ActionResult(False, "resume", pid, "processo não existe mais")
    try:
        p.resume()
        return ActionResult(True, "resume", pid, f"'{p.name()}' retomado")
    except psutil.AccessDenied:
        return ActionResult(False, "resume", pid, "sem permissão")
    except psutil.NoSuchProcess:
        return ActionResult(False, "resume", pid, "processo terminou")


def kill(pid: int, expected_name: str | None = None, timeout: float = 3.0) -> ActionResult:
    """Encerra o processo e seus filhos. Só deve ser chamado por decisão humana."""
    p = _get(pid)
    if p is None:
        return ActionResult(False, "kill", pid, "processo não existe mais")
    try:
        name = p.name()
        if expected_name and name.lower() != expected_name.lower():
            return ActionResult(False, "kill", pid,
                                f"PID agora pertence a '{name}', não '{expected_name}'")
        reason = _protected_reason(pid, name)
        if reason:
            return ActionResult(False, "kill", pid, f"bloqueado: {reason}")
        procs = [p] + p.children(recursive=True)
        for x in procs:
            try:
                x.kill()
            except psutil.NoSuchProcess:
                pass
        psutil.wait_procs(procs, timeout=timeout)
        return ActionResult(True, "kill", pid, f"'{name}' e {len(procs) - 1} filho(s) encerrados")
    except psutil.AccessDenied:
        return ActionResult(False, "kill", pid, "sem permissão (rode como administrador/root)")
    except psutil.NoSuchProcess:
        return ActionResult(True, "kill", pid, "processo já havia terminado")


def should_auto_suspend(severity: int) -> bool:
    return severity >= AUTO_MIN_SEVERITY
