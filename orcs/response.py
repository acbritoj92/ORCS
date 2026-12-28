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

AUTO_MIN_SEVERITY = 5  # piso de gravidade da suspensão automática (corroboração também é exigida)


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


def _identity_mismatch(p, expected_name, expected_create_time) -> str | None:
    """Evita agir sobre outro programa que reaproveitou o mesmo PID: nome e, quando
    conhecido, o instante de criação do processo precisam conferir."""
    name = p.name()
    if expected_name and name.lower() != expected_name.lower():
        return f"PID agora pertence a '{name}', não '{expected_name}'"
    if expected_create_time is not None:
        try:
            created = p.create_time()
        except psutil.Error:
            created = None
        if created is not None and abs(created - expected_create_time) > 0.5:
            return "PID reaproveitado por outro processo (create_time diferente)"
    return None


def suspend(pid: int, expected_name: str | None = None,
            expected_create_time: float | None = None) -> ActionResult:
    p = _get(pid)
    if p is None:
        return ActionResult(False, "suspend", pid, "processo não existe mais")
    try:
        name = p.name()
        mismatch = _identity_mismatch(p, expected_name, expected_create_time)
        if mismatch:
            return ActionResult(False, "suspend", pid, mismatch)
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


def kill(pid: int, expected_name: str | None = None, timeout: float = 3.0,
         expected_create_time: float | None = None) -> ActionResult:
    """Encerra o processo e seus filhos. Só deve ser chamado por decisão humana."""
    p = _get(pid)
    if p is None:
        return ActionResult(False, "kill", pid, "processo não existe mais")
    try:
        name = p.name()
        mismatch = _identity_mismatch(p, expected_name, expected_create_time)
        if mismatch:
            return ActionResult(False, "kill", pid, mismatch)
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


def should_auto_suspend(severity: int, corroborated: bool = False) -> bool:
    """Suspensão automática exige gravidade crítica E corroboração.

    Um único achado de gravidade 5 (ex.: ``socat`` proxy legítimo segurando um socket, ou
    socket herdado de socket-activation) nunca suspende sozinho: quem decide a corroboração
    é a política de contenção (segunda regra distinta sobre o mesmo processo, ou a regra
    forte persistindo em ciclos distintos), que entrega a lista ``Decision.suspend``.
    Chamar só com a gravidade — sem corroboração comprovada — devolve False de propósito,
    para nenhum caminho de alerta suspender processo por um sinal isolado."""
    return corroborated and severity >= AUTO_MIN_SEVERITY
