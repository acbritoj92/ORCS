"""Supervisor: verifica, inicia, vigia e reinicia o agente.

Faz o que um serviço bem comportado precisa e o que um malware vai tentar impedir:
  - ANTES de iniciar o agente, confere o manifesto assinado do código e as permissões da árvore.
    Código adulterado nunca é executado: o agente fica parado e o fato vai para o log de auditoria.
  - Reinicia o agente se ele morrer (com espera crescente para não girar em falso).
  - Mata e reinicia o agente se ele parar de dar sinal de vida (travado, ou congelado por
    SIGSTOP: um malware que "pausa" o antivírus em vez de matá-lo não escapa).
  - Reverifica o código de tempos em tempos e, se algo mudar, derruba o agente (política "stop")
    ou só avisa (política "alert").
  - Executa o agente com ``python -I -X pycache_prefix=<pasta protegida>``: sem PYTHONPATH, sem
    diretório atual no caminho de importação e sem ler .pyc de dentro da árvore.

Limite honesto: quem tem o mesmo nível de privilégio do supervisor (root/administrador) pode
simplesmente parar o serviço. O que se ganha é: sem privilégio isso não é possível, e tudo o que
acontece fica registrado de forma que não dá para editar sem deixar rastro.
"""
from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import integrity
from .audit import AuditLog
from .signing import KeyRing, SignatureError, check_private_dir

log = logging.getLogger("orcs.supervisor")

_DROP_ENV_PREFIXES = ("PYTHON", "LD_", "DYLD_")


@dataclass
class SupervisorConfig:
    root: Path                                   # árvore instalada (onde está launcher.py)
    home: Path                                   # estado: chaves, auditoria, banco, heartbeat
    agent_args: list = field(default_factory=lambda: ["run"])
    agent_cmd: list | None = None                # só para testes: substitui o comando do agente
    python: str = sys.executable
    heartbeat_timeout_s: float = 60.0
    verify_interval_s: float = 30.0
    backoff_min_s: float = 1.0
    backoff_max_s: float = 60.0
    stable_after_s: float = 60.0
    kill_grace_s: float = 5.0
    tamper_policy: str = "stop"                  # "stop" derruba o agente; "alert" só avisa
    trusted_uids: tuple = (0,)
    check_permissions: bool = True


class Supervisor:
    def __init__(self, cfg: SupervisorConfig, clock=time.time):
        if cfg.tamper_policy not in ("stop", "alert"):
            raise ValueError("tamper_policy deve ser 'stop' ou 'alert'")
        self.cfg, self.clock = cfg, clock
        self.cfg.root, self.cfg.home = Path(cfg.root), Path(cfg.home)
        self.cfg.home.mkdir(parents=True, exist_ok=True)
        if os.name == "posix" and self.cfg.home.stat().st_uid == os.geteuid():
            os.chmod(self.cfg.home, 0o700)
        self.keys = KeyRing(self.cfg.home / "keys")
        self.audit = AuditLog(self.cfg.home, keyring=self.keys)
        self.heartbeat = self.cfg.home / "heartbeat"
        self.proc: subprocess.Popen | None = None
        self.problems: list = []
        self.restarts = 0
        self._last_verify: float | None = None
        self._reported: tuple = ()
        self._backoff = 0.0
        self._next_start = 0.0
        self._started_at = 0.0
        self._stop = False

    # ---------------------------------------------------------------- auditoria
    def _audit(self, event: str, **data):
        try:
            self.audit.append(event, **data)
        except Exception as e:  # noqa: BLE001 - o supervisor não pode cair por causa do log
            log.error("falha ao gravar a auditoria: %s", e)

    # ---------------------------------------------------------------- verificação
    def check(self) -> list:
        problems = list(integrity.verify(self.cfg.root, self.keys).problems)
        if self.cfg.check_permissions:
            problems += integrity.check_tree_permissions(self.cfg.root, self.cfg.trusted_uids)
            try:
                check_private_dir(self.cfg.home)
            except SignatureError as e:
                problems.append(integrity.Problem("perms", str(self.cfg.home), str(e)))
        return problems

    def _refresh_integrity(self, now: float, events: list):
        self._last_verify = now
        self.problems = self.check()
        sig = tuple(sorted(str(p) for p in self.problems))
        if sig == self._reported:
            return
        self._reported = sig
        if self.problems:
            self._audit("tamper_detected", problems=list(sig), policy=self.cfg.tamper_policy)
            log.critical("ADULTERAÇÃO DETECTADA: %s", "; ".join(sig))
            events.append("tamper_detected")
        else:
            self._audit("integrity_restored")
            log.warning("integridade restabelecida")
            events.append("integrity_restored")

    # ---------------------------------------------------------------- agente
    def _command(self) -> list:
        if self.cfg.agent_cmd:
            return list(self.cfg.agent_cmd)
        return [self.cfg.python, "-I", "-X", f"pycache_prefix={self.cfg.home / 'pycache'}",
                str(self.cfg.root / "launcher.py"), *self.cfg.agent_args]

    def _spawn(self, now: float):
        pyc = self.cfg.home / "pycache"
        pyc.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(pyc, 0o700)
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(_DROP_ENV_PREFIXES)}
        env["ORCS_HOME"] = str(self.cfg.home)
        env["ORCS_HEARTBEAT"] = str(self.heartbeat)
        try:
            self.heartbeat.unlink()
        except FileNotFoundError:
            pass
        cmd = self._command()
        self.proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL, close_fds=True,
                                     start_new_session=(os.name == "posix"))
        self._started_at = now
        self._audit("agent_started", pid=self.proc.pid, restarts=self.restarts)
        log.info("agente iniciado (pid %s)", self.proc.pid)

    def _signal_group(self, sig: int):
        p = self.proc
        try:
            if os.name == "posix":
                os.killpg(p.pid, sig)
            elif sig == signal.SIGTERM:
                p.terminate()
            else:
                p.kill()
        except (ProcessLookupError, PermissionError, OSError):
            pass

    def _kill_agent(self):
        p = self.proc
        if p is None:
            return
        self._signal_group(signal.SIGTERM)
        try:
            p.wait(timeout=self.cfg.kill_grace_s)
        except subprocess.TimeoutExpired:
            self._signal_group(getattr(signal, "SIGKILL", signal.SIGTERM))
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                log.error("o agente (pid %s) não morreu", p.pid)
        if os.name == "posix":   # sobras do grupo (filhos do agente)
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except OSError:
                pass
        self.proc = None

    def _on_exit(self, now: float):
        self.restarts += 1
        if now - self._started_at >= self.cfg.stable_after_s:
            self._backoff = 0.0                       # rodou estável: zera a espera
        self._backoff = (min(self.cfg.backoff_max_s, max(self.cfg.backoff_min_s, self._backoff * 2))
                         if self._backoff else self.cfg.backoff_min_s)
        self._next_start = now + self._backoff

    def _heartbeat_stale(self, now: float) -> bool:
        try:
            beat = self.heartbeat.stat().st_mtime
        except OSError:
            beat = 0.0
        return now - max(beat, self._started_at) > self.cfg.heartbeat_timeout_s

    # ---------------------------------------------------------------- ciclo
    def tick(self) -> list[str]:
        """Um passo do supervisor. Devolve os eventos ocorridos (útil para testes e logs)."""
        events: list[str] = []
        now = self.clock()
        due = self.proc is None and now >= self._next_start
        if self._last_verify is None or due or now - self._last_verify >= self.cfg.verify_interval_s:
            self._refresh_integrity(now, events)

        if self.proc is not None:
            rc = self.proc.poll()
            if rc is not None:
                events.append("agent_exited")
                self._audit("agent_exited", code=rc, uptime_s=round(now - self._started_at, 1))
                log.warning("o agente terminou (código %s); reiniciando em %.0fs", rc,
                            min(self.cfg.backoff_max_s, max(self.cfg.backoff_min_s, self._backoff * 2)))
                self.proc = None
                self._on_exit(now)
            elif self._heartbeat_stale(now):
                events.append("agent_hung")
                self._audit("agent_hung", pid=self.proc.pid,
                            timeout_s=self.cfg.heartbeat_timeout_s)
                log.error("o agente parou de dar sinal de vida; reiniciando")
                self._kill_agent()
                self._on_exit(now)

        if self.problems:                              # código adulterado nunca é (re)iniciado
            if self.proc is not None and self.cfg.tamper_policy == "stop":
                self._kill_agent()
                events.append("agent_stopped_tamper")
                self._audit("agent_stopped_tamper")
            return events

        if self.proc is None and now >= self._next_start:
            self._spawn(now)
            events.append("agent_started")
        return events

    def stop(self):
        self._stop = True

    def run(self, poll_s: float = 0.5):
        try:
            signal.signal(signal.SIGTERM, lambda *_: self.stop())
            signal.signal(signal.SIGINT, lambda *_: self.stop())
        except ValueError:      # fora da thread principal
            pass
        self._audit("supervisor_started", pid=os.getpid(), root=str(self.cfg.root))
        log.info("supervisor iniciado (política de adulteração: %s)", self.cfg.tamper_policy)
        try:
            while not self._stop:
                try:
                    self.tick()
                except Exception:  # noqa: BLE001 - nunca derrubar o supervisor
                    log.exception("erro no ciclo do supervisor")
                time.sleep(poll_s)
        finally:
            self._kill_agent()
            self._audit("supervisor_stopped")
            log.info("supervisor encerrado")
