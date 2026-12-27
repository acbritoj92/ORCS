"""Notificações na área de trabalho para o que exige atenção agora (alerta crítico, rede cortada).

Segurança:
  - Nada passa por shell. Título e mensagem seguem como UM argumento cada (nada é interpolado em
    scripts): nomes de processo e linhas de comando vêm de quem pode ser o atacante.
  - Texto limpo: sem caracteres de controle nem marcadores de direção, tamanho limitado, sem "-" no
    começo (que seria lido como opção pelo programa de destino).
  - Limite de taxa: um aviso por chave a cada 30 s e no máximo 12 por hora; o excedente vira UM aviso
    de resumo. Um atacante que provoque alertas em série não consegue inundar a tela do dono.
  - Entrega em segundo plano (thread): um notificador lento nunca atrasa o ciclo do agente.

Quando o agente roda como serviço (root), a notificação é entregue ao usuário que está na sessão
gráfica (runuser / launchctl asuser). Se nenhum método existir, devolve False e só registra no log.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time

log = logging.getLogger("orcs")

_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩﻿]")
_USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
TITLE_MAX, TEXT_MAX = 60, 240


def clean(text, limit: int) -> str:
    t = _CONTROL.sub(" ", str(text if text is not None else ""))
    t = re.sub(r"\s+", " ", t).strip().lstrip("-").strip()
    return t if len(t) <= limit else t[: limit - 1] + "…"


class Notifier:
    def __init__(self, enabled: bool = True, runner=None, os_name: str | None = None, clock=time.time,
                 per_key_s: float = 30.0, max_per_hour: int = 12, sync: bool = False,
                 users_provider=None, is_root: bool | None = None):
        self.enabled, self.clock = enabled, clock
        self.per_key_s, self.max_per_hour, self.sync = per_key_s, max_per_hour, sync
        self.os = os_name or ("linux" if sys.platform.startswith("linux") else
                              "windows" if sys.platform == "win32" else
                              "macos" if sys.platform == "darwin" else "outro")
        self._runner = runner or self._run
        self._users = users_provider or self._graphical_users
        self._last: dict[str, float] = {}
        self._hour: list[float] = []
        self._suppressed = 0
        self._summary_at = -1e18
        self.sent = 0
        self.delivered = None        # resultado da última entrega síncrona (para o notify-test)
        self.is_root = (hasattr(os, "geteuid") and os.geteuid() == 0) if is_root is None else is_root
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- entrega
    @staticmethod
    def _run(cmd) -> bool:
        try:
            return subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _graphical_users() -> list[tuple[str, int]]:
        """Usuários com sessão gráfica (melhor esforço): (nome, uid)."""
        out = []
        try:
            import psutil
            import pwd
            seen = set()
            for u in psutil.users():
                if u.name in seen or not _USER.fullmatch(u.name):
                    continue
                seen.add(u.name)
                out.append((u.name, pwd.getpwnam(u.name).pw_uid))
        except Exception:  # noqa: BLE001
            pass
        return out

    def commands(self, title: str, text: str) -> list[list[str]]:
        """Comandos candidatos para entregar a notificação neste sistema (cada um é argv puro)."""
        if self.os == "linux":
            base = ["notify-send", "--urgency=critical", "--app-name=ORCS", "--", title, text]
            if self.is_root:
                cmds = []
                for name, uid in self._users():
                    bus = f"/run/user/{uid}/bus"
                    cmds.append(["runuser", "-u", name, "--", "env",
                                 f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}",
                                 f"XDG_RUNTIME_DIR=/run/user/{uid}", *base])
                return cmds
            return [base]
        if self.os == "macos":
            uid = None
            try:
                uid = os.stat("/dev/console").st_uid
            except OSError:
                pass
            osa = ["osascript", "-e", "on run argv", "-e",
                   "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run",
                   text, title]
            return [["launchctl", "asuser", str(uid), *osa]] if uid else [osa]
        if self.os == "windows":
            return [["msg", "*", "/TIME:60", f"{title}: {text}"]]
        return []

    def _deliver(self, title: str, text: str) -> bool:
        ok = False
        for cmd in self.commands(title, text):
            exe = cmd[0]
            if self._runner is self._run and not shutil.which(exe):
                continue
            if self._runner(cmd):
                ok = True
        if not ok:
            log.warning("NOTIFICAÇÃO (sem como exibir): %s — %s", title, text)
        return ok

    # ---------------------------------------------------------------- API
    def notify(self, title: str, message: str, key: str = "") -> bool:
        """Pede uma notificação. Devolve True se foi aceita para entrega (não se foi vista)."""
        if not self.enabled:
            return False
        title, text = clean(title, TITLE_MAX), clean(message, TEXT_MAX)
        if not title:
            return False
        now = self.clock()
        k = key or title
        with self._lock:
            if now - self._last.get(k, -1e18) < self.per_key_s:
                return False
            self._last[k] = now
            if len(self._last) > 500:                         # nunca cresce sem limite
                for old in sorted(self._last, key=self._last.get)[:250]:
                    del self._last[old]
            self._hour = [t for t in self._hour if now - t < 3600]
            if len(self._hour) >= self.max_per_hour:
                self._suppressed += 1
                if now - self._summary_at < 3600:
                    return False
                self._summary_at = now
                title, text = "ORCS: muitos alertas", \
                    "Há mais alertas do que posso mostrar aqui. Abra o painel para ver todos."
            else:
                self._hour.append(now)
            self.sent += 1
        if self.sync:
            self.delivered = self._deliver(title, text)
            return True
        threading.Thread(target=self._deliver, args=(title, text), daemon=True).start()
        return True
