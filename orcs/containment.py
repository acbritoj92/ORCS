"""Política de contenção de rede: quando uma conexão estranha justifica cortar a rede.

Princípio: um sinal fraco sozinho nunca isola; evidências DISTINTAS sobre o mesmo alvo se somam.
O alvo é um processo (pid) ou um IP remoto. Pontos por gravidade: 5 -> 100, 4 -> 60, 3 -> 30.

  balanced (padrão)  isola com >= 90 pontos: um achado crítico (5), ou gravidade 4 + 3,
                     ou três sinais de gravidade 3 de regras diferentes.
  max                isola com >= 60 pontos: qualquer achado de gravidade 4, ou dois de gravidade 3.
                     Também suspende processos de gravidade >= 4 (com --auto-respond).
  off                nunca decide nada.

Resposta (``response``):
  graduated (padrão)  1º bloqueia SÓ os IPs envolvidos (a máquina segue na rede); isola tudo quando
                      a evidência é forte (>= 150 pontos), não há IP para bloquear, o alvo já havia
                      sido bloqueado (o atacante insistiu ou trocou de IP) ou há muitos IPs distintos.
  isolate             sempre isola tudo (comportamento anterior).
  block               só bloqueia IPs; nunca isola tudo.

Isolar a rede é, ele mesmo, uma arma para quem quer derrubar o computador: basta provocar o gatilho.
Por isso: limite de isolamentos por hora (depois disso só alerta), prazo sempre, e a mesma evidência
nunca decide duas vezes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .netrules import NETWORK_RULES
from .rules import Finding

COUNTING_RULES = NETWORK_RULES | {"comando_ofuscado"}
POINTS = {5: 100, 4: 60, 3: 30}
ESCALATE_SCORE = 150
ESCALATE_WINDOW_S = 600.0
ESCALATE_MAX_IPS = 3
RESPONSES = ("graduated", "isolate", "block")
THRESHOLDS = {"balanced": 90, "max": 60}
MODES = ("off", "balanced", "max")


@dataclass
class Decision:
    action: str                    # "block" | "isolate" | "alert"
    reason: str
    score: int = 0
    suspend: list = field(default_factory=list)     # [(pid, nome)]
    remotes: tuple = ()
    blocked_by: str = ""                            # preenchido quando um limite impediu o corte

    @property
    def isolate(self) -> bool:
        return self.action == "isolate"


class Containment:
    def __init__(self, mode: str = "balanced", clock=time.time, window_s: float = 120.0,
                 max_per_hour: int = 3, response: str = "graduated"):
        if mode not in MODES:
            raise ValueError(f"modo inválido: {mode} (use {', '.join(MODES)})")
        if response not in RESPONSES:
            raise ValueError(f"resposta inválida: {response} (use {', '.join(RESPONSES)})")
        self.response = response
        self.blocked: dict[str, float] = {}         # ip -> quando foi bloqueado
        self.blocked_pids: dict[int, float] = {}
        self.mode, self.clock = mode, clock
        self.window_s, self.max_per_hour = window_s, max_per_hour
        self.evidence: list[tuple] = []     # (ts, rule, sev, pid, nome, remotes)
        self.isolations: list[float] = []

    def _prune(self, now: float):
        self.evidence = [e for e in self.evidence if now - e[0] <= self.window_s][-500:]
        self.isolations = [t for t in self.isolations if now - t < 3600]

    def record_block(self, ips, pids=()):
        now = self.clock()
        for ip in ips:
            self.blocked[ip] = now
        for pid in pids:
            self.blocked_pids[pid] = now

    def _escalates(self, score, remotes, pids, now) -> bool:
        self.blocked = {k: t for k, t in self.blocked.items() if now - t <= ESCALATE_WINDOW_S}
        self.blocked_pids = {k: t for k, t in self.blocked_pids.items() if now - t <= ESCALATE_WINDOW_S}
        return (score >= ESCALATE_SCORE or any(r in self.blocked for r in remotes)
                or any(p in self.blocked_pids for p in pids)
                or len(set(self.blocked) | set(remotes)) > ESCALATE_MAX_IPS)

    def record_isolation(self):
        self.isolations.append(self.clock())

    def observe(self, findings: list[Finding]) -> Decision | None:
        if self.mode == "off":
            return None
        now = self.clock()
        for f in findings:
            if f.rule in COUNTING_RULES and f.severity in POINTS:
                self.evidence.append((now, f.rule, f.severity, f.pid, f.process, tuple(f.remotes)))
        self._prune(now)

        groups: dict[tuple, list] = {}
        for e in self.evidence:
            groups.setdefault(("pid", e[3]), []).append(e)
            for r in e[5]:
                groups.setdefault(("ip", r), []).append(e)
        best, best_score = None, 0
        for key, items in groups.items():
            per_rule: dict[str, int] = {}
            for e in items:
                per_rule[e[1]] = max(per_rule.get(e[1], 0), POINTS[e[2]])
            score = sum(per_rule.values())
            if score > best_score:
                best, best_score = (key, items), score
        if best is None or best_score < THRESHOLDS[self.mode]:
            return None

        _key, items = best
        min_sev = 4 if self.mode == "max" else 5
        suspend = sorted({(e[3], e[4]) for e in items if e[2] >= min_sev and e[3] > 0})
        remotes = tuple(sorted({r for e in items for r in e[5]}))
        reason = "; ".join(sorted({f"{e[1]}({e[4]} pid {e[3]})" for e in items}))
        self.evidence = [e for e in self.evidence if e not in items]   # a mesma prova não decide 2x
        pids = {e[3] for e in items if e[3] > 0}
        if self.response == "isolate":
            action = "isolate"
        elif not remotes:
            action = "isolate" if self.response == "graduated" else "alert"
        elif self.response == "graduated" and self._escalates(best_score, remotes, pids, now):
            action = "isolate"
        else:
            action = "block"
        dec = Decision(action, reason, best_score, suspend, remotes)
        if action == "isolate" and len(self.isolations) >= self.max_per_hour:
            dec.action = "block" if remotes else "alert"
            dec.blocked_by = (f"limite de {self.max_per_hour} isolamentos por hora atingido: "
                              "não isola a rede toda (um atacante poderia estar provocando o corte)")
        return dec
