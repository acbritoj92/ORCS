"""Política de contenção de rede: quando uma conexão estranha justifica cortar a rede.

Princípio: um sinal fraco sozinho nunca isola; evidências DISTINTAS sobre o mesmo alvo se somam.
O alvo é um processo (pid + ``create_time`` quando disponível) ou um IP remoto.
Pontos por gravidade: 5 -> 100, 4 -> 60, 3 -> 30.

  balanced (padrão)  decide com >= 90 pontos: um achado crítico (5), ou gravidade 4 + 3,
                     ou três sinais de gravidade 3 de regras diferentes sobre o MESMO processo.
  max                decide com >= 60 pontos: qualquer achado de gravidade 4, ou dois de gravidade 3.
  off                nunca decide nada.

Anti fogo amigo (a decisão de rede é graduada, a suspensão exige corroboração):
  - Um achado crítico isolado (ex.: ``socat`` proxy legítimo segurando um socket) bloqueia o IP
    envolvido na resposta graduada, mas NÃO suspende o processo. Suspensão automática só com
    corroboração sobre o mesmo processo: uma segunda regra distinta na janela, ou a mesma regra
    forte persistindo em ciclos de observação distintos. No ``balanced`` o processo suspenso precisa
    de gravidade 5 própria; no ``max``, gravidade 4 própria — sempre corroborada.
  - Agrupar por IP soma programas diferentes falando com o mesmo IP (CDN/proxy): esse grupo pode
    bloquear AQUELE IP (e só ele), mas nunca suspende quem só entrou pelo IP e nunca isola a rede
    inteira só pela soma entre processos distintos. Sem nenhum sinal grave (>= 4) no grupo, sinais
    fracos de processos diferentes nem bloqueiam o IP.
  - Listener suspeito sem IP remoto (``nc -l`` de teste) sozinho só alerta: não isola a rede
    inteira nem suspende. Persistindo em ciclos distintos, suspende o processo (ação proporcional),
    ainda sem isolar tudo. Isolar a partir de listener exige corroboração de outra regra.

Resposta (``response``):
  graduated (padrão)  1º bloqueia SÓ os IPs envolvidos (a máquina segue na rede); isola tudo quando
                      a evidência do MESMO processo é forte (>= 150 pontos), não há IP para bloquear
                      (exceto listener isolado, acima), o alvo já havia sido bloqueado (o atacante
                      insistiu ou trocou de IP) ou há muitos IPs distintos.
  isolate             sempre isola tudo (comportamento anterior), exceto listener isolado e grupo
                      só-por-IP continua podendo isolar por escolha explícita do dono — mas a
                      suspensão continua exigindo corroboração própria.
  block               só bloqueia IPs; nunca isola tudo.

Isolar a rede é, ele mesmo, uma arma para quem quer derrubar o computador: basta provocar o gatilho.
Por isso: limite de isolamentos por hora (depois disso só alerta/bloqueia IP), prazo sempre, e a
mesma evidência nunca decide duas vezes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .netrules import NETWORK_RULES
from .rules import Finding

COUNTING_RULES = NETWORK_RULES | {"comando_ofuscado", "ip_reputacao_ruim"}
# Feed de reputação (opt-in, dado de terceiro): soma pontos como sinal fraco
# (gravidade 3 = 30, abaixo de qualquer limiar sozinho), mas NUNCA conta como a
# "segunda regra distinta" que corrobora suspensão automática — feed envenenado
# não pode transformar bloqueio de IP em suspensão de processo.
NON_CORROBORATING_RULES = {"ip_reputacao_ruim"}
POINTS = {5: 100, 4: 60, 3: 30}
ESCALATE_SCORE = 150
ESCALATE_WINDOW_S = 600.0
ESCALATE_MAX_IPS = 3
RESPONSES = ("graduated", "isolate", "block")
THRESHOLDS = {"balanced": 90, "max": 60}
MODES = ("off", "balanced", "max")
LISTENER_RULE = "servico_oculto_escutando"


@dataclass
class Decision:
    action: str                    # "block" | "isolate" | "alert"
    reason: str
    score: int = 0
    suspend: list = field(default_factory=list)     # [(pid, nome)] — formato consumido pelo agente
    remotes: tuple = ()
    blocked_by: str = ""                            # preenchido quando um limite impediu o corte
    # [(pid, nome, create_time|None)]: identidade forte de quem pode ser suspenso, quando conhecida.
    suspend_identities: list = field(default_factory=list)

    @property
    def isolate(self) -> bool:
        return self.action == "isolate"


@dataclass
class _Ev:
    ts: float
    rule: str
    sev: int
    pid: int
    name: str
    remotes: tuple
    create_time: float | None
    cycle: int

    @property
    def identity(self) -> tuple | None:
        """(pid, create_time): PID reaproveitado por outro processo é outro alvo."""
        if self.pid <= 0:
            return None
        return (self.pid, self.create_time)


def _score(items) -> int:
    per_rule: dict[str, int] = {}
    for e in items:
        per_rule[e.rule] = max(per_rule.get(e.rule, 0), POINTS[e.sev])
    return sum(per_rule.values())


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
        self.evidence: list[_Ev] = []
        self.isolations: list[float] = []
        self._cycle = 0
        # Memória de corroboração por identidade: regra -> (último _Ev, {ciclos em que apareceu}).
        # Sobrevive ao consumo da evidência de uma decisão (ex.: sev5 bloqueou o IP no ciclo 1;
        # uma segunda regra no ciclo 2 ainda corrobora), mas vence junto com a janela.
        self._seen: dict[tuple, dict[str, tuple[_Ev, set]]] = {}

    # ------------------------------------------------------------------ memória
    def _prune(self, now: float):
        self.evidence = [e for e in self.evidence if now - e.ts <= self.window_s][-500:]
        self.isolations = [t for t in self.isolations if now - t < 3600]
        if len(self._seen) > 5000:      # nunca cresce sem limite
            oldest = sorted(self._seen, key=lambda i: max(v[0].ts for v in self._seen[i].values()))
            for ident in oldest[:len(self._seen) - 5000]:
                del self._seen[ident]
        for ident in list(self._seen):
            rules = {r: v for r, v in self._seen[ident].items() if now - v[0].ts <= self.window_s}
            if rules:
                self._seen[ident] = rules
            else:
                del self._seen[ident]

    def record_block(self, ips, pids=()):
        now = self.clock()
        for ip in ips:
            self.blocked[ip] = now
        for pid in pids:
            self.blocked_pids[pid] = now

    def record_isolation(self):
        self.isolations.append(self.clock())

    def _persists(self, remotes, pids, now) -> bool:
        """Insistência/pivô: alvo já bloqueado voltou, ou IPs demais em pouco tempo."""
        self.blocked = {k: t for k, t in self.blocked.items() if now - t <= ESCALATE_WINDOW_S}
        self.blocked_pids = {k: t for k, t in self.blocked_pids.items() if now - t <= ESCALATE_WINDOW_S}
        return (any(r in self.blocked for r in remotes)
                or any(p in self.blocked_pids for p in pids)
                or len(set(self.blocked) | set(remotes)) > ESCALATE_MAX_IPS)

    def _escalates(self, score, remotes, pids, now) -> bool:
        return score >= ESCALATE_SCORE or self._persists(remotes, pids, now)

    # ------------------------------------------------------------------ corroboração
    @property
    def _min_sev(self) -> int:
        return 4 if self.mode == "max" else 5

    def _own_items(self, identity) -> list[_Ev]:
        """Evidência própria da identidade: janela atual + memória de corroboração."""
        by_rule: dict[str, _Ev] = {}
        for e in self.evidence:
            if e.identity == identity:
                if e.rule not in by_rule or e.sev > by_rule[e.rule].sev:
                    by_rule[e.rule] = e
        for rule, (e, _cycles) in self._seen.get(identity, {}).items():
            if rule not in by_rule or e.sev > by_rule[rule].sev:
                by_rule[rule] = e
        return list(by_rule.values())

    def _corroborated(self, identity) -> bool:
        """Segunda regra distinta, ou regra forte repetida em ciclos distintos — sempre do
        MESMO processo. Entrar num grupo por IP não corrobora ninguém."""
        seen = self._seen.get(identity, {})
        if len([r for r in seen if r not in NON_CORROBORATING_RULES]) >= 2:
            return True
        return any(e.sev >= self._min_sev and len(cycles) >= 2 for e, cycles in seen.values())

    def _suspendable(self, identities) -> list[tuple]:
        """[(pid, nome, create_time)] só de quem tem evidência própria forte E corroborada."""
        out = []
        for ident in sorted({i for i in identities if i}, key=lambda i: (i[0], i[1] or 0.0)):
            own = self._own_items(ident)
            strong = [e for e in own if e.sev >= self._min_sev]
            if strong and self._corroborated(ident):
                out.append((ident[0], strong[0].name, ident[1]))
        return out

    # ------------------------------------------------------------------ decisão
    def observe(self, findings: list[Finding]) -> Decision | None:
        if self.mode == "off":
            return None
        now = self.clock()
        self._cycle += 1
        fresh_identities = set()
        for f in findings:
            if f.rule in COUNTING_RULES and f.severity in POINTS:
                ev = _Ev(now, f.rule, f.severity, f.pid, f.process, tuple(f.remotes),
                         getattr(f, "create_time", None), self._cycle)
                self.evidence.append(ev)
                if ev.identity:
                    fresh_identities.add(ev.identity)
                    rules = self._seen.setdefault(ev.identity, {})
                    prev = rules.get(ev.rule)
                    cycles = (prev[1] | {self._cycle}) if prev else {self._cycle}
                    # guarda o achado mais grave da regra; ciclos contam uma vez por ciclo
                    keep = ev if prev is None or ev.sev >= prev[0].sev else prev[0]
                    rules[ev.rule] = (keep, cycles)
        self._prune(now)
        threshold = THRESHOLDS[self.mode]

        # Candidatos: (score, preferência, tipo, itens, ip_do_grupo)
        candidates = []
        pid_groups: dict[tuple, list] = {}
        ip_groups: dict[str, list] = {}
        for e in self.evidence:
            if e.identity:
                pid_groups.setdefault(e.identity, []).append(e)
            for r in e.remotes:
                ip_groups.setdefault(r, []).append(e)
        for _ident, items in pid_groups.items():
            score = _score(items)
            if score >= threshold:
                candidates.append((score, 1, "pid", items, None))
        for ip, items in ip_groups.items():
            score = _score(items)
            # Sinais fracos de processos diferentes no mesmo IP (CDN/proxy) não decidem nada:
            # o grupo por IP exige ao menos um sinal grave próprio de alguém.
            if score >= threshold and any(e.sev >= 4 for e in items):
                candidates.append((score, 0, "ip", items, ip))
        # Corroboração que chegou depois de a evidência forte já ter decidido (e sido consumida):
        # ex. sev5 bloqueou o IP no ciclo 1 e uma 2ª regra do mesmo processo aparece no ciclo 2.
        for ident in fresh_identities:
            if any(c[2] == "pid" and c[3] and c[3][0].identity == ident for c in candidates):
                continue
            own = self._own_items(ident)
            if (own and any(e.sev >= self._min_sev for e in own)
                    and self._corroborated(ident) and _score(own) >= threshold):
                candidates.append((_score(own), 1, "pid", own, None))
        if not candidates:
            return None
        # Alvo mais preciso primeiro: grupo do processo vence grupo por IP (a soma entre
        # processos é só o caminho quando nenhum processo sozinho atinge o limiar, e nunca
        # rebaixa nem promove a ação que a evidência própria já justificava). Listener
        # isolado é o menos urgente: outra decisão pendente vem antes dele.
        def rank(c):
            listener = {e.rule for e in c[3]} == {LISTENER_RULE}
            return (not listener, c[2] == "pid", c[0])
        score, _pref, kind, items, group_ip = max(candidates, key=rank)

        listener_only = {e.rule for e in items} == {LISTENER_RULE}
        identities = {e.identity for e in items}
        suspend_identities = self._suspendable(identities)
        suspend = [(pid, name) for pid, name, _ct in suspend_identities]
        if kind == "ip":
            remotes = (group_ip,)          # só o IP do grupo: os outros IPs dos itens são de inocentes
        elif listener_only:
            remotes = ()                   # listener não tem IP remoto para bloquear
        else:
            remotes = tuple(sorted({r for e in items for r in e.remotes}))
        reason = "; ".join(sorted({f"{e.rule}({e.name} pid {e.pid})" for e in items}))
        if listener_only and not suspend:
            reason += " — listener isolado, sem corroboração: só alerta, sem isolar a rede"
        elif kind == "ip" and not suspend:
            reason += " — grupo por IP: bloqueia só esse IP, sem suspender processo sem corroboração própria"
        # A mesma prova não decide 2x. A memória de corroboração de quem NÃO foi suspenso fica
        # (uma 2ª regra/persistência ainda pode corroborar); a de quem foi suspenso é limpa para
        # não suspender de novo a cada ciclo pelo mesmo episódio.
        consumed = {id(e) for e in items}
        self.evidence = [e for e in self.evidence if id(e) not in consumed]
        for pid, _name, ct in suspend_identities:
            self._seen.pop((pid, ct), None)

        pids = {e.pid for e in items if e.pid > 0}
        if listener_only:
            action = "alert"               # proporcional: alerta (+ suspensão se corroborado/persistente)
        elif self.response == "isolate":
            action = "isolate"
        elif not remotes:
            action = "isolate" if self.response == "graduated" else "alert"
        elif kind == "ip":
            # Soma entre processos distintos nunca isola tudo sozinha; só insistência/pivô escala.
            action = "isolate" if (self.response == "graduated"
                                   and self._persists(remotes, pids, now)) else "block"
        elif self.response == "graduated" and self._escalates(score, remotes, pids, now):
            action = "isolate"
        else:
            action = "block"
        dec = Decision(action, reason, score, suspend, remotes,
                       suspend_identities=suspend_identities)
        if action == "isolate" and len(self.isolations) >= self.max_per_hour:
            dec.action = "block" if remotes else "alert"
            dec.blocked_by = (f"limite de {self.max_per_hour} isolamentos por hora atingido: "
                              "não isola a rede toda (um atacante poderia estar provocando o corte)")
        return dec
