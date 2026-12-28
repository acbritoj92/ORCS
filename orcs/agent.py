"""Loop principal do agente: coleta -> regras + IA -> alerta -> auto-update."""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

from . import collector, features, netrules, response, rules
from .containment import Containment
from .ipblock import IpBlocker
from .notifier import Notifier
from . import isolation
from .isolation import NetworkIsolator
from .ransom import RansomwareMonitor
from .detector import Detector
from .store import Store
from .updater import shadow_pending, try_update

log = logging.getLogger("orcs")

# Processos de sistema que nunca devem ser tratados como ameaça pelo modelo
# (a regra ainda pode alertar se o comportamento for claramente malicioso).
def rules_names() -> set:
    return {"possivel_shell_reverso", "porta_suspeita", "lolbin_com_rede", "exec_em_pasta_suspeita",
            "possivel_minerador"}


IGNORE_AI = {"system", "systemd", "init", "kernel_task", "idle"}

# Blindagem do loop: uma etapa quebrada (coleta, IA, contenção, updater...)
# não pode matar o monitoramento nem repetir uma tentativa cara a cada ciclo.
# Falha isolada tenta de novo no ciclo seguinte; falha repetida entra em
# backoff exponencial (com teto por etapa) e vira alerta visível.
STAGE_FAIL_ALERT_AFTER = 3      # falhas consecutivas até virar alerta
STAGE_BACKOFF_BASE_S = 5.0      # espera após a 2ª falha; dobra a cada falha

# Deduplicação de achados (_seen, P1.7 da revisão): a chave é a identidade
# (pid, create_time, regra, key_extra) — PID reaproveitado é outro processo e
# alerta de novo. Dois relógios por chave:
#   re-report à contenção a cada 15 min: achado persistente volta a alimentar a
#     contenção depois que bloqueio/isolamento expiram, sem spam a cada ciclo;
#   novo alerta gravado só a cada 1h: re-report de contenção NÃO duplica alerta
#     (nem notificação, nem suspensão automática) — decisão documentada aqui e
#     provada em tests/test_lote2_aprendizado.py.
# Anomalia da IA (sev 2, sem contenção) re-alerta a cada 1h.
SEEN_CONTAINMENT_COOLDOWN_S = 900.0
SEEN_ALERT_COOLDOWN_S = 3600.0
SEEN_IA_COOLDOWN_S = 3600.0
SEEN_ABSENT_GRACE_S = 60.0      # ausente do snapshot por >60s: poda a chave
SEEN_MAX_KEYS = 10000           # teto duro de memória do _seen
LEARN_MAX_PER_NAME = 20         # teto por nome de processo em cada learn_once
LEARN_EXCLUDE_SEVERITY = 4      # learn_once nunca aprende quem disparou sev>=4

# Cache de pontuação da IA (revisão 27/12, item 13): a floresta pontuava TODOS
# os processos a cada ciclo. Processo conhecido (pid+create_time) cuja parte
# "material" do vetor não mudou — conexões, IPs remotos, threads, pasta
# suspeita, porta suspeita, tamanho da cmdline, entropia do nome — reusa o
# score por até IA_RESCORE_S; processo novo ou materialmente alterado pontua
# na hora. O que pode atrasar até esse teto é só anomalia (sev 2) causada
# apenas por CPU/memória/idade, que são as features voláteis fora da chave;
# regras, beacon e contenção não usam este cache. Troca de modelo invalida.
IA_RESCORE_S = 30.0
IA_CACHE_MAX = 10000
_IA_MATERIAL_IDX = (2, 3, 4, 6, 7, 8, 9)   # índices em features.FEATURE_NAMES


def _is_allowed(proc, allow) -> bool:
    """Allowlist por identidade (orcs.identity: nome legado, path:/abs, sha256:).

    Import tardio de propósito: se identity.py não estiver presente, cai para o
    legado (nome minúsculo) em vez de derrubar o agente. Erro dentro de
    is_allowed também cai para o nome — allowlist quebrada não cega o ciclo,
    e o comportamento de reserva é o antigo, não "permitir tudo"."""
    if not allow:
        return False
    try:
        from .identity import is_allowed
        return bool(is_allowed(proc, allow))
    except Exception:  # noqa: BLE001 - reserva legada, ver docstring
        name = (getattr(proc, "name", "") or "").strip().lower()
        return bool(name) and name in {str(a).strip().lower() for a in allow}


class Agent:
    def __init__(self, store: Store | None = None, auto_respond: bool = False,
                 watch_dirs=None, auto_isolate: bool = False, isolator: NetworkIsolator | None = None,
                 isolate_timeout_s: int = 900, net_defense: str = "balanced",
                 isolate_allow=(), keep_remote_sessions: bool = True,
                 containment: Containment | None = None, scan_interval_s: float = 5.0,
                 net_response: str = "graduated", block_timeout_s: int = 3600,
                 blocker: IpBlocker | None = None, notifier: Notifier | None = None,
                 seen_cooldown_s: float = SEEN_CONTAINMENT_COOLDOWN_S,
                 alert_cooldown_s: float = SEEN_ALERT_COOLDOWN_S,
                 ia_cooldown_s: float = SEEN_IA_COOLDOWN_S,
                 ia_rescore_s: float = IA_RESCORE_S,
                 reputation=None, reputation_feed_url: str | None = None,
                 reputation_ttl_s: float | None = None,
                 clock=None):
        # clock monotônico injetável (teste do _seen); produção: time.monotonic.
        self._clock = clock or time.monotonic
        self.seen_cooldown_s = max(0.0, float(seen_cooldown_s))
        self.alert_cooldown_s = max(0.0, float(alert_cooldown_s))
        self.ia_cooldown_s = max(0.0, float(ia_cooldown_s))
        self.auto_respond = auto_respond
        self.auto_isolate = auto_isolate
        self.isolate_timeout_s = isolate_timeout_s
        self.isolate_allow = list(isolate_allow)
        self.keep_remote_sessions = keep_remote_sessions
        self.containment = containment or Containment(net_defense, response=net_response)
        self.block_timeout_s = block_timeout_s
        self.beacons = netrules.BeaconTracker(quantum_s=scan_interval_s)
        self.store = store or Store()
        self.isolator = isolator or NetworkIsolator(self.store.base)
        self.notifier = notifier or Notifier(enabled=False)
        self.blocker = blocker or IpBlocker(self.store.base)
        self.ransom = None
        if watch_dirs:
            self.ransom = RansomwareMonitor(watch_dirs, state_dir=self.store.base)
            self.ransom.deploy_canaries()
            self.ransom.baseline()
        # Feed de reputação: OPT-IN. Sem flag/ambiente, desligado e sem rede.
        if reputation is not None:
            self.reputation = reputation
        else:
            from . import reputation as _reputation
            self.reputation = _reputation.from_config(
                self.store.base, url=reputation_feed_url, ttl_s=reputation_ttl_s)
        self.det = Detector(self.store.base / "models")
        self.last_update = time.time()
        for ev in self.det.drain_events():     # modelo adulterado/forjado/sumido = alerta crítico
            self.store.add_alert("integridade", "modelo_adulterado", 5, 0, "orcs", ev, 0.0, [])
            log.critical("INTEGRIDADE: %s", ev)
        self._last_prune = 0.0
        # (pid, create_time, regra, key_extra) -> (último report à contenção,
        # último alerta gravado), tempos monotônicos. Expira: ver constantes acima.
        self._seen: dict[tuple, tuple[float, float]] = {}
        self._stage_failures: dict[str, int] = {}    # etapa -> falhas consecutivas
        self._stage_next_try: dict[str, float] = {}  # etapa -> monotonic da próxima tentativa
        self._stage_backoff_base_s = STAGE_BACKOFF_BASE_S
        # Métricas de duração por etapa (status/doctor leem via heartbeat):
        # etapa -> {"last","total","max","n","fail"} em segundos.
        self._perf: dict[str, dict] = {}
        self._last_slow_warn = 0.0
        # (pid, create_time) -> (chave material, score, instante, versão do modelo)
        self.ia_rescore_s = max(0.0, float(ia_rescore_s))
        self._ia_cache: dict[tuple, tuple] = {}
        self._ia_cache_hits = 0
        self._ia_cache_misses = 0

    # ---------------------------------------------------------------- etapas blindadas
    def _stage_due(self, name: str) -> bool:
        return time.monotonic() >= self._stage_next_try.get(name, 0.0)

    # ---------------------------------------------------------------- métricas do ciclo
    def _record_perf(self, name: str, seconds: float, ok: bool = True):
        """Acumula a duração de uma etapa. É o que responde 'quanto custa o
        ciclo nesta máquina' (revisão 27/12, item 13) em status/doctor."""
        p = self._perf.setdefault(name, {"last": 0.0, "total": 0.0, "max": 0.0,
                                         "n": 0, "fail": 0})
        p["last"] = seconds
        p["total"] += seconds
        p["max"] = max(p["max"], seconds)
        p["n"] += 1
        if not ok:
            p["fail"] += 1

    def cycle_metrics(self) -> dict:
        """Duração por etapa do ciclo, serializável (heartbeat/status/doctor).

        ``stages``: última/média/máxima em ms, execuções e falhas por etapa.
        Mais os contadores do cache da IA e, se houver monitor, os números da
        varredura de ransomware. Compacto de propósito: vai no heartbeat, que
        o painel lê com teto de tamanho."""
        stages = {}
        for name, p in sorted(self._perf.items(),
                              key=lambda kv: kv[1]["last"], reverse=True)[:14]:
            stages[name] = {"last_ms": round(p["last"] * 1000, 1),
                            "avg_ms": round(p["total"] / p["n"] * 1000, 1) if p["n"] else 0.0,
                            "max_ms": round(p["max"] * 1000, 1),
                            "n": p["n"], "fail": p["fail"]}
        out = {"stages": stages,
               "ia_cache_hits": self._ia_cache_hits,
               "ia_cache_misses": self._ia_cache_misses}
        if self.ransom is not None and hasattr(self.ransom, "perf_stats"):
            out["ransom"] = self.ransom.perf_stats()
        return out

    def _run_stage(self, name: str, fn, default=None, backoff_cap_s: float = 300.0):
        """Roda uma etapa do ciclo sem deixar a exceção dela matar o agente.

        Só captura Exception: KeyboardInterrupt/SystemExit (Ctrl+C, parada do
        serviço) propagam sempre. Em backoff, nem tenta e devolve `default`
        (e não conta nas métricas: etapa pulada não custou nada)."""
        if not self._stage_due(name):
            return default
        t0 = time.perf_counter()
        try:
            result = fn()
        except Exception as e:  # noqa: BLE001 - etapa quebrada não derruba o monitoramento
            self._record_perf(name, time.perf_counter() - t0, ok=False)
            self._register_stage_failure(name, e, backoff_cap_s)
            return default
        self._record_perf(name, time.perf_counter() - t0)
        self._register_stage_success(name)
        return result

    def _register_stage_failure(self, name: str, exc: Exception,
                                backoff_cap_s: float = 300.0, detail: str = ""):
        failures = self._stage_failures.get(name, 0) + 1
        self._stage_failures[name] = failures
        # 1ª falha: tenta no próximo ciclo (pode ser transitória). Da 2ª em
        # diante, espera dobrando até o teto da etapa.
        delay = 0.0 if failures < 2 else min(
            backoff_cap_s, self._stage_backoff_base_s * 2 ** (failures - 2))
        self._stage_next_try[name] = time.monotonic() + delay
        log.error("etapa %s falhou (%d consecutiva(s))%s: %r; próxima tentativa em %.0fs",
                  name, failures, f" [{detail}]" if detail else "", exc, delay,
                  exc_info=(type(exc), exc, exc.__traceback__))
        if failures == STAGE_FAIL_ALERT_AFTER or failures % 20 == 0:
            self._alert_stage_failure(name, failures, exc)

    def _register_stage_success(self, name: str):
        failures = self._stage_failures.pop(name, 0)
        self._stage_next_try.pop(name, None)
        if failures:
            log.info("etapa %s recuperou após %d falha(s) consecutiva(s)", name, failures)
            if failures >= STAGE_FAIL_ALERT_AFTER:
                try:
                    self.store.add_alert(
                        "agente", "etapa_recuperada", 2, 0, "orcs",
                        f"Etapa '{name}' voltou a funcionar após {failures} falhas seguidas.",
                        0.0, [])
                except Exception:  # noqa: BLE001 - avisar da recuperação nunca derruba o ciclo
                    log.exception("falha ao registrar recuperação da etapa %s", name)

    def _alert_stage_failure(self, name: str, failures: int, exc: Exception):
        """Falha repetida vira alerta (banco/auditoria + notificação), não morte
        silenciosa. Cada canal é tentado separado: um quebrado não cala o outro."""
        detail = (f"Etapa '{name}' do agente falhou {failures} vezes seguidas: {exc!r}. "
                  "O monitoramento continua nas outras etapas; nova tentativa com backoff.")
        try:
            self.store.add_alert("agente", "etapa_falhando", 4, 0, "orcs", detail, 0.0, [])
        except Exception:  # noqa: BLE001
            log.exception("falha ao gravar alerta da etapa %s", name)
        if name != "notificacao":   # a própria notificação quebrada não se auto-notifica
            self._notify("ORCS: etapa do agente falhando", detail, key=f"etapa:{name}")

    def _notify(self, title: str, message: str, key: str = ""):
        return self._run_stage("notificacao",
                               lambda: self.notifier.notify(title, message, key=key),
                               default=False, backoff_cap_s=300.0)

    def beat(self, interval: float | None = None):
        """Sinal de vida. O supervisor olha o mtime; o painel lê o conteúdo (pid, ciclo, hora).
        Sem supervisor, o arquivo fica em <home>/heartbeat. Quem chama no loop
        blinda a etapa: heartbeat quebrado repetido precisa virar alerta, não
        silêncio (o supervisor mataria o agente achando que ele morreu)."""
        hb = os.environ.get("ORCS_HEARTBEAT") or str(self.store.base / "heartbeat")
        tmp = hb + ".tmp"
        # perf = métricas do ciclo anterior (coleta/ia/regras/...): é assim que
        # status/doctor enxergam o custo sem falar com o processo do agente.
        Path(tmp).write_text(json.dumps({"pid": os.getpid(), "interval": interval,
                                         "ts": time.time(), "perf": self.cycle_metrics()}))
        os.replace(tmp, hb)

    def learn_once(self, max_per_name: int = LEARN_MAX_PER_NAME) -> int:
        """Registra o comportamento atual como 'normal'. Rode em máquina limpa.

        Higiene (P1.8): processo que dispararia regra/netrule sev>=4 NUNCA entra
        no baseline — aprender na presença de um shell reverso/minerador não pode
        ensinar que ele é normal. Processo na allowlist também fica fora:
        "ignorado a pedido do dono" não é sinônimo de comportamento normal (e ele
        já está isento de regras/IA, não precisa estar no baseline). Teto por
        nome por chamada para um programa com 200 processos não dominar o
        baseline. Devolve a contagem REAL inserida, não o tamanho do snapshot.
        (Beacon não é avaliado aqui: é estado de vários ciclos, não deste foto.)"""
        if int(max_per_name) <= 0:
            raise ValueError("max_per_name precisa ser positivo")
        procs = collector.snapshot_processes()
        allow = self.store.allowed()
        per_name: dict[str, int] = {}
        rows = []
        for p in procs:
            name = (p.name or "").lower()
            if per_name.get(name, 0) >= int(max_per_name):
                continue
            if _is_allowed(p, allow):
                continue
            try:
                findings = self._findings_for(p)
            except Exception:  # noqa: BLE001 - não inspecionável não vira "normal"
                log.exception("learn_once: não consegui avaliar %s (pid %s); fora do baseline",
                              p.name, p.pid)
                continue
            if any(f.severity >= LEARN_EXCLUDE_SEVERITY or f.rule == "ip_reputacao_ruim"
                   for f in findings):
                continue
            rows.append((p.name, features.vectorize(p)))
            per_name[name] = per_name.get(name, 0) + 1
        # Um commit só para o ciclo inteiro de aprendizado (antes: um fsync
        # por processo). Contagem devolvida é a realmente inserida.
        return self.store.add_baseline_many(rows)

    # ---------------------------------------------------------------- _seen com expiração
    @staticmethod
    def _seen_key(pid, create_time, rule, key_extra=()) -> tuple:
        extra = tuple(sorted(str(x) for x in (key_extra or ())))
        return (pid, create_time, rule, extra)

    def _prune_seen(self, live_identities=None, now: float | None = None):
        """Poda o _seen: por idade (além do maior cooldown a chave não segura
        mais nada) e por processo ausente do snapshot há mais que a graça de
        60s (ausência de um ciclo pode ser falha transitória de coleta; processo
        morto de verdade sai e, se o PID for reaproveitado, o create_time novo
        já é outra chave). Teto duro de chaves por cima de tudo."""
        now = self._clock() if now is None else now
        max_age = max(self.seen_cooldown_s, self.alert_cooldown_s, self.ia_cooldown_s)
        for key, (reported, _alerted) in list(self._seen.items()):
            absent = live_identities is not None and (key[0], key[1]) not in live_identities
            if now - reported > max_age or (absent and now - reported > SEEN_ABSENT_GRACE_S):
                del self._seen[key]
        if len(self._seen) > SEEN_MAX_KEYS:
            oldest = sorted(self._seen, key=lambda k: self._seen[k][0])
            for key in oldest[:len(self._seen) - SEEN_MAX_KEYS]:
                del self._seen[key]

    def _score_procs(self, procs):
        """Pontua os processos com a IA, reusando score de quem não mudou
        materialmente (ver IA_RESCORE_S). Devolve (scores, anomalies) na
        ordem de ``procs``. Sem modelo, chama det.score como sempre (devolve
        zeros) para a etapa continuar existindo nas métricas/falhas."""
        X = features.matrix(procs)
        if not self.det.model:
            self._ia_cache.clear()
            return self.det.score(X), [False] * len(procs)
        now = self._clock()
        version = self.det.version
        scores: list[float] = [0.0] * len(procs)
        need: list[int] = []
        live = set()
        for i, p in enumerate(procs):
            create_time = getattr(p, "create_time", None)
            if create_time is None:
                need.append(i)      # sem identidade forte, não cacheia
                continue
            key = (p.pid, create_time)
            live.add(key)
            material = tuple(round(float(X[i][j]), 4) for j in _IA_MATERIAL_IDX)
            hit = self._ia_cache.get(key)
            if (hit is not None and hit[0] == material and hit[3] == version
                    and now - hit[2] < self.ia_rescore_s):
                scores[i] = hit[1]
                self._ia_cache_hits += 1
            else:
                need.append(i)
                self._ia_cache_misses += 1
        if need:
            fresh = self.det.score(X[need])
            for i, s in zip(need, fresh):
                scores[i] = float(s)
                create_time = getattr(procs[i], "create_time", None)
                if create_time is not None:
                    material = tuple(round(float(X[i][j]), 4) for j in _IA_MATERIAL_IDX)
                    self._ia_cache[(procs[i].pid, create_time)] = (
                        material, float(s), now, version)
        # Cache só de quem está vivo neste snapshot, com teto duro.
        for key in list(self._ia_cache):
            if key not in live:
                del self._ia_cache[key]
        if len(self._ia_cache) > IA_CACHE_MAX:
            self._ia_cache.clear()
        anomalies = [s < self.det.threshold for s in scores]
        return scores, anomalies

    def scan_once(self) -> list[dict]:
        """Um ciclo de detecção, etapa por etapa: coleta, IA, regras, beacon e
        contenção falham isoladas — o que uma etapa quebrada perde, as outras
        ainda entregam neste ciclo."""
        collected = self._run_stage(
            "coleta", lambda: (collector.snapshot_processes(), self.store.allowed()),
            default=None, backoff_cap_s=120.0)
        if collected is None:
            return []
        procs, allow = collected
        self._prune_seen({(p.pid, getattr(p, "create_time", None)) for p in procs})

        scored = self._run_stage("ia", lambda: self._score_procs(procs),
                                 default=None, backoff_cap_s=300.0)
        if scored is None:      # IA quebrada: regras/beacon/contenção seguem sem ela
            scores, anomalies = [0.0] * len(procs), [False] * len(procs)
        else:
            scores, anomalies = scored
        alerts = []
        new_findings: list = []
        net_by_pid: dict = {}

        do_rules = self._stage_due("regras")
        do_ia_alert = self._stage_due("alerta_ia")
        rule_errors: list[Exception] = []
        ia_errors: list[Exception] = []
        ia_attempted = False
        t_regras = time.perf_counter()
        for p, s, anom in zip(procs, scores, anomalies):
            if _is_allowed(p, allow):
                continue
            net_by_pid[p.pid] = p
            feats = None
            if do_rules:
                try:
                    feats = features.vectorize(p)
                    for f in self._findings_for(p):
                        if self._record(f, p, s, feats, alerts):
                            new_findings.append(f)
                except Exception as e:  # noqa: BLE001 - um processo estranho não cega os outros
                    rule_errors.append(e)
            if anom and p.name.lower() not in IGNORE_AI and do_ia_alert:
                key = self._seen_key(p.pid, getattr(p, "create_time", None), "ia")
                entry = self._seen.get(key)
                now = self._clock()
                if entry is None or now - entry[1] >= self.ia_cooldown_s:
                    ia_attempted = True
                    try:
                        self.store.add_alert("ia", "anomalia_comportamental", 2, p.pid,
                                             p.name, f"score={s:.3f}", float(s),
                                             feats if feats is not None else features.vectorize(p))
                    except Exception as e:  # noqa: BLE001
                        ia_errors.append(e)   # sem marcar _seen: tenta de novo no próximo ciclo
                    else:
                        self._seen[key] = (now, now)
                        alerts.append({"fonte": "ia", "regra": "anomalia_comportamental",
                                       "sev": 2, "pid": p.pid, "processo": p.name,
                                       "detalhe": f"score={s:.3f}"})
        if do_rules:
            self._record_perf("regras", time.perf_counter() - t_regras,
                              ok=not rule_errors)
            if rule_errors:
                self._register_stage_failure("regras", rule_errors[0], backoff_cap_s=60.0,
                                             detail=f"{len(rule_errors)} processo(s) neste ciclo")
            else:
                self._register_stage_success("regras")
        if ia_attempted:
            if ia_errors:
                self._register_stage_failure("alerta_ia", ia_errors[0], backoff_cap_s=60.0)
            else:
                self._register_stage_success("alerta_ia")

        if self._stage_due("beacon"):
            t_beacon = time.perf_counter()
            beacon_errors: list[Exception] = []
            try:
                beacon_found = self.beacons.update(procs)
            except Exception as e:  # noqa: BLE001
                beacon_found, beacon_errors = [], [e]
            for f in beacon_found:
                p = net_by_pid.get(f.pid)
                if p is None or _is_allowed(p, allow):
                    continue
                try:
                    if self._record(f, p, 0.0, features.vectorize(p), alerts,
                                    key_extra=f.remotes):
                        new_findings.append(f)
                except Exception as e:  # noqa: BLE001
                    beacon_errors.append(e)
            self._record_perf("beacon", time.perf_counter() - t_beacon,
                              ok=not beacon_errors)
            if beacon_errors:
                self._register_stage_failure("beacon", beacon_errors[0], backoff_cap_s=120.0)
            else:
                self._register_stage_success("beacon")
        if new_findings:
            self._run_stage("contencao", lambda: self._contain(new_findings),
                            backoff_cap_s=120.0)
        else:
            # Sem achados a contenção ainda roda (poda a janela de evidências),
            # mas sucesso vazio não zera o contador: decisão é esparsa e uma
            # contenção quebrada precisa acumular falhas até virar alerta.
            t_cont = time.perf_counter()
            try:
                self._contain(new_findings)
            except Exception as e:  # noqa: BLE001
                self._record_perf("contencao", time.perf_counter() - t_cont, ok=False)
                self._register_stage_failure("contencao", e, backoff_cap_s=120.0)
            else:
                self._record_perf("contencao", time.perf_counter() - t_cont)
        return alerts

    # ---------------------------------------------------------------- achados e contenção
    def _findings_for(self, p) -> list:
        found = rules.evaluate(p) + netrules.evaluate(p)
        if self.reputation.enabled:
            found += self.reputation.findings_for(p)
        for f in found:
            if not f.remotes and f.rule in netrules.NETWORK_RULES:
                f.remotes = netrules._remotes(p)
        return found

    def _record(self, f, p, score, feats, alerts, key_extra=()) -> bool:
        """Registra um achado. Devolve True quando ele deve alimentar a contenção
        NESTE ciclo: primeira vez, ou re-report após ``seen_cooldown_s`` (15 min)
        de achado persistente — é isso que re-dispara a contenção depois que um
        bloqueio/isolamento expira. Dentro do cooldown devolve False (sem spam
        a cada ciclo de 5s).

        Alerta gravado/notificação/suspensão automática têm cooldown MAIOR
        (``alert_cooldown_s``, 1h): o re-report de 15 min alimenta a contenção
        sem duplicar alerta no banco. A chave inclui create_time: PID
        reaproveitado por outro processo alerta como novo, na hora."""
        create_time = getattr(p, "create_time", None)
        if create_time is None:
            create_time = getattr(f, "create_time", None)
        key = self._seen_key(f.pid, create_time, f.rule, key_extra)
        now = self._clock()
        entry = self._seen.get(key)
        if entry is not None and now - entry[0] < self.seen_cooldown_s:
            return False
        alert_due = entry is None or now - entry[1] >= self.alert_cooldown_s
        source = "reputacao" if f.rule == "ip_reputacao_ruim" else \
            ("rede" if f.rule in netrules.NETWORK_RULES and f.rule not in rules_names() else "regra")
        if alert_due:
            # _seen só depois de gravar: se o banco falhar, o achado volta no próximo ciclo.
            self.store.add_alert(source, f.rule, f.severity, f.pid, f.process, f.detail,
                                 float(score), feats)
        self._seen[key] = (now, now if alert_due else entry[1])
        if not alert_due:
            return True     # só contenção: sem alerta/notificação/suspensão duplicados
        if self.auto_respond and response.should_auto_suspend(f.severity):
            # Suspender quebrado não pode perder o alerta nem a contenção do achado.
            def _suspend():
                r = response.suspend(f.pid, expected_name=p.name)
                self.store.log_action("suspend(auto)", f.pid, p.name, r.ok, r.message)
                log.warning("RESPOSTA AUTOMÁTICA: %s", r.message)
            self._run_stage("resposta", _suspend, backoff_cap_s=60.0)
        alerts.append({"fonte": source, "regra": f.rule, "sev": f.severity, "pid": f.pid,
                       "processo": f.process, "detalhe": f.detail})
        if f.severity >= 5:
            self._notify("ORCS: alerta crítico", f"{f.process}: {f.detail}", key=f.rule)
        return True

    def _isolation_allow(self, offender_remotes) -> list:
        allow = list(self.isolate_allow)
        if self.keep_remote_sessions:
            try:
                sessions = isolation.detect_remote_sessions()
            except Exception as e:  # noqa: BLE001 - sem a lista, isola sem poupar sessões: tem que aparecer
                self._register_stage_failure("sessoes_remotas", e, backoff_cap_s=120.0)
                sessions = []
            else:
                self._register_stage_success("sessoes_remotas")
            allow += [ip for ip in sessions if ip not in set(offender_remotes)]
        return allow

    def _contain(self, findings) -> None:
        dec = self.containment.observe(findings)
        if dec is None:
            return
        log.warning("REDE: evidência suficiente (pontos=%s, ação=%s): %s", dec.score, dec.action, dec.reason)
        if self.auto_respond:
            for pid, name in dec.suspend:
                def _suspend(pid=pid, name=name):
                    r = response.suspend(pid, expected_name=name)
                    self.store.log_action("suspend(rede)", pid, name, r.ok, r.message)
                    log.warning("REDE: %s", r.message)
                self._run_stage("resposta", _suspend, backoff_cap_s=60.0)
        action = dec.action
        if dec.blocked_by:
            self.store.add_alert("contencao", "isolamento_bloqueado_por_limite", 4, 0, "orcs",
                                 f"{dec.blocked_by}. Evidência: {dec.reason}", 0.0, [])
        if not self.auto_isolate:
            what = ("bloquear " + ", ".join(dec.remotes)) if action == "block" else "isolar a rede"
            self.store.add_alert("contencao", "isolamento_recomendado", 4, 0, "orcs",
                                 f"Recomendado {what}. Evidência: {dec.reason}", 0.0, [])
            return
        if action == "block":
            # block() levantando exceção conta como bloqueio falho: cai no mesmo
            # plano seguinte (isolar/alertar), não derruba a contenção.
            r = self._run_stage(
                "bloqueio_ip",
                lambda: self.blocker.block(dec.remotes, timeout_s=self.block_timeout_s,
                                           reason=dec.reason[:200], protect=self.isolate_allow),
                default=None, backoff_cap_s=120.0)
            if r is not None:
                self.store.log_action("block(rede)", 0, ",".join(dec.remotes)[:120], r.ok, r.message)
                log.warning("REDE: %s", r.message)
                if r.ok:
                    self._notify("ORCS: conexão suspeita bloqueada",
                                 f"{r.message}. Motivo: {dec.reason}", key="block")
                    self.containment.record_block(r.blocked, {pid for pid, _ in dec.suspend})
                    if r.refused:
                        log.warning("REDE: não bloqueados: %s", r.refused)
                    return
                block_msg = r.message
            else:
                block_msg = "bloqueio não executado: exceção ou backoff (detalhe no log/alerta de etapa)"
            # não foi possível bloquear (IP protegido, falha do firewall...): sem alvo seguro,
            # o plano seguinte é isolar, se a política permitir.
            action = "isolate" if self.containment.response == "graduated" and not dec.blocked_by else "alert"
            if action == "alert":
                self.store.add_alert("contencao", "bloqueio_falhou", 5, 0, "orcs",
                                     f"Não foi possível bloquear {', '.join(dec.remotes)}: {block_msg}", 0.0, [])
        if action == "isolate":
            if self.isolator.is_active():
                return
            r = self._run_stage(
                "isolamento",
                lambda: self.isolator.isolate(allow=self._isolation_allow(dec.remotes),
                                              timeout_s=self.isolate_timeout_s,
                                              reason="rede: " + dec.reason[:200]),
                default=None, backoff_cap_s=120.0)
            if r is None:
                self.store.add_alert("contencao", "isolamento_falhou", 5, 0, "orcs",
                                     "Não foi possível isolar a rede: exceção ou backoff ao isolar "
                                     "(detalhe no log/alerta de etapa)", 0.0, [])
                return
            self.store.log_action("isolate(rede)", 0, "rede", r.ok, r.message)
            if r.ok:
                self.containment.record_isolation()
                self._notify("ORCS: rede isolada",
                             f"O computador foi isolado da rede. Motivo: {dec.reason}", key="isolate")
            else:
                self.store.add_alert("contencao", "isolamento_falhou", 5, 0, "orcs",
                                     f"Não foi possível isolar a rede: {r.message}", 0.0, [])
            log.warning("REDE: %s", r.message)
        elif action == "alert" and not dec.blocked_by:
            self.store.add_alert("contencao", "sem_alvo_para_bloquear", 4, 0, "orcs",
                                 f"Evidência sem IP para bloquear. {dec.reason}", 0.0, [])

    def ransom_poll_once(self) -> dict | None:
        """Uma checagem do monitor de ransomware, com a resposta configurada.
        O poll (scan de arquivos, caro) é etapa blindada com backoff; suspender
        um suspeito quebrado não impede os outros nem o isolamento."""
        if not self.ransom:
            return None
        inc = self._run_stage("ransomware", self.ransom.poll, default=None,
                              backoff_cap_s=300.0)
        if inc is None:
            return None
        self.store.add_alert("ransomware", "ransomware", inc.severity, 0, "ransomware",
                             inc.summary(), float(inc.score), [])
        out = {"severidade": inc.severity, "score": inc.score, "motivos": inc.reasons,
               "suspeitos": inc.suspects, "acoes": []}
        if inc.severity >= 5:
            self._notify("ORCS: possível ransomware", inc.summary(), key="ransomware")
            if self.auto_respond:
                for sp in inc.suspects:
                    if not sp.get("dominant"):
                        continue  # ambíguo: editor/sync/backup não são suspensos por proximidade
                    def _suspend(sp=sp):
                        r = response.suspend(sp["pid"], expected_name=sp["name"],
                                             expected_create_time=sp.get("create_time"))
                        self.store.log_action("suspend(ransomware)", sp["pid"], sp["name"],
                                              r.ok, r.message)
                        log.warning("RANSOMWARE: %s", r.message)
                        return r.message
                    msg = self._run_stage("resposta", _suspend, default=None,
                                          backoff_cap_s=60.0)
                    if msg:
                        out["acoes"].append(msg)
            if self.auto_isolate:
                def _isolate():
                    if self.isolator.is_active():
                        return None
                    r = self.isolator.isolate(timeout_s=self.isolate_timeout_s,
                                              reason="ransomware: " + inc.summary())
                    self.store.log_action("isolate(ransomware)", 0, "rede", r.ok, r.message)
                    log.warning("RANSOMWARE: %s", r.message)
                    return r.message
                msg = self._run_stage("isolamento", _isolate, default=None,
                                      backoff_cap_s=120.0)
                if msg:
                    out["acoes"].append(msg)
        return out

    def maybe_update(self, min_alerts: int = 1, min_interval_s: float = 3600):
        """Tenta atualizar o modelo após atividade suspeita, com validação.

        O relógio avança ANTES do treino: se try_update levantar exceção, a
        tentativa cara não se repete a cada ciclo — só no próximo intervalo.
        Sem alertas novos o relógio não avança (a contagem é barata e o update
        sai assim que houver alerta); se a própria contagem falhar repetido,
        o backoff da etapa segura as tentativas. Exceção: candidato em
        quarentena (shadow) dispensa alerta novo — senão ele nunca ativaria
        numa máquina quieta; try_update em quarentena não vencida é barato."""
        if time.time() - self.last_update < min_interval_s:
            return None
        if not self._stage_due("updater"):
            return None
        try:
            recent = self.store.count_alerts_since_update(self.last_update)
            in_shadow = shadow_pending(self.store) is not None
        except Exception as e:  # noqa: BLE001
            self._register_stage_failure("updater", e, backoff_cap_s=900.0)
            return None
        if recent < min_alerts and not in_shadow:
            return None
        self.last_update = time.time()
        try:
            res = try_update(self.store, self.det)
        except Exception as e:  # noqa: BLE001 - treino quebrado não derruba o agente
            self._register_stage_failure("updater", e, backoff_cap_s=900.0)
            return None
        self._register_stage_success("updater")
        log.info("auto-update: %s", res.reason)
        return res

    def housekeeping(self):
        """Tarefas de cada ciclo: devolver o que tem prazo (bloqueios, isolamento), limitar o banco
        (uma vez por dia) e atualizar o modelo. Cada uma é etapa blindada: expirar
        bloqueio quebrado não pode impedir restaurar o isolamento nem o update."""
        if time.time() - self._last_prune >= 86400:
            self._last_prune = time.time()   # avança antes: prune falho não repete a cada ciclo
            self._run_stage("prune", self.store.prune, backoff_cap_s=86400.0)
        expired = self._run_stage("expirar_bloqueios", self.blocker.expire, default=[],
                                  backoff_cap_s=60.0) or []
        for ip in expired:
            log.warning("bloqueio de %s expirou", ip)
        if self._run_stage("restaurar_isolamento", self.isolator.restore_if_expired,
                           default=False, backoff_cap_s=60.0):
            log.warning("isolamento de rede expirou: rede restaurada")
        if self.reputation.enabled:
            self._run_stage("feed_reputacao", self.reputation.refresh,
                            default=False, backoff_cap_s=3600.0)
        self.maybe_update()   # já blindado por dentro (relógio + backoff próprios)

    def run(self, interval: float = 5.0, learn_minutes: float = 0.0):
        """Loop principal. Cada etapa do ciclo é blindada (as internas de
        scan_once/housekeeping e, por defesa em profundidade, as chamadas daqui):
        exceção num ciclo vira log/contador/backoff/alerta, nunca o fim do
        monitoramento. KeyboardInterrupt/SystemExit propagam — parar o agente
        continua sendo decisão de quem o parou."""
        self._run_stage("heartbeat", lambda: self.beat(interval), backoff_cap_s=60.0)
        log.info("ORCS iniciado (modelo v%s)", self.det.version)
        if learn_minutes > 0:
            end = time.time() + learn_minutes * 60
            while time.time() < end:
                self._run_stage("aprendizado", self.learn_once, backoff_cap_s=120.0)
                time.sleep(interval)
            r = self._run_stage("treino_inicial", lambda: try_update(self.store, self.det),
                                default=None, backoff_cap_s=900.0)
            if r is not None:
                log.info("treino inicial: %s", r.reason)
        while True:
            self._run_stage("heartbeat", lambda: self.beat(interval), backoff_cap_s=60.0)
            alerts = self._run_stage("ciclo_scan", self.scan_once, default=[],
                                     backoff_cap_s=120.0) or []
            for a in alerts:
                log.warning("ALERTA [%s] sev=%s %s (pid %s): %s",
                            a["fonte"], a["sev"], a["processo"], a["pid"], a["detalhe"])
            inc = self._run_stage("ciclo_ransomware", self.ransom_poll_once, default=None,
                                  backoff_cap_s=300.0)
            if inc:
                log.warning("RANSOMWARE sev=%s score=%s: %s | suspeitos=%s",
                            inc["severidade"], inc["score"], "; ".join(inc["motivos"]),
                            [(s["name"], s["pid"]) for s in inc["suspeitos"]])
            self._run_stage("ciclo_housekeeping", self.housekeeping, backoff_cap_s=60.0)
            # Ciclo mais lento que o intervalo = monitoramento atrasando em
            # relação ao prometido. Avisa no log (no máximo a cada 5 min) com
            # a etapa mais cara; o doctor mostra o mesmo a partir do heartbeat.
            # O sono continua sendo `interval` inteiro: encurtá-lo para
            # "compensar" só aumentaria a carga de uma máquina já lenta.
            scan_s = self._perf.get("ciclo_scan", {}).get("last", 0.0)
            if scan_s > interval and time.monotonic() - self._last_slow_warn > 300:
                self._last_slow_warn = time.monotonic()
                stages = self.cycle_metrics()["stages"]
                slowest = max(stages.items(), key=lambda kv: kv[1]["last_ms"],
                              default=("-", {"last_ms": 0}))
                log.warning("ciclo de scan levou %.1fs (intervalo %.1fs); etapa mais "
                            "cara: %s (%.0f ms). Considere aumentar --interval ou "
                            "reduzir pastas vigiadas.", scan_s, interval,
                            slowest[0], slowest[1]["last_ms"])
            time.sleep(interval)
