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
from .updater import try_update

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


class Agent:
    def __init__(self, store: Store | None = None, auto_respond: bool = False,
                 watch_dirs=None, auto_isolate: bool = False, isolator: NetworkIsolator | None = None,
                 isolate_timeout_s: int = 900, net_defense: str = "balanced",
                 isolate_allow=(), keep_remote_sessions: bool = True,
                 containment: Containment | None = None, scan_interval_s: float = 5.0,
                 net_response: str = "graduated", block_timeout_s: int = 3600,
                 blocker: IpBlocker | None = None, notifier: Notifier | None = None):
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
        self.det = Detector(self.store.base / "models")
        self.last_update = time.time()
        for ev in self.det.drain_events():     # modelo adulterado/forjado/sumido = alerta crítico
            self.store.add_alert("integridade", "modelo_adulterado", 5, 0, "orcs", ev, 0.0, [])
            log.critical("INTEGRIDADE: %s", ev)
        self._last_prune = 0.0
        self._seen: set[tuple] = set()  # evita alertas repetidos do mesmo processo
        self._stage_failures: dict[str, int] = {}    # etapa -> falhas consecutivas
        self._stage_next_try: dict[str, float] = {}  # etapa -> monotonic da próxima tentativa
        self._stage_backoff_base_s = STAGE_BACKOFF_BASE_S

    # ---------------------------------------------------------------- etapas blindadas
    def _stage_due(self, name: str) -> bool:
        return time.monotonic() >= self._stage_next_try.get(name, 0.0)

    def _run_stage(self, name: str, fn, default=None, backoff_cap_s: float = 300.0):
        """Roda uma etapa do ciclo sem deixar a exceção dela matar o agente.

        Só captura Exception: KeyboardInterrupt/SystemExit (Ctrl+C, parada do
        serviço) propagam sempre. Em backoff, nem tenta e devolve `default`."""
        if not self._stage_due(name):
            return default
        try:
            result = fn()
        except Exception as e:  # noqa: BLE001 - etapa quebrada não derruba o monitoramento
            self._register_stage_failure(name, e, backoff_cap_s)
            return default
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
        Path(tmp).write_text(json.dumps({"pid": os.getpid(), "interval": interval,
                                         "ts": time.time()}))
        os.replace(tmp, hb)

    def learn_once(self):
        """Registra o comportamento atual como 'normal'. Rode em máquina limpa."""
        procs = collector.snapshot_processes()
        for p in procs:
            self.store.add_baseline(p.name, features.vectorize(p))
        return len(procs)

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

        def _score():
            X = features.matrix(procs)
            scores = self.det.score(X)
            anomalies = scores < self.det.threshold if self.det.model else [False] * len(procs)
            return scores, anomalies

        scored = self._run_stage("ia", _score, default=None, backoff_cap_s=300.0)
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
        for p, s, anom in zip(procs, scores, anomalies):
            if p.name.lower() in allow:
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
                key = (p.pid, "ia")
                if key not in self._seen:
                    ia_attempted = True
                    try:
                        self.store.add_alert("ia", "anomalia_comportamental", 2, p.pid,
                                             p.name, f"score={s:.3f}", float(s),
                                             feats if feats is not None else features.vectorize(p))
                    except Exception as e:  # noqa: BLE001
                        ia_errors.append(e)   # sem marcar _seen: tenta de novo no próximo ciclo
                    else:
                        self._seen.add(key)
                        alerts.append({"fonte": "ia", "regra": "anomalia_comportamental",
                                       "sev": 2, "pid": p.pid, "processo": p.name,
                                       "detalhe": f"score={s:.3f}"})
        if do_rules:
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
            beacon_errors: list[Exception] = []
            try:
                beacon_found = self.beacons.update(procs)
            except Exception as e:  # noqa: BLE001
                beacon_found, beacon_errors = [], [e]
            for f in beacon_found:
                p = net_by_pid.get(f.pid)
                if p is None or p.name.lower() in allow:
                    continue
                try:
                    if self._record(f, p, 0.0, features.vectorize(p), alerts,
                                    key_extra=f.remotes):
                        new_findings.append(f)
                except Exception as e:  # noqa: BLE001
                    beacon_errors.append(e)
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
            try:
                self._contain(new_findings)
            except Exception as e:  # noqa: BLE001
                self._register_stage_failure("contencao", e, backoff_cap_s=120.0)
        return alerts

    # ---------------------------------------------------------------- achados e contenção
    @staticmethod
    def _findings_for(p) -> list:
        found = rules.evaluate(p) + netrules.evaluate(p)
        for f in found:
            if not f.remotes and f.rule in netrules.NETWORK_RULES:
                f.remotes = netrules._remotes(p)
        return found

    def _record(self, f, p, score, feats, alerts, key_extra=()) -> bool:
        """Grava o alerta (uma vez por processo+regra). Devolve True se era novo."""
        key = (f.pid, f.rule, tuple(key_extra))
        if key in self._seen:
            return False
        source = "rede" if f.rule in netrules.NETWORK_RULES and f.rule not in rules_names() else "regra"
        # _seen só depois de gravar: se o banco falhar, o achado volta no próximo ciclo.
        self.store.add_alert(source, f.rule, f.severity, f.pid, f.process, f.detail, float(score), feats)
        self._seen.add(key)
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
                    def _suspend(sp=sp):
                        r = response.suspend(sp["pid"], expected_name=sp["name"])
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
        o backoff da etapa segura as tentativas."""
        if time.time() - self.last_update < min_interval_s:
            return None
        if not self._stage_due("updater"):
            return None
        try:
            recent = self.store.count_alerts_since_update(self.last_update)
        except Exception as e:  # noqa: BLE001
            self._register_stage_failure("updater", e, backoff_cap_s=900.0)
            return None
        if recent < min_alerts:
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
            time.sleep(interval)
