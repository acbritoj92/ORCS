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

    def beat(self, interval: float | None = None):
        """Sinal de vida. O supervisor olha o mtime; o painel lê o conteúdo (pid, ciclo, hora).
        Sem supervisor, o arquivo fica em <home>/heartbeat."""
        hb = os.environ.get("ORCS_HEARTBEAT") or str(self.store.base / "heartbeat")
        try:
            tmp = hb + ".tmp"
            Path(tmp).write_text(json.dumps({"pid": os.getpid(), "interval": interval,
                                             "ts": time.time()}))
            os.replace(tmp, hb)
        except OSError:
            pass

    def learn_once(self):
        """Registra o comportamento atual como 'normal'. Rode em máquina limpa."""
        procs = collector.snapshot_processes()
        for p in procs:
            self.store.add_baseline(p.name, features.vectorize(p))
        return len(procs)

    def scan_once(self) -> list[dict]:
        procs = collector.snapshot_processes()
        allow = self.store.allowed()
        X = features.matrix(procs)
        scores = self.det.score(X)
        anomalies = scores < self.det.threshold if self.det.model else [False] * len(procs)
        alerts = []
        new_findings: list = []
        net_by_pid: dict = {}

        for p, s, anom in zip(procs, scores, anomalies):
            if p.name.lower() in allow:
                continue
            feats = features.vectorize(p)

            net_by_pid[p.pid] = p
            for f in self._findings_for(p):
                if not self._record(f, p, s, feats, alerts):
                    continue
                new_findings.append(f)

            if anom and p.name.lower() not in IGNORE_AI:
                key = (p.pid, "ia")
                if key not in self._seen:
                    self._seen.add(key)
                    self.store.add_alert("ia", "anomalia_comportamental", 2, p.pid,
                                         p.name, f"score={s:.3f}", float(s), feats)
                    alerts.append({"fonte": "ia", "regra": "anomalia_comportamental",
                                   "sev": 2, "pid": p.pid, "processo": p.name,
                                   "detalhe": f"score={s:.3f}"})
        for f in self.beacons.update(procs):
            p = net_by_pid.get(f.pid)
            if p is None or p.name.lower() in allow:
                continue
            if self._record(f, p, 0.0, features.vectorize(p), alerts, key_extra=f.remotes):
                new_findings.append(f)
        self._contain(new_findings)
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
        self._seen.add(key)
        source = "rede" if f.rule in netrules.NETWORK_RULES and f.rule not in rules_names() else "regra"
        self.store.add_alert(source, f.rule, f.severity, f.pid, f.process, f.detail, float(score), feats)
        if self.auto_respond and response.should_auto_suspend(f.severity):
            r = response.suspend(f.pid, expected_name=p.name)
            self.store.log_action("suspend(auto)", f.pid, p.name, r.ok, r.message)
            log.warning("RESPOSTA AUTOMÁTICA: %s", r.message)
        alerts.append({"fonte": source, "regra": f.rule, "sev": f.severity, "pid": f.pid,
                       "processo": f.process, "detalhe": f.detail})
        if f.severity >= 5:
            self.notifier.notify("ORCS: alerta crítico", f"{f.process}: {f.detail}", key=f.rule)
        return True

    def _isolation_allow(self, offender_remotes) -> list:
        allow = list(self.isolate_allow)
        if self.keep_remote_sessions:
            try:
                sessions = isolation.detect_remote_sessions()
            except Exception:  # noqa: BLE001
                sessions = []
            allow += [ip for ip in sessions if ip not in set(offender_remotes)]
        return allow

    def _contain(self, findings) -> None:
        dec = self.containment.observe(findings)
        if dec is None:
            return
        log.warning("REDE: evidência suficiente (pontos=%s, ação=%s): %s", dec.score, dec.action, dec.reason)
        if self.auto_respond:
            for pid, name in dec.suspend:
                r = response.suspend(pid, expected_name=name)
                self.store.log_action("suspend(rede)", pid, name, r.ok, r.message)
                log.warning("REDE: %s", r.message)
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
            r = self.blocker.block(dec.remotes, timeout_s=self.block_timeout_s,
                                   reason=dec.reason[:200], protect=self.isolate_allow)
            self.store.log_action("block(rede)", 0, ",".join(dec.remotes)[:120], r.ok, r.message)
            log.warning("REDE: %s", r.message)
            if r.ok:
                self.notifier.notify("ORCS: conexão suspeita bloqueada",
                                     f"{r.message}. Motivo: {dec.reason}", key="block")
                self.containment.record_block(r.blocked, {pid for pid, _ in dec.suspend})
                if r.refused:
                    log.warning("REDE: não bloqueados: %s", r.refused)
                return
            # não foi possível bloquear (IP protegido, falha do firewall...): sem alvo seguro,
            # o plano seguinte é isolar, se a política permitir.
            action = "isolate" if self.containment.response == "graduated" and not dec.blocked_by else "alert"
            if action == "alert":
                self.store.add_alert("contencao", "bloqueio_falhou", 5, 0, "orcs",
                                     f"Não foi possível bloquear {', '.join(dec.remotes)}: {r.message}", 0.0, [])
        if action == "isolate":
            if self.isolator.is_active():
                return
            r = self.isolator.isolate(allow=self._isolation_allow(dec.remotes),
                                      timeout_s=self.isolate_timeout_s, reason="rede: " + dec.reason[:200])
            self.store.log_action("isolate(rede)", 0, "rede", r.ok, r.message)
            if r.ok:
                self.containment.record_isolation()
                self.notifier.notify("ORCS: rede isolada",
                                     f"O computador foi isolado da rede. Motivo: {dec.reason}", key="isolate")
            else:
                self.store.add_alert("contencao", "isolamento_falhou", 5, 0, "orcs",
                                     f"Não foi possível isolar a rede: {r.message}", 0.0, [])
            log.warning("REDE: %s", r.message)
        elif action == "alert" and not dec.blocked_by:
            self.store.add_alert("contencao", "sem_alvo_para_bloquear", 4, 0, "orcs",
                                 f"Evidência sem IP para bloquear. {dec.reason}", 0.0, [])

    def ransom_poll_once(self) -> dict | None:
        """Uma checagem do monitor de ransomware, com a resposta configurada."""
        if not self.ransom:
            return None
        inc = self.ransom.poll()
        if inc is None:
            return None
        self.store.add_alert("ransomware", "ransomware", inc.severity, 0, "ransomware",
                             inc.summary(), float(inc.score), [])
        out = {"severidade": inc.severity, "score": inc.score, "motivos": inc.reasons,
               "suspeitos": inc.suspects, "acoes": []}
        if inc.severity >= 5:
            self.notifier.notify("ORCS: possível ransomware", inc.summary(), key="ransomware")
            if self.auto_respond:
                for sp in inc.suspects:
                    r = response.suspend(sp["pid"], expected_name=sp["name"])
                    self.store.log_action("suspend(ransomware)", sp["pid"], sp["name"], r.ok, r.message)
                    out["acoes"].append(r.message)
                    log.warning("RANSOMWARE: %s", r.message)
            if self.auto_isolate and not self.isolator.is_active():
                r = self.isolator.isolate(timeout_s=self.isolate_timeout_s,
                                          reason="ransomware: " + inc.summary())
                self.store.log_action("isolate(ransomware)", 0, "rede", r.ok, r.message)
                out["acoes"].append(r.message)
                log.warning("RANSOMWARE: %s", r.message)
        return out

    def maybe_update(self, min_alerts: int = 1, min_interval_s: float = 3600):
        """Tenta atualizar o modelo após atividade suspeita, com validação."""
        if time.time() - self.last_update < min_interval_s:
            return None
        if self.store.count_alerts_since_update(self.last_update) < min_alerts:
            return None
        res = try_update(self.store, self.det)
        self.last_update = time.time()
        log.info("auto-update: %s", res.reason)
        return res

    def housekeeping(self):
        """Tarefas de cada ciclo: devolver o que tem prazo (bloqueios, isolamento), limitar o banco
        (uma vez por dia) e atualizar o modelo."""
        if time.time() - self._last_prune >= 86400:
            self._last_prune = time.time()
            try:
                self.store.prune()
            except Exception:  # noqa: BLE001 - manutenção nunca derruba o agente
                log.exception("falha ao limpar o banco")
        for ip in self.blocker.expire():
            log.warning("bloqueio de %s expirou", ip)
        if self.isolator.restore_if_expired():
            log.warning("isolamento de rede expirou: rede restaurada")
        self.maybe_update()

    def run(self, interval: float = 5.0, learn_minutes: float = 0.0):
        self.beat(interval)
        log.info("ORCS iniciado (modelo v%s)", self.det.version)
        if learn_minutes > 0:
            end = time.time() + learn_minutes * 60
            while time.time() < end:
                self.learn_once()
                time.sleep(interval)
            r = try_update(self.store, self.det)
            log.info("treino inicial: %s", r.reason)
        while True:
            self.beat(interval)
            for a in self.scan_once():
                log.warning("ALERTA [%s] sev=%s %s (pid %s): %s",
                            a["fonte"], a["sev"], a["processo"], a["pid"], a["detalhe"])
            inc = self.ransom_poll_once()
            if inc:
                log.warning("RANSOMWARE sev=%s score=%s: %s | suspeitos=%s",
                            inc["severidade"], inc["score"], "; ".join(inc["motivos"]),
                            [(s["name"], s["pid"]) for s in inc["suspeitos"]])
            self.housekeeping()
            time.sleep(interval)
