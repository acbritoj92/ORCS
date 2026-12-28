"""Diagnóstico (``doctor``) e teste de ponta a ponta (``selftest``).

``doctor`` olha o computador e a instalação e diz, para cada item, o que está bom, o que está
pela metade e como consertar. ``selftest`` PROVA que a proteção funciona aqui: simula, com coisas
inofensivas, os ataques que o ORCS promete pegar (shell com conexão, arquivo-isca mexido,
decisão de bloquear IP), e confere se o painel e as assinaturas funcionam. Tudo roda em pastas
temporárias; nenhum arquivo real é tocado, nenhuma regra de firewall é alterada (a não ser com
``--firewall``, que bloqueia por alguns segundos um IP de documentação, 192.0.2.250, que não
é roteado em lugar nenhum).
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

OK, WARN, FAIL = "ok", "aviso", "falha"
DOC_IP = "192.0.2.250"        # RFC 5737 (documentação): nunca é roteado


@dataclass
class Check:
    name: str
    level: str
    message: str
    fix: str = ""


def _admin() -> bool:
    from .isolation import is_admin
    return is_admin()


def _performance_check(hb: Path) -> Check | None:
    """Custo do ciclo a partir das métricas que o agente grava no heartbeat
    (agent.cycle_metrics). Sem métricas (agente antigo) devolve None: o check
    'Agente' já cobre o sinal de vida, e inventar número seria desonesto.
    Heartbeat é arquivo local, mas mesmo assim tudo é validado/limitado —
    valor absurdo não vira mensagem absurda."""
    import json
    import math
    try:
        if hb.stat().st_size > 65536:
            return None
        data = json.loads(hb.read_text(encoding="utf-8"))
        perf = data.get("perf") if isinstance(data, dict) else None
        stages = perf.get("stages") if isinstance(perf, dict) else None
        if not isinstance(stages, dict) or not stages:
            return None
        interval = data.get("interval")
        interval = float(interval) if isinstance(interval, (int, float)) \
            and not isinstance(interval, bool) and math.isfinite(interval) \
            and 0 < interval <= 3600 else 5.0

        def last_ms(name):
            v = stages.get(name)
            ms = v.get("last_ms") if isinstance(v, dict) else None
            if isinstance(ms, (int, float)) and not isinstance(ms, bool) \
                    and math.isfinite(ms) and 0 <= ms <= 3_600_000:
                return float(ms)
            return None

        parts = []
        for name in ("coleta", "ia", "regras", "beacon", "contencao",
                     "ciclo_ransomware", "ciclo_housekeeping"):
            ms = last_ms(name)
            if ms is not None:
                parts.append(f"{name} {ms:.0f} ms")
        cycle_ms = last_ms("ciclo_scan")
        ransom = perf.get("ransom") if isinstance(perf, dict) else None
        if isinstance(ransom, dict) and isinstance(ransom.get("scan_interval_s"), (int, float)) \
                and ransom["scan_interval_s"] > 0:
            parts.append(f"varredura de arquivos espaçada p/ "
                         f"{float(ransom['scan_interval_s']):.0f}s (canários a cada poll)")
        detail = "; ".join(parts) if parts else "sem etapas medidas ainda"
        if cycle_ms is not None and cycle_ms > interval * 1000:
            return Check("Performance", WARN,
                         f"ciclo de scan levou {cycle_ms / 1000:.1f}s, mais que o "
                         f"intervalo de {interval:.0f}s ({detail})",
                         "aumente --interval ou reduza as pastas vigiadas")
        total = f"ciclo ~{cycle_ms:.0f} ms de {interval * 1000:.0f} ms do intervalo; " \
            if cycle_ms is not None else ""
        return Check("Performance", OK, total + detail)
    except (OSError, ValueError, TypeError):
        return None


# ---------------------------------------------------------------- doctor
def run_doctor(home, root=None, now: float | None = None) -> list[Check]:
    from . import integrity, modelstore
    from .audit import AuditLog
    from .signing import KeyRing, check_private_dir, SignatureError
    home = Path(home)
    root = Path(root) if root else Path(__file__).resolve().parent.parent
    now = time.time() if now is None else now
    out: list[Check] = []
    add = lambda *a: out.append(Check(*a))  # noqa: E731

    # --- ambiente
    if sys.version_info < (3, 10):
        add("Python", FAIL, f"versão {sys.version.split()[0]}; precisa de 3.10 ou mais", "instale um Python mais novo")
    else:
        add("Python", OK, sys.version.split()[0])
    missing = [m for m in ("psutil", "sklearn", "numpy", "joblib", "cryptography") if importlib.util.find_spec(m) is None]
    if missing:
        add("Dependências", FAIL, "faltam: " + ", ".join(missing), "pip install -r requirements.txt")
    else:
        add("Dependências", OK, "todas instaladas")

    if _admin():
        add("Privilégios", OK, "administrador/root: pode isolar a rede e ver todos os processos")
    else:
        add("Privilégios", WARN, "sem privilégios de administrador: não consigo isolar a rede, bloquear IPs "
            "nem ver processos de outros usuários", "rode com sudo / como administrador")

    try:
        import psutil
        seen = total = 0
        for p in psutil.process_iter(["exe", "name"]):
            total += 1
            seen += bool(p.info.get("exe"))
        pct = 100 * seen / total if total else 0
        if total and pct < 60:
            add("Visibilidade", WARN, f"só enxergo o executável de {pct:.0f}% dos {total} processos",
                "rode como administrador para ver todos")
        else:
            add("Visibilidade", OK, f"enxergo {seen} de {total} processos")
    except Exception as e:  # noqa: BLE001
        add("Visibilidade", FAIL, f"não consegui listar processos: {e}")

    # --- firewall
    os_name = {"linux": "linux", "win32": "windows", "darwin": "macos"}.get(
        "linux" if sys.platform.startswith("linux") else sys.platform, "outro")
    tool = {"linux": ("nft", "iptables"), "windows": ("netsh",), "macos": ("pfctl",)}.get(os_name, ())
    found = [t for t in tool if shutil.which(t)]
    if found:
        add("Firewall", OK, f"usarei {found[0]} para bloquear IPs e isolar a rede")
    else:
        add("Firewall", FAIL, "nenhuma ferramenta de firewall encontrada: não consigo bloquear nem isolar",
            "instale nftables (ou iptables)" if os_name == "linux" else "")

    # --- notificações
    nt = {"linux": ("notify-send",), "macos": ("osascript",), "windows": ("msg",)}.get(os_name, ())
    if any(shutil.which(t) for t in nt):
        add("Notificações", OK, "disponíveis (teste com: notify-test)")
    else:
        add("Notificações", WARN, "sem programa para mostrar avisos; só o painel e o log mostrarão alertas",
            "Linux: instale libnotify-bin (notify-send)")

    # --- estado
    if not home.exists():
        add("Pasta de dados", WARN, f"{home} ainda não existe (o agente nunca rodou aqui)", "rode: learn, depois: run")
        return out
    try:
        check_private_dir(home)
        add("Pasta de dados", OK, f"{home} (permissão fechada)")
    except SignatureError as e:
        add("Pasta de dados", FAIL, str(e), f"chmod 700 {home}")
    free = shutil.disk_usage(home).free
    if free < 200 * 1024 * 1024:
        add("Disco", WARN, f"só {free // 2**20} MB livres", "libere espaço")
    keys = KeyRing(home / "keys")
    if keys.has_private():
        add("Chaves", OK, "chave local de assinatura presente")
    else:
        add("Chaves", WARN, "sem chave local: modelos e código não podem ser assinados", "rode: keys init")

    rep = integrity.verify(root, keys)
    if rep.ok:
        add("Código", OK, "confere com o manifesto assinado")
    elif all(p.kind == "no_manifest" for p in rep.problems):
        add("Código", WARN, "sem manifesto assinado (instalação não protegida)", "rode: integrity build")
    else:
        add("Código", FAIL, f"{len(rep.problems)} problema(s): {rep.problems[0]}", "reinstale o ORCS")

    mod = modelstore.summarize(home / "models", keys)
    if mod["active"] is not None:
        add("Modelo de IA", OK, f"versão {mod['active']} assinada e íntegra")
    elif mod["events"]:
        add("Modelo de IA", FAIL, mod["events"][0], "rode: rollback  (ou: update)")
    else:
        add("Modelo de IA", WARN, "ainda não há modelo treinado: a IA está desligada (as regras funcionam)",
            "rode: learn --minutes 10 (com o computador em uso normal e limpo)")

    try:
        import sqlite3
        from .store import readonly_uri
        # readonly_uri: mode=ro puro criaria -wal/-shm num banco WAL, e o
        # doctor promete não escrever nada (ver store.readonly_uri).
        db = sqlite3.connect(readonly_uri(home / "orcs.db"), uri=True)
        n = db.execute("SELECT COUNT(*) FROM baseline").fetchone()[0]
        journal = db.execute("PRAGMA journal_mode").fetchone()[0]
        db.close()
        if n >= 500:
            add("Aprendizado", OK, f"{n} amostras do comportamento normal")
        else:
            add("Aprendizado", WARN, f"só {n} amostras do normal (poucas para a IA)", "rode: learn --minutes 10")
        if str(journal).lower() == "wal":
            add("Banco", OK, "SQLite em WAL (painel/doctor leem sem bloquear o agente)")
        else:
            add("Banco", WARN, f"SQLite em modo {journal}: leituras podem bloquear o agente",
                "rode o agente uma vez para migrar o banco para WAL")
    except Exception:  # noqa: BLE001
        add("Aprendizado", WARN, "sem banco de dados ainda", "rode: learn")

    log = AuditLog(home, keyring=keys)
    arep = log.verify()
    size = log.path.stat().st_size if log.path.exists() else 0
    if not arep.ok:
        add("Auditoria", FAIL, "cadeia adulterada ou ilegível: " + (arep.problems[0] if arep.problems else ""),
            "guarde uma cópia e investigue (audit verify)")
    elif size > 100 * 2**20:
        add("Auditoria", WARN, f"{arep.entries} registros, {size // 2**20} MB: está grande", "arquive o log")
    else:
        add("Auditoria", OK, f"{arep.entries} registros, cadeia íntegra")

    hb = home / "heartbeat"
    if not hb.exists():
        add("Agente", WARN, "não está rodando (sem sinal de vida)", "rode: run --auto-respond --auto-isolate")
    else:
        age = now - hb.stat().st_mtime
        if age > 60:
            add("Agente", FAIL, f"parou há {int(age)} s", "reinicie o agente ou o serviço")
        else:
            add("Agente", OK, f"ativo (sinal há {int(age)} s)")
        perf_check = _performance_check(hb)
        if perf_check is not None:
            out.append(perf_check)
    try:
        from . import service
        st = service.status()
        add("Serviço", OK if st.ok else WARN, st.message if st.ok else "não instalado/inativo: não sobrevive a reinício",
            "" if st.ok else "rode: service install")
    except Exception:  # noqa: BLE001
        add("Serviço", WARN, "não consegui consultar o serviço")
    return out


def format_checks(checks: list[Check]) -> str:
    tag = {OK: "OK   ", WARN: "AVISO", FAIL: "FALHA"}
    lines = []
    for c in checks:
        lines.append(f"[{tag[c.level]}] {c.name}: {c.message}")
        if c.fix and c.level != OK:
            lines.append(f"         como resolver: {c.fix}")
    n = {k: sum(1 for c in checks if c.level == k) for k in (OK, WARN, FAIL)}
    lines.append(f"\n{n[OK]} ok, {n[WARN]} aviso(s), {n[FAIL]} falha(s)")
    return "\n".join(lines)


# ---------------------------------------------------------------- selftest
def run_selftest(firewall: bool = False) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    tmp = Path(tempfile.mkdtemp(prefix="orcs_selftest_"))
    children: list[subprocess.Popen] = []

    def step(name):
        def deco(fn):
            try:
                r = fn()
                results.append((name, True if r is None else bool(r[0]), "" if r is None else r[1]))
            except _Skip as e:
                results.append((name, True, f"pulado: {e}"))
            except Exception as e:  # noqa: BLE001
                results.append((name, False, f"{type(e).__name__}: {e}"))
            return fn
        return deco

    class _Skip(Exception):
        pass

    try:
        import psutil
        from . import collector, netrules
        from .containment import Containment
        from .ipblock import IpBlocker
        from .isolation import DryRunner
        from .rules import Finding

        listener = None

        @step("Coletor enxerga conexões reais de outros processos")
        def _():
            nonlocal listener
            import socket
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0)); listener.listen(4)
            port = listener.getsockname()[1]
            code = f"import socket,time;s=socket.create_connection(('127.0.0.1',{port}));time.sleep(30)"
            p = subprocess.Popen([sys.executable, "-c", code]); children.append(p)
            deadline = time.time() + 6
            while time.time() < deadline:
                for pi in collector.snapshot_processes():
                    if pi.pid == p.pid and any(c[0] == "ESTABLISHED" and c[4] == port for c in pi.conns):
                        return True, f"viu o processo {p.pid} conectado à porta {port}"
                time.sleep(0.3)
            return False, "não vi a conexão (falta permissão para ler processos?)"

        @step("Regra: shell segurando uma conexão é detectado")
        def _():
            bash = shutil.which("bash")
            if not bash or os.name == "nt":
                raise _Skip("precisa de bash (Linux/macOS)")
            import socket
            srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(2)
            port = srv.getsockname()[1]
            script = tmp / "shell.sh"
            script.write_text(f"exec 3<>/dev/tcp/127.0.0.1/{port}; sleep 25; true\n")
            p = subprocess.Popen([bash, str(script)]); children.append(p)
            deadline = time.time() + 6
            while time.time() < deadline:
                for pi in collector.snapshot_processes():
                    if pi.pid == p.pid:
                        f = [x for x in netrules.evaluate(pi) if x.rule == "shell_com_conexao"]
                        if f:
                            srv.close()
                            return True, f"{f[0].detail} (gravidade {f[0].severity})"
                time.sleep(0.3)
            srv.close()
            return False, "o shell com conexão não foi detectado"

        @step("Monitor de ransomware: arquivo-isca alterado dispara alerta crítico")
        def _():
            from .ransom import RansomwareMonitor
            docs = tmp / "docs"; docs.mkdir()
            for i in range(20):
                (docs / f"relatorio_{i}.txt").write_text("texto normal " * 50)
            m = RansomwareMonitor([docs], state_dir=tmp / "ransom")
            m.deploy_canaries(); m.baseline()
            canary = next(iter(m._canaries))
            Path(canary).write_bytes(os.urandom(512))
            inc = m.poll()
            ok = bool(inc and inc.severity == 5 and inc.canary_hit)
            return ok, "alerta crítico por arquivo-isca" if ok else "nada detectado"

        @step("Decisão de contenção: shell reverso vira bloqueio do IP (comandos para este sistema)")
        def _():
            c = Containment("balanced")
            d = c.observe([Finding("shell_com_conexao", 5, 4242, "bash", "teste", ("203.0.113.9",))])
            if not (d and d.action == "block" and d.remotes == ("203.0.113.9",)):
                return False, f"decisão inesperada: {d}"
            dr = DryRunner()
            osn = "linux" if sys.platform.startswith("linux") else {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
            r = IpBlocker(tmp / "blk", runner=dr, os_name=osn, check_system=False).block(list(d.remotes), 60)
            return r.ok and bool(dr.commands), f"{len(dr.commands)} comando(s) de firewall gerados (não executados)"

        @step("Assinaturas: modelo adulterado é recusado")
        def _():
            from .signing import KeyRing, SignatureError
            ring = KeyRing(tmp / "keys")
            kid, sig = ring.sign(b"mensagem")
            ring.verify(kid, b"mensagem", sig)
            try:
                ring.verify(kid, b"mensagem alterada", sig)
            except SignatureError:
                return True, "assinatura válida aceita; adulterada recusada"
            return False, "aceitou uma mensagem adulterada!"

        @step("Painel local: exige token e responde")
        def _():
            import http.client
            import threading
            from .dashboard import Panel
            from .dashboard_server import make_server
            srv, tok = make_server(Panel(tmp / "painel"), 0)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = srv.server_address[1]
            try:
                codes = []
                for hdr in ({}, {"Cookie": f"orcs_session={tok}"}):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c.request("GET", "/api/state", headers={"Host": f"127.0.0.1:{port}", **hdr})
                    codes.append(c.getresponse().status); c.close()
            finally:
                srv.shutdown(); srv.server_close()
            return codes == [401, 200], f"sem token: {codes[0]}, com token: {codes[1]}"

        if firewall:
            @step("Firewall REAL: bloquear e desbloquear um IP de documentação")
            def _():
                if not _admin():
                    raise _Skip("precisa de administrador/root")
                from .ipblock import IpBlocker as B
                b = B(tmp / "fw", check_system=False)
                r = b.block([DOC_IP], 30, "selftest")
                if not r.ok:
                    return False, r.message
                present = None
                if b.backend == "nft":
                    present = DOC_IP in subprocess.run(["nft", "list", "table", "inet", "orcs_ipblock"],
                                                       capture_output=True, text=True).stdout
                elif b.backend == "iptables":
                    present = DOC_IP in subprocess.run(["iptables", "-S", "ORCS_BLK_OUT"],
                                                       capture_output=True, text=True).stdout
                elif b.backend == "netsh":
                    present = subprocess.run(
                        ["netsh", "advfirewall", "firewall", "show", "rule",
                         "name=ORCS_BLOCK_OUT_0"],
                        capture_output=True, text=True).returncode == 0
                u = b.unblock()
                gone = None
                if b.backend == "nft":
                    gone = "orcs_ipblock" not in subprocess.run(["nft", "list", "tables"],
                                                                     capture_output=True, text=True).stdout
                elif b.backend == "iptables":
                    gone = "ORCS_BLK" not in subprocess.run(["iptables", "-S"], capture_output=True,
                                                                 text=True).stdout
                elif b.backend == "netsh":
                    gone = subprocess.run(
                        ["netsh", "advfirewall", "firewall", "show", "rule",
                         "name=ORCS_BLOCK_OUT_0"],
                        capture_output=True, text=True).returncode != 0
                ok = u.ok and present is not False and gone is not False
                return ok, f"regra {'presente' if present else 'aplicada'} e removida ({b.backend})"
        else:
            results.append(("Firewall real", True, "pulado: rode com --firewall para testar de verdade"))
    finally:
        for p in children:
            try:
                p.kill(); p.wait(timeout=3)
            except Exception:  # noqa: BLE001
                pass
        shutil.rmtree(tmp, ignore_errors=True)
    return results


def format_selftest(results) -> str:
    lines = [f"[{'PASSOU' if ok else 'FALHOU'}] {name}" + (f" — {d}" if d else "") for name, ok, d in results]
    bad = sum(1 for _, ok, _ in results if not ok)
    lines.append(f"\n{len(results) - bad}/{len(results)} verificações passaram")
    return "\n".join(lines)
