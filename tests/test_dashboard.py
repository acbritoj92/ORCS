"""Painel: dados (somente leitura, nunca "tudo bem" por ausência de dados), servidor local
(token, Host, origem, métodos, CSP) e navegador real com dados hostis."""
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from orcs import integrity
from orcs.audit import AuditLog
from orcs.dashboard import Panel, clean
from orcs.dashboard_server import HTML_PATH, make_server
from orcs.signing import KeyRing
from orcs.store import Store

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- montagem
def installed_root(tmp_path):
    """Cópia do código com manifesto assinado (como uma instalação protegida)."""
    root = tmp_path / "install"
    integrity.copy_runtime(ROOT, root)
    integrity.sign_manifest(root, KeyRing(tmp_path / "home" / "keys"))
    return root


def beat(home, pid=None, interval=5, ts=None):
    (home / "heartbeat").write_text(json.dumps(
        {"pid": pid or os.getpid(), "interval": interval, "ts": ts or time.time()}))


def healthy(tmp_path, with_model=True):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    root = installed_root(tmp_path)
    Store(home)
    AuditLog(home).append("supervisor_started", pid=os.getpid(), root=str(root))
    beat(home)
    if with_model:
        from test_signing import trained
        trained(home)
    return home, root


def level(state, key):
    return next(c["level"] for c in state["checks"] if c["key"] == key)


def listing(home):
    return sorted((str(p.relative_to(home)), p.stat().st_mtime_ns, p.stat().st_size)
                  for p in home.rglob("*") if p.is_file())


# ---------------------------------------------------------------- camada de dados
def test_empty_home_is_not_reported_as_all_clear(tmp_path):
    s = Panel(tmp_path / "vazio", root=tmp_path).state()
    assert s["health"]["level"] != "ok"
    assert s["health"]["headline"] != "Nada exige sua atenção."
    assert level(s, "agent") == "warn" and level(s, "code") == "warn"


def test_healthy_system_says_nothing_needs_attention(tmp_path):
    home, root = healthy(tmp_path)
    s = Panel(home, root=root).state()
    assert [c["level"] for c in s["checks"]] == ["ok"] * 6, s["checks"]
    assert s["health"]["headline"] == "Nada exige sua atenção."
    assert s["health"]["reasons"] == []


def test_panel_never_writes_anything(tmp_path):
    home, root = healthy(tmp_path)
    Store(home).add_alert("regra", "x", 5, 1, "p", "d", 0.0, [])
    before = listing(home)
    p = Panel(home, root=root)
    p.state(); p.state()
    assert listing(home) == before
    # e o banco recusa escrita mesmo se alguém tentasse
    assert p._query("DELETE FROM alerts") == []
    assert len(p.alerts()) == 1


def test_stale_heartbeat_is_critical_even_with_no_alerts(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    s = Panel(home, root=root, clock=lambda: time.time() + 3600).state()
    assert level(s, "agent") == "crit"
    assert s["health"]["level"] == "crit"
    assert s["health"]["headline"] == "Algo exige sua atenção agora."


def test_heartbeat_limit_scales_with_agent_interval(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    beat(home, interval=60, ts=time.time())
    now = time.time() + 120          # 2 ciclos de 60 s: ainda normal
    assert level(Panel(home, root=root, clock=lambda: now).state(), "agent") == "ok"
    now = time.time() + 600
    assert level(Panel(home, root=root, clock=lambda: now).state(), "agent") == "crit"


def test_dead_agent_pid_is_critical(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    p = subprocess.Popen([sys.executable, "-c", "pass"]); p.wait()
    beat(home, pid=p.pid)
    assert level(Panel(home, root=root).state(), "agent") == "crit"


def test_tampered_code_is_critical(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    (root / "orcs" / "rules.py").write_text("# adulterado\n")
    s = Panel(home, root=root).state()
    assert level(s, "code") == "crit" and s["health"]["level"] == "crit"
    assert "alterado" in s["checks"][1]["text"] and "rules.py" in s["checks"][1]["text"]


def test_planted_file_is_critical(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    (root / "orcs" / "json.py").write_text("x = 1\n")
    assert level(Panel(home, root=root).state(), "code") == "crit"


def test_tampered_audit_is_critical(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    log = AuditLog(home)
    for i in range(4):
        log.append("alert", n=i)
    lines = log.path.read_bytes().split(b"\n")
    lines[2] = lines[2].replace(b'"n": 1', b'"n": 9').replace(b'"n":1', b'"n":9')
    log.path.write_bytes(b"\n".join(lines))
    s = Panel(home, root=root).state()
    assert level(s, "audit") == "crit" and s["audit"]["ok"] is False


def test_tampered_model_is_critical_and_never_unpickled(tmp_path):
    from test_signing import _evil_pickle
    home, root = healthy(tmp_path)
    marker = tmp_path / "pwned"
    models = home / "models"
    newest = max(int(re.search(r"v(\d+)", p.name).group(1)) for p in models.glob("model_v*.joblib"))
    (models / f"model_v{newest}.joblib").write_bytes(_evil_pickle(marker))
    p = Panel(home, root=root)
    s = p.state()
    assert not marker.exists(), "o painel executou código de um modelo adulterado"
    assert level(s, "model") == "crit"


def test_dashboard_import_does_not_pull_in_sklearn_or_joblib():
    code = ("import sys; sys.path.insert(0, %r); import orcs.dashboard, orcs.dashboard_server;"
            "bad = [m for m in ('sklearn', 'joblib') if m in sys.modules]; assert not bad, bad" % str(ROOT))
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_isolation_active_is_a_warning(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    (home / "isolation.json").write_text(json.dumps({
        "active": True, "backend": "nft", "reason": "ransomware", "allow": [],
        "started": time.time(), "expires_at": time.time() + 300}))
    s = Panel(home, root=root).state()
    assert level(s, "network") == "warn"
    assert "ISOLADA" in next(c for c in s["checks"] if c["key"] == "network")["text"]


def test_supervisor_gone_without_stopping_is_critical(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    p = subprocess.Popen([sys.executable, "-c", "pass"]); p.wait()
    AuditLog(home).append("supervisor_started", pid=p.pid, root=str(root))
    assert level(Panel(home, root=root).state(), "supervisor") == "crit"


def test_hostile_text_is_cleaned_and_rows_are_capped(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    s = Store(home)
    for i in range(250):
        s.add_alert("regra", "r", 3, i, "<b>x\x00‮" + "A" * 5000, "d\n\r" + "B" * 5000, float("nan"), [])
    st = Panel(home, root=root).state()
    assert len(st["alerts"]) == 100
    a = st["alerts"][0]
    assert len(a["process"]) <= 120 and len(a["detail"]) <= 300
    assert "\x00" not in a["process"] and "‮" not in a["process"] and "\n" not in a["detail"]
    assert a["score"] == 0.0
    assert clean(None) == "" and clean(12) == "12"
    json.dumps(st, allow_nan=False)           # JSON estrito: nada de NaN/Infinity


def test_timeline_has_24_hourly_buckets_with_counts(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    s = Store(home)
    now = time.time()
    for sev in (1, 3, 5, 5):
        s.add_alert("regra", "r", sev, 1, "p", "d", 0.0, [])
    AuditLog(home).append("agent_exited", code=1)
    AuditLog(home).append("tamper_detected", problems=[])
    tl = Panel(home, root=root, clock=lambda: now).state()["timeline"]
    assert len(tl) == 24
    assert tl[-1]["info"] == 1 and tl[-1]["susp"] == 1 and tl[-1]["crit"] == 2
    assert tl[-1]["restarts"] == 1 and tl[-1]["tamper"] == 1
    assert sum(b["crit"] for b in tl[:-1]) == 0


def test_agent_heartbeat_has_content_and_default_location(tmp_path):
    from orcs.agent import Agent
    os.environ.pop("ORCS_HEARTBEAT", None)
    ag = Agent(store=Store(tmp_path), isolator=None)
    ag.beat(7.0)
    data = json.loads((tmp_path / "heartbeat").read_text())
    assert data["pid"] == os.getpid() and data["interval"] == 7.0


# ---------------------------------------------------------------- servidor
class Srv:
    def __init__(self, tmp_path):
        self.home, self.root = healthy(tmp_path, with_model=False)
        Store(self.home).add_alert("regra", "r", 5, 1, "proc", "detalhe", 0.0, [])
        self.server, self.token = make_server(Panel(self.home, root=self.root), 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.cookie = f"orcs_session={self.token}"

    def get(self, path="/", method="GET", headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": f"127.0.0.1:{self.port}" if host is None else host}
        h.update(headers or {})
        c.request(method, path, headers=h)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r, body

    def auth(self, **kw):
        return {"Cookie": self.cookie, **kw}

    def close(self):
        self.server.shutdown(); self.server.server_close()


def with_server(fn):
    def wrapper(tmp_path):
        s = Srv(tmp_path)
        try:
            fn(s)
        finally:
            s.close()
    wrapper.__name__ = fn.__name__
    return wrapper


@with_server
def test_server_requires_token(s):
    assert s.get("/")[0].status == 401
    assert s.get("/api/state")[0].status == 401
    assert s.get("/?token=errado")[0].status == 401
    assert s.get("/api/state", headers={"Cookie": "orcs_session=errado"})[0].status == 401
    assert s.get("/api/state?token=" + s.token)[0].status == 401   # token na URL só vale em "/"


@with_server
def test_token_becomes_strict_httponly_cookie(s):
    r, _ = s.get(f"/?token={s.token}")
    assert r.status == 303 and r.getheader("Location") == "/"
    ck = r.getheader("Set-Cookie")
    assert "HttpOnly" in ck and "SameSite=Strict" in ck and s.token in ck
    r, body = s.get("/", headers=s.auth())
    assert r.status == 200 and b"ORCS" in body
    r, body = s.get("/api/state", headers=s.auth())
    assert r.status == 200 and json.loads(body)["alerts"][0]["process"] == "proc"


@with_server
def test_security_headers_and_fresh_nonce_per_response(s):
    r1, b1 = s.get("/", headers=s.auth())
    r2, b2 = s.get("/", headers=s.auth())
    c1, c2 = r1.getheader("Content-Security-Policy"), r2.getheader("Content-Security-Policy")
    n1, n2 = re.search(r"script-src 'nonce-([\w-]+)'", c1).group(1), re.search(r"'nonce-([\w-]+)'", c2).group(1)
    assert n1 != n2 and len(n1) >= 20
    assert n1.encode() in b1 and b"{{NONCE}}" not in b1
    for need in ("default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'",
                 "connect-src 'self'"):
        assert need in c1, need
    assert "unsafe-inline" not in c1 and "unsafe-eval" not in c1
    assert r1.getheader("X-Content-Type-Options") == "nosniff"
    assert r1.getheader("Cache-Control") == "no-store"
    assert r1.getheader("Referrer-Policy") == "no-referrer"
    assert r1.getheader("X-Frame-Options") == "DENY"
    assert r1.getheader("Server").strip() == "ORCS"


@with_server
def test_wrong_host_is_refused_even_with_valid_cookie(s):
    for host in ("evil.example", "evil.example:%d" % s.port, "127.0.0.1:1", "127.0.0.1", "", "localhost.evil.com"):
        r, _ = s.get("/api/state", headers=s.auth(), host=host)
        assert r.status == 403, host
    assert s.get("/api/state", headers=s.auth(), host=f"localhost:{s.port}")[0].status == 200


@with_server
def test_cross_site_requests_are_refused(s):
    for site in ("cross-site", "same-site"):
        assert s.get("/api/state", headers=s.auth(**{"Sec-Fetch-Site": site}))[0].status == 403
    assert s.get("/api/state", headers=s.auth(Origin="http://evil.example"))[0].status == 403
    assert s.get("/api/state", headers=s.auth(**{"Sec-Fetch-Site": "same-origin"}))[0].status == 200
    assert s.get("/api/state", headers=s.auth(**{"Sec-Fetch-Site": "none"}))[0].status == 200


@with_server
def test_only_get_and_head(s):
    for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        r, _ = s.get("/api/state", method=m, headers=s.auth())
        assert r.status == 405 and r.getheader("Allow") == "GET, HEAD", m
    r, body = s.get("/api/state", method="HEAD", headers=s.auth())
    assert r.status == 200 and body == b""


@with_server
def test_no_other_routes_and_no_path_traversal(s):
    for path in ("/etc/passwd", "/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/orcs.db",
                 "/audit.log", "/keys/signing.key", "/api/state/..", "/dashboard.html", "//etc/passwd",
                 "/api/", "/index.html"):
        r, body = s.get(path, headers=s.auth())
        assert r.status == 404, path
        assert b"root:" not in body and b"PRIVATE" not in body


@with_server
def test_listens_on_loopback_only(s):
    assert s.server.server_address[0] == "127.0.0.1"
    try:
        other = socket.gethostbyname(socket.gethostname())
    except OSError:
        other = "127.0.0.1"
    if other.startswith("127."):
        raise unittest.SkipTest("sem outro endereço de rede para testar")
    try:
        socket.create_connection((other, s.port), timeout=2).close()
    except OSError:
        return
    raise AssertionError(f"o painel respondeu em {other}")


@with_server
def test_token_never_appears_in_logs_or_output(s):
    err, out = io.StringIO(), io.StringIO()
    with redirect_stderr(err), redirect_stdout(out):
        s.get(f"/?token={s.token}")
        s.get(f"/?token=errado", headers=s.auth())
        s.get("/api/state", headers=s.auth())
    time.sleep(0.2)
    assert s.token not in err.getvalue() + out.getvalue()


@with_server
def test_server_survives_garbage(s):
    c = socket.create_connection(("127.0.0.1", s.port), timeout=3)
    c.sendall(b"\x00\xff\xfeGARBAGE\r\n\r\n")
    c.close()
    c = socket.create_connection(("127.0.0.1", s.port), timeout=3)
    c.sendall(b"GET /" + b"A" * 100000 + b" HTTP/1.1\r\n\r\n")
    c.recv(1000); c.close()
    assert s.get("/api/state", headers=s.auth())[0].status == 200


def test_cli_dashboard_command_exists_and_binds_loopback_only():
    r = subprocess.run([sys.executable, "-m", "orcs", "dashboard", "--help"], cwd=ROOT,
                       capture_output=True, text=True)
    assert r.returncode == 0 and "--port" in r.stdout
    assert "--host" not in r.stdout and "0.0.0.0" not in r.stdout


# ---------------------------------------------------------------- a página
def test_page_never_builds_html_from_strings():
    html = HTML_PATH.read_text(encoding="utf-8")
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                "new Function", "setTimeout(\"", "javascript:"):
        assert bad not in html, bad
    for tag in re.findall(r"<(?:script|style)\b[^>]*>", html):
        assert 'nonce="{{NONCE}}"' in tag, tag
    assert not re.search(r"""(?:src|href)\s*=\s*["']https?:""", html)
    assert " style=" not in html and "onclick=" not in html


# ---------------------------------------------------------------- navegador real, dados hostis
HOSTILE = ['<img src=x onerror="window.__pwn=1">', '"><script>window.__pwn=2</script>',
           "<svg onload=window.__pwn=3>", "a‮b", "{{NONCE}}"]


def _browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise unittest.SkipTest("playwright não instalado")
    return sync_playwright()


def test_browser_renders_hostile_data_as_inert_text(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    s = Store(home)
    for i, name in enumerate(HOSTILE):
        s.add_alert("regra", name, 5 if i % 2 == 0 else 2, 100 + i, name, "detalhe " + name, 0.0, [])
    s.log_action("suspend", 101, HOSTILE[0], True, HOSTILE[1], 1)
    AuditLog(home).append("alert", texto=HOSTILE[2])
    server, token = make_server(Panel(home, root=root), 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    problems = []
    try:
        with _browser() as pw:
            try:
                br = pw.chromium.launch()
            except Exception as e:  # noqa: BLE001
                raise unittest.SkipTest(f"chromium indisponível: {e}")
            pg = br.new_page()
            pg.on("console", lambda m: problems.append(m.text) if m.type in ("error", "warning") else None)
            pg.on("pageerror", lambda e: problems.append(str(e)))
            pg.on("dialog", lambda d: (problems.append("dialog"), d.dismiss()))
            pg.goto(f"http://127.0.0.1:{port}/?token={token}")
            pg.wait_for_selector(".item")
            for tab in ("alerts", "actions", "audit"):
                pg.click(f"#tab-{tab}")
                pg.wait_for_timeout(100)
            pg.click("#tab-alerts")
            pg.wait_for_timeout(6000)       # atravessa um ciclo de atualização
            assert pg.evaluate("window.__pwn") is None, "um payload executou no navegador"
            assert pg.evaluate("document.querySelectorAll('#panel img, #panel svg[onload], script:not([nonce])').length") == 0
            text = pg.inner_text("#panel")
            assert '<img src=x onerror="window.__pwn=1">' in text      # aparece como texto literal
            assert "<svg onload=window.__pwn=3>" in text
            assert "‮" not in pg.content()
            # filtros
            pg.select_option("#sev", "crit")
            rows = pg.eval_on_selector_all(".item .sev span:last-child", "e => e.map(x => x.textContent)")
            assert rows and set(rows) == {"Crítico"}, rows
            pg.select_option("#sev", "all")
            pg.fill("#q", "svg onload")
            assert pg.locator(".item").count() == 1
            pg.fill("#q", "não existe nenhum assim")
            assert "Nenhum alerta" in pg.inner_text("#panel")
            # sem token (outro contexto) não vê nada
            ctx2 = br.new_context()
            r = ctx2.new_page().goto(f"http://127.0.0.1:{port}/")
            assert r.status == 401
            br.close()
    finally:
        server.shutdown(); server.server_close()
    assert not problems, problems


def test_browser_pause_stops_refresh_and_shows_updates_when_resumed(tmp_path):
    home, root = healthy(tmp_path, with_model=False)
    Store(home)
    server, token = make_server(Panel(home, root=root, ttl_s=0), 0)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with _browser() as pw:
            try:
                br = pw.chromium.launch()
            except Exception as e:  # noqa: BLE001
                raise unittest.SkipTest(f"chromium indisponível: {e}")
            pg = br.new_page()
            pg.goto(f"http://127.0.0.1:{port}/?token={token}")
            pg.wait_for_selector(".row")
            assert "Nenhum alerta" in pg.inner_text("#panel")
            pg.click("#pause")
            Store(home).add_alert("regra", "novo", 5, 1, "recem_chegado", "d", 0.0, [])
            pg.wait_for_timeout(6000)
            assert "recem_chegado" not in pg.inner_text("#panel")
            pg.click("#pause")
            pg.wait_for_selector("text=recem_chegado", timeout=5000)
            br.close()
    finally:
        server.shutdown(); server.server_close()
