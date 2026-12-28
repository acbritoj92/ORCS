"""Feed de reputação OPT-IN: desligado por padrão, sinal fraco, falha sem sinal novo.

Nenhum teste usa rede externa: feed sintético em arquivo local (file://) e num
servidor HTTP local efêmero em 127.0.0.1.
"""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from orcs import reputation
from orcs.collector import ProcInfo
from orcs.containment import Containment
from orcs.reputation import ReputationError, ReputationFeed, parse_feed, validate_feed_url
from orcs.rules import Finding

ROOT = Path(__file__).resolve().parent.parent
BAD_IP = "45.155.204.10"          # IP público sintético do feed de teste (nunca acessado)
FEED_TEXT = f"""# lista sintética de teste
{BAD_IP}
45.155.205.0/24
192.168.1.50
10.0.0.0/8
0.0.0.0/0
127.0.0.1
linha-lixo
"""


def proc_with_remote(ip=BAD_IP, pid=4242, name="programa"):
    return ProcInfo(pid=pid, name=name, exe="/usr/bin/programa", cmdline="programa",
                    username="u", cpu=1.0, mem_pct=1.0, n_conns=1, n_remote_ips=1,
                    n_threads=1, remote_ports=[443], create_time=1000.0,
                    conns=[("ESTABLISHED", "192.168.1.2", 51000, ip, 443)])


def loaded_feed(tmp_path, clock=None):
    feed = ReputationFeed(tmp_path, url="https://feed.exemplo/lista.txt",
                          fetcher=lambda url: FEED_TEXT,
                          now_fn=(lambda: clock[0]) if clock else None)
    assert feed.refresh(force=True)
    return feed


# ------------------------------------------------------------------ padrão desligado
def test_disabled_by_default_and_never_fetches(tmp_path, monkeypatch):
    monkeypatch.delenv("ORCS_REPUTATION_FEED_URL", raising=False)
    feed = reputation.from_config(tmp_path, env={})
    assert not feed.enabled
    assert feed.refresh(force=True) is False
    assert feed.contains(BAD_IP) is False
    assert feed.findings_for(proc_with_remote()) == []
    assert not (tmp_path / reputation.CACHE_NAME).exists()


def test_agent_without_config_has_feed_disabled(tmp_path, monkeypatch):
    monkeypatch.delenv("ORCS_REPUTATION_FEED_URL", raising=False)
    from orcs.agent import Agent
    from orcs.store import Store
    ag = Agent(store=Store(tmp_path))
    assert not ag.reputation.enabled
    assert all(f.rule != reputation.RULE for f in ag._findings_for(proc_with_remote()))


# ------------------------------------------------------------------ leitura/parse
def test_parse_discards_private_loopback_and_wide_networks():
    data = parse_feed(FEED_TEXT)
    assert BAD_IP in data.ips
    assert "192.168.1.50" not in data.ips
    assert "127.0.0.1" not in data.ips
    assert [str(n) for n in data.networks] == ["45.155.205.0/24"]   # /8 e /0 fora
    assert data.discarded >= 4


def test_parse_empty_or_garbage_feed_is_broken():
    with pytest.raises(ReputationError):
        parse_feed("# só comentário\nlixo\n192.168.0.1\n")


def test_url_rules():
    assert validate_feed_url("https://feed.exemplo/lista.txt")
    assert validate_feed_url("http://127.0.0.1:8765/lista.txt")
    assert validate_feed_url("file:///tmp/lista.txt")
    for bad in ("http://feed.exemplo/lista.txt", "https://user:senha@feed.exemplo/x",
                "ftp://feed.exemplo/x", "", "feed.exemplo/lista.txt"):
        with pytest.raises(ReputationError):
            validate_feed_url(bad)


# ------------------------------------------------------------------ cache/TTL/falha
def test_cache_roundtrip_and_ttl_expiry(tmp_path):
    clock = [1_700_000_000.0]
    feed = loaded_feed(tmp_path, clock)
    assert feed.contains(BAD_IP)
    assert feed.contains("45.155.205.77")          # dentro da rede /24 do feed
    assert not feed.contains("45.155.206.77")
    assert not feed.contains("192.168.1.50")       # privado nunca consta
    cache = tmp_path / reputation.CACHE_NAME
    assert oct(os.stat(cache).st_mode & 0o777) == "0o600"
    doc = json.loads(cache.read_text())
    assert "url" not in doc and doc["url_sha256"]

    # nova instância lê o cache dentro do TTL, sem baixar nada
    def boom(url):
        raise AssertionError("não deveria baixar com cache válido")
    feed2 = ReputationFeed(tmp_path, url="https://feed.exemplo/lista.txt",
                           fetcher=boom, now_fn=lambda: clock[0])
    assert feed2.contains(BAD_IP)

    # cache vencido não sinaliza; renovação que falha descarta a lista (só log)
    clock[0] += 25 * 3600
    assert not feed2.contains(BAD_IP)
    feed2.fetcher = lambda url: (_ for _ in ()).throw(OSError("sem rede"))
    assert feed2.refresh() is False
    assert feed2.data is None and "sem rede" in feed2.last_error
    assert feed2.findings_for(proc_with_remote()) == []


def test_broken_feed_keeps_valid_cache_until_ttl(tmp_path):
    clock = [1_700_000_000.0]
    feed = loaded_feed(tmp_path, clock)
    feed.fetcher = lambda url: "lixo sem ip nenhum"
    assert feed.refresh(force=True) is True        # cache válido continua
    assert feed.contains(BAD_IP)
    clock[0] += 25 * 3600
    assert feed.refresh(force=True) is False       # venceu e o feed segue quebrado
    assert not feed.contains(BAD_IP)


def test_cache_of_another_url_is_ignored(tmp_path):
    loaded_feed(tmp_path)
    other = ReputationFeed(tmp_path, url="https://outro.exemplo/lista.txt",
                           fetcher=lambda url: (_ for _ in ()).throw(OSError("x")))
    assert other.data is None and not other.contains(BAD_IP)


# ------------------------------------------------------------------ arquivo e HTTP locais
def test_file_feed_and_cli(tmp_path):
    feed_file = tmp_path / "lista.txt"
    feed_file.write_text(FEED_TEXT)
    home = tmp_path / "home"
    url = feed_file.as_uri()
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    env.pop("ORCS_REPUTATION_FEED_URL", None)

    def cli(*args):
        return subprocess.run([sys.executable, "-m", "orcs", *args], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=60)

    p = cli("reputation", "status", "--home", str(home))
    assert p.returncode == 0 and "DESLIGADO" in p.stdout
    p = cli("reputation", "update", "--home", str(home), "--feed", url)
    assert p.returncode == 0 and "renovado" in p.stdout, p.stderr
    p = cli("reputation", "check", BAD_IP, "--home", str(home), "--feed", url)
    assert p.returncode == 0 and "CONSTA" in p.stdout
    p = cli("reputation", "check", "45.155.206.77", "--home", str(home), "--feed", url)
    assert p.returncode == 0 and "não consta" in p.stdout
    p = cli("reputation", "check", BAD_IP, "--home", str(home),
            "--feed", "http://feed.exemplo/lista.txt")
    assert p.returncode == 2                        # http fora de loopback: uso recusado


def test_local_http_feed(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = FEED_TEXT.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/lista.txt"
        feed = ReputationFeed(tmp_path, url=url)
        assert feed.refresh(force=True)
        assert feed.contains(BAD_IP)
    finally:
        server.shutdown()


def test_oversized_feed_is_refused(tmp_path):
    feed = ReputationFeed(tmp_path, url="https://feed.exemplo/x",
                          fetcher=lambda url: FEED_TEXT)
    # fetch_feed com teto pequeno, via opener falso: sem rede
    class Resp:
        def read(self, n):
            return b"x" * n
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    class Opener:
        def open(self, req, timeout=None):
            return Resp()
    with pytest.raises(ReputationError):
        reputation.fetch_feed("https://feed.exemplo/x", max_bytes=10, opener=Opener())
    assert feed.data is None


# ------------------------------------------------------------------ contenção
def test_feed_alone_never_decides_containment(tmp_path):
    feed = loaded_feed(tmp_path)
    findings = feed.findings_for(proc_with_remote())
    assert len(findings) == 1 and findings[0].severity == 3
    for mode in ("balanced", "max"):
        assert Containment(mode).observe(findings) is None
    # vários processos com o mesmo IP do feed também não decidem (sem sinal grave)
    many = [Finding(reputation.RULE, 3, pid, "p", "d", remotes=(BAD_IP,))
            for pid in (1, 2, 3)]
    assert Containment("max").observe(many) is None


def test_feed_corroborates_score_but_never_suspension(tmp_path):
    feed = loaded_feed(tmp_path)
    f_feed = feed.findings_for(proc_with_remote())[0]
    # feed (30) + regra grave sev4 (60) no mesmo processo = decisão da contenção
    grave = Finding("exe_apagado_com_rede", 4, 4242, "programa", "d", remotes=(BAD_IP,))
    dec = Containment("balanced").observe([f_feed, grave])
    assert dec is not None and dec.action in ("block", "isolate")
    # feed + sev5: bloqueia o IP, mas o feed NÃO corrobora suspensão do processo
    critico = Finding("shell_com_conexao", 5, 4242, "programa", "d", remotes=(BAD_IP,))
    dec = Containment("balanced").observe([f_feed, critico])
    assert dec is not None and dec.suspend == []
    # duas regras de verdade corroboram (comportamento antigo intacto)
    outra = Finding("possivel_beacon", 3, 4242, "programa", "d", remotes=(BAD_IP,))
    dec = Containment("balanced").observe([critico, outra])
    assert dec is not None and dec.suspend == [(4242, "programa")]


def test_agent_generates_alert_finding_only_when_enabled(tmp_path):
    from orcs.agent import Agent
    from orcs.store import Store
    feed = loaded_feed(tmp_path)
    ag = Agent(store=Store(tmp_path / "home"), reputation=feed)
    findings = [f for f in ag._findings_for(proc_with_remote()) if f.rule == reputation.RULE]
    assert len(findings) == 1 and findings[0].remotes == (BAD_IP,)
