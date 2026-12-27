"""Servidor local do painel. Só leitura, só este computador, só quem tem o token.

Defesas (cada uma tem teste):
  - Escuta SOMENTE em 127.0.0.1; não existe opção para mudar isso.
  - Token aleatório por execução (``secrets``), trocado por um cookie HttpOnly/SameSite=Strict.
    Comparação em tempo constante. O token não vai para nenhum log.
  - Host exato (``127.0.0.1:porta`` ou ``localhost:porta``): barra DNS rebinding.
  - ``Sec-Fetch-Site`` e ``Origin``: uma página de outro site não consegue ler o painel.
  - Só GET/HEAD; só duas rotas (``/`` e ``/api/state``); nada de arquivos do disco.
  - CSP com nonce por resposta, sem inline sem nonce, sem frames, sem conexões externas.
  - Nenhuma rota age sobre o sistema: o painel mostra, a linha de comando executa.
"""
from __future__ import annotations

import hmac
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .dashboard import Panel

COOKIE = "orcs_session"
HTML_PATH = Path(__file__).with_name("dashboard.html")
ALLOWED_FETCH_SITES = {"same-origin", "none"}


def _csp(nonce: str) -> str:
    return ("default-src 'none'; "
            f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'")


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def handle_error(self, request, client_address):   # cliente que some/manda lixo: sem trace
        pass


def make_server(panel: Panel, port: int = 0, token: str | None = None) -> tuple[_Server, str]:
    """Cria o servidor (ainda não atende). Devolve (servidor, token)."""
    token = token or secrets.token_urlsafe(24)
    template = HTML_PATH.read_text(encoding="utf-8")
    state = {"hosts": set()}

    class Handler(BaseHTTPRequestHandler):
        server_version = "ORCS"
        sys_version = ""
        timeout = 10
        protocol_version = "HTTP/1.1"

        # ------------------------------------------------------------ utilidades
        def log_message(self, fmt, *args):      # silencioso: a URL pode conter o token
            pass

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
            nonce_hdr = (extra or {}).pop("_csp", None)
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Content-Security-Policy", nonce_hdr or "default-src 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _text(self, code: int, msg: str, extra: dict | None = None):
            self._send(code, (msg + "\n").encode("utf-8"), "text/plain; charset=utf-8", extra)

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in state["hosts"]

        def _origin_ok(self) -> bool:
            site = self.headers.get("Sec-Fetch-Site")
            if site is not None and site not in ALLOWED_FETCH_SITES:
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in {f"http://{h}" for h in state["hosts"]}:
                return False
            return True

        def _cookie_ok(self) -> bool:
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE and hmac.compare_digest(value.encode(), token.encode()):
                    return True
            return False

        # ------------------------------------------------------------ métodos
        def do_GET(self):
            if not self._host_ok():
                return self._text(403, "host não permitido")
            if not self._origin_ok():
                return self._text(403, "origem não permitida")
            url = urlsplit(self.path)
            if url.path == "/":
                supplied = parse_qs(url.query).get("token", [""])[0]
                if supplied:
                    if not hmac.compare_digest(supplied.encode(), token.encode()):
                        return self._text(401, "token inválido")
                    return self._send(303, b"", "text/plain", {
                        "Location": "/",
                        "Set-Cookie": f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/"})
                if not self._cookie_ok():
                    return self._text(401, "acesso negado: abra o link completo impresso no terminal "
                                           "onde você iniciou o painel")
                nonce = secrets.token_urlsafe(18)
                page = template.replace("{{NONCE}}", nonce).encode("utf-8")
                return self._send(200, page, "text/html; charset=utf-8", {"_csp": _csp(nonce)})
            if url.path == "/api/state":
                if not self._cookie_ok():
                    return self._text(401, "acesso negado")
                try:
                    body = json.dumps(panel.state()).encode("utf-8")
                except Exception:  # noqa: BLE001 - nunca vazar caminhos/trace para o navegador
                    return self._text(500, "erro ao ler o estado")
                return self._send(200, body, "application/json; charset=utf-8")
            return self._text(404, "não encontrado")

        do_HEAD = do_GET

        def _not_allowed(self):
            self._text(405, "somente leitura", {"Allow": "GET, HEAD"})

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _not_allowed

    server = _Server(("127.0.0.1", port), Handler)
    p = server.server_address[1]
    state["hosts"] = {f"127.0.0.1:{p}", f"localhost:{p}"}
    return server, token


def serve(home, port: int = 8765, root=None) -> None:
    panel = Panel(home, root=root)
    try:
        server, token = make_server(panel, port)
    except OSError as e:
        print(f"não foi possível abrir a porta {port}: {e}", file=sys.stderr)
        sys.exit(1)
    p = server.server_address[1]
    print(f"Painel do ORCS (somente leitura): http://127.0.0.1:{p}/?token={token}")
    print("Só este computador consegue abrir. Ctrl+C para encerrar.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
