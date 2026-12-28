"""Feed de reputação de IPs — OPT-IN, desligado por padrão (v0.11.0).

Não há feed embutido nem endereço padrão: o ORCS só baixa alguma coisa se o dono
configurar explicitamente a URL (``--reputation-feed URL`` no ``run``/``scan`` ou
``ORCS_REPUTATION_FEED_URL``). Sem configuração, este módulo é um no-op e nenhuma
requisição de rede é feita.

Desenho de segurança (feed é dado de terceiro, pode estar errado ou envenenado):

- **Sinal fraco, nunca decisão sozinha.** IP no feed gera achado de gravidade 3
  (``ip_reputacao_ruim``): alerta e soma 30 pontos na contenção — abaixo de
  qualquer limiar (60 no ``max``, 90 no ``balanced``). Só com corroboração de
  outra regra a contenção existente pode bloquear/isolar, e o feed nem conta
  como corroboração para suspensão automática (ver ``containment.py``).
- **Falha = nenhum sinal novo.** Sem rede, feed quebrado/vazio ou cache vencido
  sem renovação: a lista em memória é descartada, fica só o log. Nunca se bloqueia
  com base em lista velha nem em download pela metade.
- **Cache local com TTL** (padrão 24 h) em ``reputation_cache.json`` (0600, escrita
  atômica). O cache guarda o hash da URL, não a URL (que pode conter chave).
- **Só IP público global.** Entradas privadas/loopback/reservadas/CGNAT são
  descartadas na leitura, assim como redes largas demais (``/0``..``/15`` no IPv4):
  um feed envenenado não consegue transformar a rede local — nem a internet
  inteira — em "suspeita".
- **Transporte fechado:** ``https://`` para qualquer host; ``http://`` só para
  loopback (teste/local); ``file://`` para arquivo que o próprio dono apontou.
  Credencial embutida na URL é recusada, redirecionamento para fora dessas regras
  é recusado, tamanho e tempo de download têm teto.

Formato aceito: texto, um IP ou CIDR por linha (``#``/``;`` comentam; colunas extras
após o primeiro campo são ignoradas) — o formato comum das listas abertas.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("orcs")

RULE = "ip_reputacao_ruim"
SEVERITY = 3
CACHE_NAME = "reputation_cache.json"
DEFAULT_TTL_S = 24 * 3600
MIN_TTL_S, MAX_TTL_S = 3600, 30 * 24 * 3600
MAX_FEED_BYTES = 5 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_NETWORKS = 10_000
FETCH_TIMEOUT_S = 10.0
RETRY_AFTER_FAIL_S = 3600.0
_MIN_PREFIX = {4: 16, 6: 32}     # rede mais larga que isto é recusada (anti-envenenamento)


class ReputationError(Exception):
    """Configuração inválida ou feed ilegível/quebrado."""


@dataclass
class FeedData:
    ips: frozenset = frozenset()
    networks: tuple = ()
    fetched_at: float = 0.0
    source_host: str = ""
    discarded: int = 0

    @property
    def size(self) -> int:
        return len(self.ips) + len(self.networks)


def _acceptable_ip(ip) -> bool:
    return bool(ip.is_global)


def _acceptable_network(net) -> bool:
    return (net.prefixlen >= _MIN_PREFIX[net.version]
            and bool(getattr(net, "is_global", False))
            and _acceptable_ip(net.network_address))


def parse_feed(text: str) -> FeedData:
    """Texto do feed -> IPs/redes aceitos. Levanta ReputationError se nada presta."""
    ips: set[str] = set()
    networks: list = []
    discarded = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        token = line.split()[0].strip(",;")
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if _acceptable_network(net) and len(networks) < MAX_NETWORKS:
                    networks.append(net)
                else:
                    discarded += 1
            else:
                ip = ipaddress.ip_address(token)
                if _acceptable_ip(ip) and len(ips) < MAX_ENTRIES:
                    ips.add(str(ip))
                else:
                    discarded += 1
        except ValueError:
            discarded += 1
    if not ips and not networks:
        raise ReputationError("feed sem nenhum IP público válido "
                              f"({discarded} linha(s) descartada(s)); lista não aplicada")
    return FeedData(frozenset(ips), tuple(networks), discarded=discarded)


def validate_feed_url(url: str) -> str:
    """URL configurada pelo dono, dentro das regras de transporte do módulo."""
    url = (url or "").strip()
    if not url:
        raise ReputationError("URL do feed vazia")
    parts = urlsplit(url)
    if parts.username or parts.password:
        raise ReputationError("URL do feed com credencial embutida é recusada "
                              "(não guardo nem envio senha de feed)")
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost", "::1"):
        return url
    if parts.scheme == "file" and parts.path:
        return url
    raise ReputationError("URL do feed recusada: use https:// (http:// só em loopback, "
                          "file:// para arquivo local)")


class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_feed_url(newurl)      # levanta ReputationError se sair das regras
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_feed(url: str, *, timeout: float = FETCH_TIMEOUT_S,
               max_bytes: int = MAX_FEED_BYTES, opener=None) -> str:
    """Baixa o feed (teto de tamanho/tempo). Qualquer falha levanta exceção —
    quem chama decide, e a decisão é sempre 'nenhum sinal novo'."""
    validate_feed_url(url)
    from . import __version__
    req = urllib.request.Request(
        url, headers={"User-Agent": f"ORCS/{__version__} (feed de reputacao opt-in)",
                      "Accept": "text/plain, */*"})
    open_fn = opener.open if opener is not None else \
        urllib.request.build_opener(_RedirectGuard()).open
    with open_fn(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ReputationError(f"feed maior que o teto de {max_bytes} bytes; não aplicado")
    return raw.decode("utf-8", "replace")


@dataclass
class ReputationFeed:
    """Estado do feed para uma pasta de estado. ``url=None`` = desligado (padrão)."""
    home: Path
    url: str | None = None
    ttl_s: float = DEFAULT_TTL_S
    fetcher: object = None            # injetável p/ teste: fn(url) -> texto
    now_fn: object = None
    data: FeedData | None = field(default=None, repr=False)
    last_error: str = ""
    _next_try: float = 0.0

    def __post_init__(self):
        self.home = Path(self.home)
        self.ttl_s = min(max(float(self.ttl_s), MIN_TTL_S), MAX_TTL_S)
        self._now = self.now_fn or time.time
        if self.url:
            self.url = validate_feed_url(self.url)
            self._load_cache()

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    @property
    def cache_path(self) -> Path:
        return self.home / CACHE_NAME

    def _url_hash(self) -> str:
        return hashlib.sha256((self.url or "").encode()).hexdigest()

    # ------------------------------------------------------------------ cache
    def _load_cache(self) -> None:
        try:
            doc = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if doc.get("url_sha256") != self._url_hash():
                return                      # cache de outra URL: não é este feed
            fetched_at = float(doc["fetched_at"])
            if self._now() - fetched_at > self.ttl_s:
                return                      # vencido: não sinaliza com lista velha
            text = "\n".join(doc.get("entries") or [])
            data = parse_feed(text)
            data.fetched_at = fetched_at
            data.source_host = str(doc.get("source_host") or "")
            self.data = data
        except (OSError, ValueError, KeyError, TypeError, ReputationError):
            self.data = None                # cache ilegível = sem lista, sem drama

    def _save_cache(self, data: FeedData) -> None:
        entries = sorted(data.ips) + [str(n) for n in data.networks]
        doc = {"url_sha256": self._url_hash(), "fetched_at": data.fetched_at,
               "source_host": data.source_host, "entries": entries}
        self.home.mkdir(parents=True, exist_ok=True)
        tmp = self.home / f".{CACHE_NAME}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(doc, ensure_ascii=False))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.cache_path)
        finally:
            tmp.unlink(missing_ok=True)

    # ------------------------------------------------------------------ uso
    def _expired(self) -> bool:
        return self.data is None or self._now() - self.data.fetched_at > self.ttl_s

    def refresh(self, *, force: bool = False) -> bool:
        """Renova se vencido (ou ``force``). True se há lista válida ao final.

        Falha de rede/feed quebrado: log + ``last_error``; se a lista em memória
        já venceu, ela é DESCARTADA (nenhum sinal novo a partir de lista velha);
        se ainda está dentro do TTL, continua valendo até vencer."""
        if not self.enabled:
            return False
        now = self._now()
        if not force and not self._expired():
            return True
        if not force and now < self._next_try:
            return not self._expired()
        try:
            text = self.fetcher(self.url) if self.fetcher else fetch_feed(self.url)
            data = parse_feed(text)
        except Exception as e:  # noqa: BLE001 - feed quebrado nunca derruba o agente
            self.last_error = f"{type(e).__name__}: {e}"
            self._next_try = now + RETRY_AFTER_FAIL_S
            if self._expired():
                self.data = None
            log.warning("feed de reputação: renovação falhou (%s); %s", self.last_error,
                        "sem lista válida, nenhum sinal novo" if self.data is None
                        else "mantendo a lista em cache até o TTL vencer")
            return self.data is not None
        data.fetched_at = now
        data.source_host = urlsplit(self.url).hostname or "arquivo local"
        self.data = data
        self.last_error = ""
        self._next_try = 0.0
        try:
            self._save_cache(data)
        except OSError as e:
            log.warning("feed de reputação: não gravei o cache (%s); lista vale em memória", e)
        log.info("feed de reputação renovado: %d IP(s)/rede(s) de %s (%d descartado(s))",
                 data.size, data.source_host, data.discarded)
        return True

    def contains(self, ip_text: str) -> bool:
        """O IP consta da lista válida (dentro do TTL)? Desligado/vencido = False."""
        if not self.enabled or self.data is None or self._expired():
            return False
        try:
            ip = ipaddress.ip_address(str(ip_text).strip())
        except ValueError:
            return False
        if not _acceptable_ip(ip):
            return False
        if str(ip) in self.data.ips:
            return True
        return any(ip.version == net.version and ip in net for net in self.data.networks)

    def findings_for(self, proc) -> list:
        """Achados (gravidade 3) para IPs remotos do processo que constam do feed."""
        if not self.enabled or self.data is None or self._expired():
            return []
        from .rules import Finding
        remotes = []
        for conn in getattr(proc, "conns", None) or []:
            try:
                rip = conn[3]
            except (TypeError, IndexError):
                continue
            if rip and rip not in remotes:
                remotes.append(rip)
        out = []
        for rip in remotes[:20]:
            if self.contains(rip):
                out.append(Finding(
                    RULE, SEVERITY, proc.pid, proc.name,
                    f"IP remoto {rip} consta do feed de reputação configurado "
                    f"({self.data.source_host}); sinal fraco, não é prova sozinho",
                    remotes=(rip,)))
                if len(out) >= 5:
                    break
        return out

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "source_host": (urlsplit(self.url).hostname or "arquivo local") if self.url else "",
            "entries": self.data.size if self.data else 0,
            "fetched_at": self.data.fetched_at if self.data else None,
            "ttl_s": self.ttl_s,
            "expired": self._expired() if self.enabled else None,
            "last_error": self.last_error,
        }


def from_config(home, url: str | None = None, ttl_s: float | None = None,
                *, env=None) -> ReputationFeed:
    """Feed a partir da flag (prioridade) ou do ambiente. Sem nenhum dos dois: desligado."""
    env = os.environ if env is None else env
    url = url or env.get("ORCS_REPUTATION_FEED_URL") or None
    if ttl_s is None:
        raw = env.get("ORCS_REPUTATION_TTL_HOURS")
        try:
            ttl_s = float(raw) * 3600 if raw else DEFAULT_TTL_S
        except ValueError:
            ttl_s = DEFAULT_TTL_S
    return ReputationFeed(Path(home), url=url, ttl_s=ttl_s)
