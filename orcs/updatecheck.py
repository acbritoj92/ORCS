"""``orcs update-check``: só INFORMA se há versão nova. Não baixa, não executa nada.

Auto-atualização de verdade (baixar e trocar o próprio código) NÃO está implementada
de propósito: sem chave de assinatura de release nem infraestrutura de publicação
assinada, um atualizador automático seria um canal de execução remota esperando um
comprometimento. O desenho seguro completo — e o que falta para implementá-lo —
está em ``docs/auto-atualizacao.md``.

Este comando é manual/opt-in (nada roda sozinho no agente): consulta a API pública
de releases do GitHub do projeto, compara a tag mais recente com a versão instalada
e imprime o resultado com o link para o dono baixar e conferir por conta própria
(hash SHA-256 publicado na release, como já é o processo manual).
"""
from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass

RELEASES_API = "https://api.github.com/repos/acbritoj92/ORCS/releases/latest"
_RELEASE_URL_PREFIX = "https://github.com/acbritoj92/ORCS/"
MAX_RESPONSE_BYTES = 1024 * 1024
FETCH_TIMEOUT_S = 10.0
_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


class UpdateCheckError(Exception):
    """Consulta falhou ou a resposta não é uma release reconhecível."""


@dataclass
class UpdateInfo:
    current: str
    latest: str
    update_available: bool
    url: str = ""
    name: str = ""

    def as_dict(self) -> dict:
        return {"current": self.current, "latest": self.latest,
                "update_available": self.update_available,
                "url": self.url, "name": self.name}


def parse_version(text: str) -> tuple[int, int, int]:
    m = _TAG_RE.match((text or "").strip())
    if not m:
        raise UpdateCheckError(f"versão não reconhecida: {text!r} (esperado vX.Y.Z)")
    return tuple(int(g) for g in m.groups())


def evaluate(payload: dict, current: str) -> UpdateInfo:
    """Resposta da API -> veredito. Puro/testável, sem rede."""
    if not isinstance(payload, dict):
        raise UpdateCheckError("resposta da API não é um objeto JSON")
    tag = payload.get("tag_name")
    if not tag:
        raise UpdateCheckError("resposta da API sem tag_name (nenhuma release publicada?)")
    latest = parse_version(str(tag))
    installed = parse_version(current)
    url = str(payload.get("html_url") or "")
    if url and not url.startswith(_RELEASE_URL_PREFIX):
        url = ""        # link fora do repositório oficial não é divulgado como oficial
    return UpdateInfo(current=".".join(map(str, installed)),
                      latest=".".join(map(str, latest)),
                      update_available=latest > installed,
                      url=url, name=str(payload.get("name") or "")[:200])


def fetch_latest(*, timeout: float = FETCH_TIMEOUT_S, opener=None) -> dict:
    from . import __version__
    req = urllib.request.Request(RELEASES_API, headers={
        "User-Agent": f"ORCS/{__version__} (update-check manual)",
        "Accept": "application/vnd.github+json"})
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_fn(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
    except UpdateCheckError:
        raise
    except Exception as e:  # noqa: BLE001 - rede fora do ar vira mensagem, não traceback
        raise UpdateCheckError(f"não consegui consultar as releases ({type(e).__name__}: {e})") from e
    if len(raw) > MAX_RESPONSE_BYTES:
        raise UpdateCheckError("resposta da API maior que o teto esperado; ignorada")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise UpdateCheckError(f"resposta da API ilegível: {e}") from e


def check(current: str | None = None, *, fetcher=None) -> UpdateInfo:
    if current is None:
        from . import __version__
        current = __version__
    payload = fetcher() if fetcher else fetch_latest()
    return evaluate(payload, current)
