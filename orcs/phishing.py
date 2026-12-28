"""Análise local de URL/e-mail suspeito (anti-phishing heurístico).

Tudo roda nesta máquina: nenhuma requisição de rede, nenhum feed externo,
nenhum dado sai daqui. A análise é só sobre o texto da URL/e-mail — o link
nunca é seguido e anexo nunca é executado nem extraído.

É heurística explicável: cada sinal tem código, pontos e descrição em pt-BR,
e o veredito é a soma dos pontos. Isso erra nos dois sentidos — um domínio
novo e legítimo pode parecer suspeito, e um phishing bem feito pode passar.
Não substitui filtro de e-mail, antivírus nem o bom senso de conferir o
domínio antes de digitar senha.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

# Vereditos (chave estável p/ scripts/JSON, rótulo p/ gente).
LEGITIMO, SUSPEITO, PHISHING = "legitimo", "suspeito", "phishing"
ROTULOS = {
    LEGITIMO: "provavelmente legítimo",
    SUSPEITO: "suspeito",
    PHISHING: "provavelmente phishing",
}
LIMIAR_SUSPEITO = 25
LIMIAR_PHISHING = 50


@dataclass
class Sinal:
    codigo: str
    pontos: int
    descricao: str


@dataclass
class Resultado:
    alvo: str                       # o que foi analisado (URL, "e-mail", "texto")
    sinais: list[Sinal] = field(default_factory=list)

    @property
    def pontuacao(self) -> int:
        return min(100, sum(s.pontos for s in self.sinais))

    @property
    def veredito(self) -> str:
        p = self.pontuacao
        if p >= LIMIAR_PHISHING:
            return PHISHING
        if p >= LIMIAR_SUSPEITO:
            return SUSPEITO
        return LEGITIMO

    def add(self, codigo: str, pontos: int, descricao: str) -> None:
        if pontos > 0 and all(s.codigo != codigo for s in self.sinais):
            self.sinais.append(Sinal(codigo, pontos, descricao))

    def absorver(self, outro: "Resultado", teto: int, prefixo: str,
                 ignorar: tuple[str, ...] = ()) -> None:
        """Soma os sinais de uma sub-análise (ex.: um link dentro do e-mail),
        com teto para um único link não dominar o veredito do e-mail inteiro.
        ``ignorar`` evita contar duas vezes o mesmo fato (ex.: remetente que
        finge a marca + domínio do remetente com a marca)."""
        restante = teto
        for s in sorted(outro.sinais, key=lambda x: -x.pontos):
            if s.codigo.startswith(ignorar):
                continue
            if restante <= 0:
                break
            pontos = min(s.pontos, restante)
            self.add(f"{prefixo}:{s.codigo}", pontos, f"({prefixo}) {s.descricao}")
            restante -= pontos

    def para_dict(self) -> dict:
        return {
            "alvo": self.alvo,
            "veredito": self.veredito,
            "rotulo": ROTULOS[self.veredito],
            "pontuacao": self.pontuacao,
            "sinais": [{"codigo": s.codigo, "pontos": s.pontos,
                        "descricao": s.descricao} for s in self.sinais],
        }


def formatar(resultado: Resultado) -> str:
    linhas = [
        f"Alvo: {resultado.alvo}",
        f"Veredito: {ROTULOS[resultado.veredito]} "
        f"(pontuação {resultado.pontuacao}/100)",
    ]
    if resultado.sinais:
        linhas.append("Sinais encontrados:")
        for s in sorted(resultado.sinais, key=lambda x: -x.pontos):
            linhas.append(f"  +{s.pontos:>3}  {s.descricao}")
    else:
        linhas.append("Nenhum sinal suspeito encontrado.")
    linhas.append(
        "Análise local e heurística: pode errar. Confira o domínio antes de "
        "digitar senha ou código; na dúvida, abra o site/app oficial por conta própria.")
    return "\n".join(linhas)


# --------------------------------------------------------------------- marcas
# Lista curta e proposital: bancos/serviços BR e globais mais imitados.
# "generica" = palavra comum (caixa, inter, apple): sozinha ela pesa menos,
# para não condenar domínio legítimo que só usa a palavra.
@dataclass(frozen=True)
class Marca:
    nome: str                       # nome de exibição (remetente, texto)
    token: str                      # forma que aparece em domínio
    oficiais: tuple[str, ...]       # domínios registráveis oficiais
    generica: bool = False


MARCAS: tuple[Marca, ...] = (
    Marca("Itaú", "itau", ("itau.com.br", "itau.com")),
    Marca("Bradesco", "bradesco", ("bradesco.com.br", "bradesco.com")),
    Marca("Santander", "santander", ("santander.com.br", "santander.com")),
    Marca("Banco do Brasil", "bancodobrasil", ("bb.com.br", "bancodobrasil.com.br")),
    Marca("Caixa Econômica", "caixa", ("caixa.gov.br",), generica=True),
    Marca("Nubank", "nubank", ("nubank.com.br", "nu.com.br")),
    Marca("Banco Inter", "inter", ("bancointer.com.br", "inter.co"), generica=True),
    Marca("PicPay", "picpay", ("picpay.com",)),
    Marca("Mercado Livre", "mercadolivre", ("mercadolivre.com.br", "mercadolibre.com")),
    Marca("Mercado Pago", "mercadopago", ("mercadopago.com.br", "mercadopago.com")),
    Marca("Correios", "correios", ("correios.com.br",)),
    Marca("Serasa", "serasa", ("serasa.com.br",)),
    Marca("Receita Federal", "receitafederal", ("gov.br",)),
    Marca("Google", "google", ("google.com", "google.com.br")),
    Marca("Microsoft", "microsoft", ("microsoft.com",)),
    Marca("Apple", "apple", ("apple.com", "apple.com.br"), generica=True),
    Marca("Amazon", "amazon", ("amazon.com", "amazon.com.br")),
    Marca("PayPal", "paypal", ("paypal.com", "paypal.com.br")),
    Marca("Netflix", "netflix", ("netflix.com",)),
    Marca("Facebook", "facebook", ("facebook.com",)),
    Marca("Instagram", "instagram", ("instagram.com",)),
    Marca("WhatsApp", "whatsapp", ("whatsapp.com",)),
    Marca("LinkedIn", "linkedin", ("linkedin.com",)),
    Marca("GitHub", "github", ("github.com",)),
)
_OFICIAIS = {d for m in MARCAS for d in m.oficiais}

# Domínios legítimos conhecidos que contêm nome de marca ou são provedores
# grandes de e-mail/identidade — sem isto, login.microsoftonline.com e
# githubusercontent.com virariam "phishing" (falso positivo grave).
_CONHECIDOS_LEGITIMOS = {
    "microsoftonline.com", "live.com", "outlook.com", "hotmail.com",
    "office.com", "windows.com", "youtube.com", "gmail.com", "yahoo.com",
    "yahoo.com.br", "icloud.com", "me.com", "proton.me", "uol.com.br",
    "terra.com.br", "bol.com.br", "globo.com", "googleusercontent.com",
    "gstatic.com", "ytimg.com", "fbcdn.net", "whatsapp.net",
    "amazonaws.com", "paypalobjects.com", "githubusercontent.com",
    "santanderbank.com", "bradescoseguros.com.br", "nu.com.mx",
}
_SEM_SINAL_DE_MARCA = _OFICIAIS | _CONHECIDOS_LEGITIMOS

# Sufixos de dois níveis comuns (para achar o domínio registrável sem PSL).
_SUFIXOS_DUPLOS = {
    "com.br", "gov.br", "org.br", "net.br", "edu.br", "mil.br", "jus.br",
    "co.uk", "org.uk", "com.au", "com.ar", "com.mx", "com.co", "co.jp",
}
_TLDS_SUSPEITOS = {
    # TLDs baratos/grátis muito usados em phishing (não é prova sozinho).
    "zip", "mov", "top", "xyz", "click", "link", "online", "site", "fun",
    "icu", "buzz", "quest", "rest", "cfd", "sbs", "monster", "lol", "mom",
    "bar", "review", "trade", "webcam", "science", "party", "pw", "su",
    "tk", "ml", "ga", "cf", "gq", "beauty", "hair", "skin", "makeup",
    "boats", "yachts", "autos", "motorcycles",
}
_ENCURTADORES = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "encurtador.dev",
    "s.id", "shorte.st", "adf.ly", "bc.vc", "v.gd", "qr.ae", "trib.al",
}
_ISCA_NO_HOST = (
    "login", "seguro", "seguranca", "verificacao", "verificar", "atualize",
    "atualizacao", "senha", "bloqueada", "bloqueado", "desbloqueio",
    "confirmacao", "validacao", "recuperacao", "suporte", "atendimento",
    "secure", "verify", "signin", "account", "update", "confirm",
)

# Homógrafos comuns (cirílico/grego que imita latino) -> letra latina.
_CONFUNDIVEIS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w", "к": "k",
    "м": "m", "н": "h", "т": "t", "в": "b", "α": "a", "ε": "e", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ι": "i", "κ": "k", "ν": "v",
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a", "$": "s",
}


def _sem_acento(texto: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", texto)
                   if not unicodedata.combining(c))


def _normalizar_token(token: str) -> str:
    """Forma comparável: sem acento/hífen, homógrafos e leet viram a letra."""
    t = _sem_acento(token.lower())
    t = "".join(_CONFUNDIVEIS.get(c, c) for c in t)
    t = t.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", t)


def _distancia(a: str, b: str) -> int:
    """Levenshtein com transposição de vizinhos custando 1 (itau->iatu)."""
    if abs(len(a) - len(b)) > 2:
        return 3
    anterior = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        atual = [i]
        for j, cb in enumerate(b, 1):
            custo = min(anterior[j] + 1, atual[j - 1] + 1,
                        anterior[j - 1] + (ca != cb))
            if i > 1 and j > 1 and a[i - 2] == cb and ca == b[j - 2]:
                custo = min(custo, anterior[j - 1])  # transposição
            atual.append(custo)
        anterior = atual
    return anterior[-1]


def _registravel(host: str) -> tuple[str, str, list[str]]:
    """(domínio registrável, rótulo principal, subdomínios) sem Public Suffix List."""
    rotulos = [r for r in host.split(".") if r]
    if len(rotulos) >= 3 and ".".join(rotulos[-2:]) in _SUFIXOS_DUPLOS:
        return ".".join(rotulos[-3:]), rotulos[-3], rotulos[:-3]
    if len(rotulos) >= 2:
        return ".".join(rotulos[-2:]), rotulos[-2], rotulos[:-2]
    return host, host, []


def _scripts(texto: str) -> set[str]:
    scripts = set()
    for c in texto:
        if c.isalpha():
            nome = unicodedata.name(c, "")
            for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW",
                           "ARABIC", "CJK", "HIRAGANA", "KATAKANA", "HANGUL"):
                if nome.startswith(script):
                    scripts.add(script)
                    break
    return scripts


def _decodificar_punycode(host: str) -> str:
    partes = []
    for rotulo in host.split("."):
        if rotulo.startswith("xn--"):
            try:
                partes.append(rotulo.encode("ascii").decode("idna"))
                continue
            except (UnicodeError, ValueError):
                pass
        partes.append(rotulo)
    return ".".join(partes)


_REDES_PRIVADAS = tuple(ipaddress.ip_network(r) for r in
                        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                         "fc00::/7", "fe80::/10"))


# ------------------------------------------------------------------------ URL
def _sinais_de_marca(res: Resultado, host: str, registravel: str,
                     principal: str, subdominios: list[str]) -> None:
    if registravel in _SEM_SINAL_DE_MARCA or any(
            host == d or host.endswith("." + d) for d in _SEM_SINAL_DE_MARCA):
        return  # domínio oficial de alguma marca conhecida: sem sinal de imitação
    norm_principal = _normalizar_token(principal)
    tokens = [t for t in re.split(r"[-_]", principal) if t]
    tokens_norm = [_normalizar_token(t) for t in tokens]
    for marca in MARCAS:
        token = marca.token
        # Imitação exata disfarçada: paypa1, g00gle, itаu (cirílico), paypal.xyz
        if norm_principal == token:
            if principal.lower() == token:
                pontos = 30 if marca.generica else 50
                res.add("marca_outro_dominio", pontos,
                        f"usa o nome exato de {marca.nome} num domínio que não é "
                        f"o oficial ({', '.join(marca.oficiais)})")
            else:
                res.add("marca_disfarcada", 55,
                        f"imita {marca.nome} trocando letras por caracteres "
                        f"parecidos ({principal!r} lê-se como {token!r})")
            return
        # Marca como pedaço do domínio: itau-seguro.com, secure-paypal.xyz
        if token in tokens_norm or (len(token) >= 6 and token in norm_principal):
            pontos = 20 if marca.generica else 45
            res.add("marca_no_dominio", pontos,
                    f"o nome de {marca.nome} aparece dentro de um domínio que "
                    f"não é o oficial ({registravel})")
            return
        # Marca no subdomínio de domínio alheio: itau.com.br.evil.com
        for sub in subdominios:
            if _normalizar_token(sub) == token or (
                    len(token) >= 6 and token in _normalizar_token(sub)):
                pontos = 30 if marca.generica else 45
                res.add("marca_no_subdominio", pontos,
                        f"{marca.nome} aparece só no subdomínio; o domínio de "
                        f"verdade é {registravel}")
                return
        # Typosquatting: distância de edição pequena do nome da marca.
        if len(principal) >= 4 and len(token) >= 4:
            d = _distancia(norm_principal, token)
            if d == 1:
                pontos = 50 if len(token) >= 7 else 40 if len(token) >= 5 else 30
                res.add("typosquatting", pontos,
                        f"{principal!r} é quase {token!r} ({marca.nome}) com uma "
                        "letra trocada/faltando/sobrando — erro de digitação clássico de phishing")
                return
            if d == 2 and len(token) >= 7:
                res.add("typosquatting", 35,
                        f"{principal!r} lembra {token!r} ({marca.nome}) com duas "
                        "letras diferentes")
                return


def analisar_url(url: str) -> Resultado:
    """Analisa uma URL (ou domínio solto) sem acessá-la."""
    original = (url or "").strip()
    res = Resultado(alvo=original or "(vazio)")
    if not original:
        res.add("url_vazia", LIMIAR_SUSPEITO, "URL vazia: nada para analisar")
        return res
    texto = original
    tem_esquema = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", texto)) or \
        bool(re.match(r"^(data|javascript|vbscript|file):", texto, re.I))
    if not tem_esquema:
        texto = "https://" + texto
    try:
        partes = urlsplit(texto)
        host = (partes.hostname or "").lower().rstrip(".")
        porta = partes.port
    except ValueError:
        res.add("url_malformada", 40, "URL malformada (não dá para separar o domínio)")
        return res
    esquema = partes.scheme.lower()

    if esquema in ("data", "javascript", "vbscript"):
        res.add("esquema_perigoso", 55,
                f"esquema {esquema}: não é um site, é conteúdo/código embutido no link")
        return res
    if esquema not in ("http", "https"):
        res.add("esquema_estranho", 30,
                f"esquema {esquema!r} incomum para link de banco/serviço")
    elif esquema == "http":
        res.add("sem_https", 15,
                "sem HTTPS (http): a conversa não é cifrada; banco/serviço sério usa https")
    if not host:
        res.add("sem_dominio", 40, "URL sem domínio identificável")
        return res

    if partes.username or partes.password:
        usuario = unquote(partes.username or "")
        res.add("arroba_na_url", 35,
                "tem @ na URL: tudo antes do @ é enfeite, o site de verdade é o "
                f"que vem depois ({host})")
        if any(_normalizar_token(usuario.split(".")[0]) == m.token or
               m.token in _normalizar_token(usuario) for m in MARCAS):
            res.add("marca_antes_do_arroba", 20,
                    "o nome de uma marca conhecida aparece antes do @ para "
                    "parecer o site oficial")

    # IP no lugar de domínio (inclui formas ofuscadas: inteiro, hex, octal).
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if re.fullmatch(r"(0x[0-9a-f]+|\d{6,})", host) or \
                re.fullmatch(r"(0[0-7]+\.){3}0[0-7]+", host):
            res.add("ip_ofuscado", 45,
                    "endereço IP disfarçado de número estranho no lugar do domínio")
    if ip is not None:
        if ip.is_loopback or ip.is_link_local or any(
                ip in rede for rede in _REDES_PRIVADAS):
            res.add("ip_privado", 10,
                    "IP de rede local no lugar de domínio (comum em roteador/"
                    "impressora, estranho num link recebido)")
        else:
            res.add("ip_no_lugar_de_dominio", 35,
                    "IP público no lugar de domínio: serviço legítimo quase "
                    "sempre usa nome próprio")

    if porta is not None and not (esquema == "https" and porta == 443) \
            and not (esquema == "http" and porta == 80):
        res.add("porta_estranha", 20,
                f"porta {porta} incomum: site oficial responde na porta padrão")

    if len(original) > 120:
        res.add("url_muito_longa", 20,
                f"URL muito longa ({len(original)} caracteres), jeito comum de "
                "esconder o domínio de verdade")
    elif len(original) > 75:
        res.add("url_longa", 10, f"URL longa ({len(original)} caracteres)")

    if ip is None:
        _sinais_de_dominio(res, host, partes.path or "")
    return res


def _sinais_de_dominio(res: Resultado, host: str, caminho: str = "") -> None:
    registravel, principal, subdominios = _registravel(host)
    tld = host.rsplit(".", 1)[-1]

    if "xn--" in host:
        decodificado = _decodificar_punycode(host)
        res.add("punycode", 25,
                f"domínio em punycode (xn--): o nome real é {decodificado!r}; "
                "é o disfarce clássico de homógrafo")
        host_legivel = decodificado
    else:
        host_legivel = host
    scripts = _scripts(host_legivel)
    if len(scripts) > 1:
        res.add("homografo", 35,
                "mistura alfabetos no domínio (ex.: letra cirílica idêntica à "
                "latina) para imitar um nome conhecido")
    elif any(c in _CONFUNDIVEIS and not c.isascii() for c in host_legivel):
        res.add("homografo", 35,
                "caracteres de outro alfabeto que imitam letras latinas no domínio")

    if registravel in _ENCURTADORES:
        res.add("encurtador", 25,
                f"encurtador de link ({registravel}): não dá para ver o destino "
                "antes de clicar")
    if tld in _TLDS_SUSPEITOS:
        res.add("tld_suspeito", 20,
                f"terminação .{tld} barata/grátis, muito usada em phishing")
    if len(subdominios) > 4:
        res.add("subdominios_excessivos", 25,
                f"{len(subdominios)} subdomínios empilhados para empurrar o "
                "domínio de verdade para fora da tela")
    elif len(subdominios) > 2:
        res.add("subdominios_excessivos", 15,
                f"{len(subdominios)} subdomínios empilhados antes de {registravel}")
    hifens = 0 if principal.startswith("xn--") else principal.count("-")
    if hifens >= 3:
        res.add("hifens_excessivos", 15,
                f"{hifens} hífens no nome do domínio, padrão de domínio descartável")
    digitos = 0 if principal.startswith("xn--") else sum(
        c.isdigit() for c in principal)
    if digitos >= 4 or (len(principal) >= 6 and digitos / len(principal) > 0.4):
        res.add("digitos_excessivos", 15,
                "muitos dígitos no nome do domínio, padrão de domínio gerado em massa")
    if len(principal) > 25:
        res.add("dominio_muito_longo", 10,
                f"nome de domínio muito longo ({len(principal)} caracteres)")
    if "_" in host or "%" in host:
        res.add("caractere_estranho_no_host", 15,
                "caractere incomum (_ ou %) no domínio")
    iscas = [p for p in _ISCA_NO_HOST
             if p in _sem_acento(host_legivel.lower()).replace("-", "")]
    if iscas and registravel not in _SEM_SINAL_DE_MARCA:
        res.add("palavra_isca_no_host", 10,
                f"palavra de isca no domínio ({', '.join(sorted(set(iscas))[:3])}): "
                "site oficial não precisa anunciar 'seguro/login' no nome")
    _sinais_de_marca(res, host_legivel, registravel,
                     _registravel(host_legivel)[1], _registravel(host_legivel)[2])
    if caminho and registravel not in _SEM_SINAL_DE_MARCA:
        caminho_norm = _normalizar_token(unquote(caminho))
        for marca in MARCAS:
            if len(marca.token) >= 6 and marca.token in caminho_norm:
                res.add("marca_no_caminho", 15,
                        f"o nome de {marca.nome} aparece só no caminho da URL; "
                        f"o domínio é {registravel}")
                break


def analisar_dominio(dominio: str) -> Resultado:
    """Só o domínio (ex.: domínio do remetente), sem esquema/caminho."""
    res = Resultado(alvo=dominio)
    host = (dominio or "").strip().lower().rstrip(".")
    if host:
        _sinais_de_dominio(res, host)
    return res


# --------------------------------------------------------------------- e-mail
_URGENCIA = (
    "urgente", "imediatamente", "agora mesmo", "ultima chance", "ultimo aviso",
    "prazo final", "vence hoje", "expira hoje", "acao necessaria",
    "regularize ja", "nao ignore", "responda em 24", "em ate 24 horas",
    "urgent", "immediately", "act now", "final notice", "expires today",
)
_AMEACA = (
    "conta sera bloqueada", "conta bloqueada", "sera suspensa", "sera cancelada",
    "perdera o acesso", "acesso sera bloqueado", "cartao sera bloqueado",
    "nome negativado", "sera encerrada", "bloqueio definitivo",
    "account will be suspended", "account has been locked", "will be closed",
)
_PEDE_SENHA = (
    "informe sua senha", "digite sua senha", "confirme sua senha",
    "informe o codigo", "digite o codigo", "codigo de verificacao",
    "token de seguranca", "informe o token", "chave de seguranca",
    "senha do cartao", "enter your password", "verification code",
)
_PEDE_DADOS = (
    "dados bancarios", "numero do cartao", "codigo de seguranca do cartao",
    "cvv", "informe seu cpf", "confirme seu cpf", "dados do cartao",
    "atualize seus dados bancarios", "credit card number",
)
_ANEXOS_EXECUTAVEIS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".jse", ".vbs",
    ".vbe", ".wsf", ".wsh", ".ps1", ".msi", ".jar", ".hta", ".lnk", ".reg",
    ".cpl", ".gadget", ".application", ".xbap",
}
_ANEXOS_MACRO = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm"}
_ANEXOS_COMPACTADOS = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".ace"}
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def _contem(texto_norm: str, frases: tuple[str, ...]) -> list[str]:
    return [f for f in frases if f in texto_norm]


def _sinais_de_texto(res: Resultado, texto: str) -> None:
    norm = _sem_acento((texto or "").lower())
    if _contem(norm, _URGENCIA):
        res.add("urgencia", 15,
                "linguagem de urgência/pressa para você agir sem pensar")
    if _contem(norm, _AMEACA):
        res.add("ameaca", 20,
                "ameaça de bloqueio/cancelamento/perda de acesso")
    pede_senha = _contem(norm, _PEDE_SENHA)
    pede_dados = _contem(norm, _PEDE_DADOS)
    if pede_senha:
        res.add("pede_senha_ou_codigo", 35,
                "pede senha, código ou token — banco/serviço sério não pede "
                "isso por e-mail/link")
    if pede_dados:
        res.add("pede_dados_bancarios", 30 if not pede_senha else 10,
                "pede dados bancários/cartão/CPF")


def _sinais_dos_links(res: Resultado, urls: list[str]) -> None:
    vistos: set[str] = set()
    pior: Resultado | None = None
    for url in urls:
        url = url.rstrip(".,;:!?")
        if url in vistos:
            continue
        vistos.add(url)
        r = analisar_url(url)
        if pior is None or r.pontuacao > pior.pontuacao:
            pior = r
    if pior is not None and pior.pontuacao > 0:
        res.absorver(pior, teto=50, prefixo="link")


def analisar_texto(texto: str) -> Resultado:
    """Texto colado (e-mail copiado, mensagem): links + linguagem de isca."""
    res = Resultado(alvo="texto colado")
    _sinais_de_texto(res, texto)
    _sinais_dos_links(res, _URL_RE.findall(texto or ""))
    return res


class _LinksHTML(HTMLParser):
    """Coleta (href, texto âncora) sem executar nada."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._texto: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._texto = []

    def handle_data(self, data):
        if self._href is not None:
            self._texto.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._texto).strip()))
            self._href = None


def _dominio_de_endereco(endereco: str) -> str:
    _, addr = parseaddr(endereco or "")
    return addr.rsplit("@", 1)[-1].lower().rstrip(".") if "@" in addr else ""


def _marca_no_nome(nome: str) -> Marca | None:
    norm = _sem_acento((nome or "").lower())
    for marca in MARCAS:
        if _sem_acento(marca.nome.lower()) in norm or \
                re.search(rf"\b{re.escape(marca.token)}\b", norm):
            return marca
    return None


def _oficial_para(marca: Marca, dominio: str) -> bool:
    return any(dominio == d or dominio.endswith("." + d) for d in marca.oficiais)


def analisar_eml(dados: bytes | str) -> Resultado:
    """Arquivo .eml: cabeçalhos, corpo e nomes de anexos. Nada é executado,
    nenhum link é seguido, anexo não é extraído — só o nome dele é olhado."""
    if isinstance(dados, str):
        dados = dados.encode("utf-8", "replace")
    msg = BytesParser(policy=policy.default).parsebytes(dados)
    res = Resultado(alvo="e-mail (.eml)")

    remetente = str(msg.get("From", ""))
    nome_exibido, _ = parseaddr(remetente)
    dominio_remetente = _dominio_de_endereco(remetente)
    marca = _marca_no_nome(nome_exibido)
    if marca and dominio_remetente and not _oficial_para(marca, dominio_remetente):
        pontos = 25 if marca.generica else 45
        res.add("remetente_finge_marca", pontos,
                f"o remetente se apresenta como {marca.nome}, mas o endereço é "
                f"@{dominio_remetente} (oficial: {', '.join(marca.oficiais)})")
    if dominio_remetente:
        ja_contou_marca = any(s.codigo == "remetente_finge_marca"
                              for s in res.sinais)
        res.absorver(analisar_dominio(dominio_remetente), teto=50,
                     prefixo="remetente",
                     ignorar=("marca_", "typosquatting") if ja_contou_marca else ())

    for cabecalho, codigo, pontos, rotulo in (
            ("Reply-To", "reply_to_divergente", 20, "responder vai para outro domínio"),
            ("Return-Path", "return_path_divergente", 15, "o caminho de retorno é outro domínio")):
        outro = _dominio_de_endereco(str(msg.get(cabecalho, "")))
        if outro and dominio_remetente and outro != dominio_remetente and \
                _registravel(outro)[0] != _registravel(dominio_remetente)[0]:
            res.add(codigo, pontos,
                    f"{cabecalho} @{outro} difere do remetente "
                    f"@{dominio_remetente}: {rotulo}")

    autenticacao = _sem_acento(str(msg.get("Authentication-Results", "")).lower())
    falhas = [m for m in ("spf=fail", "dkim=fail", "dmarc=fail")
              if m in autenticacao.replace(" ", "")]
    if falhas:
        res.add("autenticacao_falhou", min(40, 25 * len(falhas)),
                f"autenticação do remetente falhou ({', '.join(falhas)}): o "
                "servidor que recebeu já desconfiou da origem")

    assunto = str(msg.get("Subject", ""))
    textos: list[str] = [assunto]
    urls: list[str] = []
    for parte in msg.walk():
        tipo = parte.get_content_type()
        nome_anexo = parte.get_filename()
        if nome_anexo:
            _sinal_de_anexo(res, nome_anexo)
            continue
        if tipo not in ("text/plain", "text/html"):
            continue
        try:
            conteudo = parte.get_content()
        except Exception:  # noqa: BLE001 - corpo ilegível não derruba a análise
            continue
        if not isinstance(conteudo, str):
            continue
        if tipo == "text/html":
            parser = _LinksHTML()
            try:
                parser.feed(conteudo)
            except Exception:  # noqa: BLE001 - HTML quebrado: segue com o texto
                pass
            for href, ancora in parser.links:
                if href.lower().startswith(("http://", "https://")):
                    urls.append(href)
                    _sinal_ancora_divergente(res, href, ancora)
            textos.append(re.sub(r"<[^>]+>", " ", conteudo))
        else:
            textos.append(conteudo)
            urls.extend(_URL_RE.findall(conteudo))

    _sinais_de_texto(res, "\n".join(textos))
    _sinais_dos_links(res, urls)
    return res


def _sinal_ancora_divergente(res: Resultado, href: str, ancora: str) -> None:
    """Texto do link mostra um domínio, o destino é outro."""
    ancora_limpa = ancora.strip().lower()
    m = re.search(r"(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})(?:/\S*)?$",
                  ancora_limpa)
    if not m:
        return
    dominio_mostrado = m.group(1).rstrip(".")
    try:
        destino = (urlsplit(href).hostname or "").lower()
    except ValueError:
        return
    if not destino:
        return
    if _registravel(dominio_mostrado)[0] != _registravel(destino)[0]:
        res.add("ancora_divergente", 45,
                f"o texto do link mostra {dominio_mostrado}, mas o destino "
                f"real é {destino}")


def _sinal_de_anexo(res: Resultado, nome: str) -> None:
    baixo = nome.lower().strip()
    partes = baixo.rsplit(".", 2)
    extensao = "." + partes[-1] if len(partes) > 1 else ""
    if len(partes) == 3 and "." + partes[1] in (
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt") \
            and extensao in _ANEXOS_EXECUTAVEIS | _ANEXOS_COMPACTADOS:
        res.add("anexo_dupla_extensao", 45,
                f"anexo {nome!r} com dupla extensão: parece documento, é "
                f"{extensao} — não abra")
    elif extensao in _ANEXOS_EXECUTAVEIS:
        res.add("anexo_executavel", 45,
                f"anexo executável {nome!r} ({extensao}): banco/serviço não "
                "manda programa por e-mail — não abra")
    elif extensao in _ANEXOS_MACRO:
        res.add("anexo_macro", 30,
                f"anexo {nome!r} com macro ({extensao}): documento que roda "
                "código ao abrir")
    elif extensao in _ANEXOS_COMPACTADOS:
        res.add("anexo_compactado", 20,
                f"anexo compactado/imagem de disco {nome!r} ({extensao}): "
                "jeito comum de esconder executável do filtro")
