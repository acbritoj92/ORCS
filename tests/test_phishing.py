"""Módulo anti-phishing local: heurísticas de URL/e-mail, CLI e exit codes.

Casos legítimos usam domínios reais das marcas (sem rede: é só o texto) e
não podem virar phishing; casos maliciosos são sintéticos, um por heurística.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

from orcs.phishing import (  # noqa: E402
    LEGITIMO, PHISHING, SUSPEITO, analisar_eml, analisar_texto, analisar_url,
)


def codigos(resultado):
    return {s.codigo for s in resultado.sinais}


def cli(*args, home=None, input_text=None):
    cmd = [sys.executable, "-m", "orcs", *args]
    if home is not None:
        cmd += ["--home", str(home)]
    env = {k: v for k, v in os.environ.items() if k != "ORCS_HOME"}
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                          input=input_text, env=env, timeout=120)


# --------------------------------------------------------------- legítimos
def test_dominios_oficiais_das_marcas_sem_falso_positivo():
    for url in (
        "https://www.itau.com.br/conta",
        "https://www.bradesco.com.br/html/classic/index.shtm",
        "https://www.santander.com.br/",
        "https://www.bb.com.br/site/pra-voce",
        "https://www.caixa.gov.br/Paginas/home-caixa.aspx",
        "https://nubank.com.br/",
        "https://www.bancointer.com.br/",
        "https://picpay.com/",
        "https://www.mercadolivre.com.br/ofertas",
        "https://www.mercadopago.com.br/",
        "https://www.correios.com.br/",
        "https://accounts.google.com/signin",
        "https://mail.google.com/mail/u/0",
        "https://login.microsoftonline.com/common/oauth2",
        "https://outlook.live.com/mail/",
        "https://www.apple.com/br/",
        "https://www.amazon.com.br/dp/B0ABC12345",
        "https://www.paypal.com/br/home",
        "https://www.netflix.com/br/",
        "https://github.com/acbritoj92/ORCS",
        "https://raw.githubusercontent.com/x/y/main/README.md",
        "https://www.youtube.com/watch?v=abc123",
    ):
        r = analisar_url(url)
        assert r.veredito == LEGITIMO, (url, r.pontuacao, codigos(r))


def test_url_normal_e_dominio_solto_legitimos():
    for url in ("https://pt.wikipedia.org/wiki/Phishing",
                "https://www.gov.br/receitafederal/pt-br",
                "https://interlagos.com.br/",       # contém "inter", não é o banco
                "itau.com.br",
                "https://192.168.0.1/admin"):       # roteador de casa
        r = analisar_url(url)
        assert r.veredito == LEGITIMO, (url, r.pontuacao, codigos(r))


def test_http_sozinho_nao_condena():
    r = analisar_url("http://example.com/pagina")
    assert "sem_https" in codigos(r) and r.veredito == LEGITIMO


# --------------------------------------------------------------- maliciosos
def test_typosquatting_distancia_um():
    r = analisar_url("https://www.bradesko.com.br/login")
    assert "typosquatting" in codigos(r) and r.veredito == PHISHING
    r = analisar_url("https://goggle.com/")
    assert "typosquatting" in codigos(r) and r.veredito in (SUSPEITO, PHISHING)


def test_typosquatting_transposicao():
    r = analisar_url("https://iatu.com.br/")
    assert "typosquatting" in codigos(r)


def test_marca_disfarcada_com_leet():
    for url in ("https://paypa1.com/signin", "https://g00gle.com/"):
        r = analisar_url(url)
        assert "marca_disfarcada" in codigos(r) and r.veredito == PHISHING, url


def test_homografo_cirilico_e_punycode():
    r = analisar_url("https://pаypal.com/")          # 'а' cirílico
    assert "homografo" in codigos(r) and r.veredito == PHISHING
    r = analisar_url("https://xn--pypal-4ve.com/")   # mesmo, em punycode
    assert {"punycode", "homografo"} <= codigos(r) and r.veredito == PHISHING


def test_punycode_legitimo_no_maximo_suspeito():
    r = analisar_url("https://xn--mnchen-3ya.de/")   # münchen.de
    assert "punycode" in codigos(r) and r.veredito == SUSPEITO


def test_marca_no_dominio_alheio():
    r = analisar_url("https://secure.itau-seguro.xyz/login")
    assert "marca_no_dominio" in codigos(r) and r.veredito == PHISHING
    r = analisar_url("https://correios-entrega.top/rastreio")
    assert "marca_no_dominio" in codigos(r) and r.veredito == PHISHING


def test_marca_no_subdominio_de_dominio_alheio():
    r = analisar_url("https://itau.com.br.evil.com/login")
    assert "marca_no_subdominio" in codigos(r) and r.veredito == PHISHING


def test_marca_exata_em_outro_dominio():
    r = analisar_url("https://nubank.site/atualize")
    assert "marca_outro_dominio" in codigos(r) and r.veredito == PHISHING


def test_ip_publico_no_lugar_de_dominio():
    r = analisar_url("http://45.155.204.10/login")
    assert "ip_no_lugar_de_dominio" in codigos(r) and r.veredito == PHISHING
    r = analisar_url("https://45.155.204.10/login")
    assert r.veredito == SUSPEITO        # https+IP: suspeito, não condena sozinho


def test_ip_ofuscado():
    r = analisar_url("http://0x2d9bcc0a/login")
    assert "ip_ofuscado" in codigos(r)


def test_arroba_na_url():
    r = analisar_url("https://google.com@evil.example.com/")
    assert {"arroba_na_url", "marca_antes_do_arroba"} <= codigos(r)
    assert r.veredito == PHISHING


def test_encurtador_e_suspeito_nao_phishing():
    r = analisar_url("https://bit.ly/3abcXYZ")
    assert "encurtador" in codigos(r) and r.veredito == SUSPEITO


def test_tld_suspeito_e_porta_estranha():
    r = analisar_url("https://entrega-rapida.click:8080/rastreio")
    assert {"tld_suspeito", "porta_estranha"} <= codigos(r)
    assert r.veredito in (SUSPEITO, PHISHING)


def test_subdominios_hifens_digitos_e_url_longa():
    r = analisar_url("https://a.b.c.d.e.exemplo.com/login")
    assert "subdominios_excessivos" in codigos(r)
    r = analisar_url("https://atualize-sua-conta-agora1234.com/login")
    assert "hifens_excessivos" in codigos(r)
    r = analisar_url("https://conta123456.com/")
    assert "digitos_excessivos" in codigos(r)
    r = analisar_url("https://exemplo.com/" + "a" * 130)
    assert "url_muito_longa" in codigos(r)


def test_esquemas_perigosos_e_estranhos():
    assert analisar_url("javascript:alert(1)").veredito == PHISHING
    r = analisar_url("ftp://exemplo.com/arquivo")
    assert "esquema_estranho" in codigos(r)


def test_url_vazia_ou_malformada_nao_passa_como_legitima():
    assert analisar_url("").veredito != LEGITIMO
    assert analisar_url("https://[::1").veredito != LEGITIMO


# ------------------------------------------------------------------- texto
def test_texto_phishing_completo():
    r = analisar_texto(
        "URGENTE: sua conta será bloqueada hoje. Informe sua senha e o "
        "código de verificação em https://nubank.site/atualize")
    assert {"urgencia", "ameaca", "pede_senha_ou_codigo"} <= codigos(r)
    assert r.veredito == PHISHING


def test_texto_legitimo():
    r = analisar_texto(
        "Olá, seu extrato já está no app e em https://www.itau.com.br/conta. "
        "Não pedimos senha por e-mail.")
    assert r.veredito == LEGITIMO, (r.pontuacao, codigos(r))


def test_texto_pede_dados_bancarios():
    r = analisar_texto("Confirme seu CPF e o número do cartão para continuar.")
    assert "pede_dados_bancarios" in codigos(r)


# --------------------------------------------------------------------- eml
EML_LEGITIMO = """From: "Itau" <comunicados@itau.com.br>
Subject: Seu extrato esta disponivel
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Ola, seu extrato do mes ja esta disponivel no app e em
https://www.itau.com.br/conta . Nao pedimos senha por e-mail.
"""

EML_PHISHING = """From: "Itau Seguranca" <suporte@itau-seguro.xyz>
Reply-To: ajuda@outro-dominio.top
Subject: URGENTE: sua conta sera bloqueada
Authentication-Results: mx.exemplo; spf=fail dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BB"

--BB
Content-Type: text/html; charset=utf-8

<html><body><p>Prezado cliente, sua conta sera bloqueada hoje.
Informe sua senha e o codigo de verificacao imediatamente:</p>
<p><a href="https://secure.itau-seguro.xyz/login">https://www.itau.com.br</a></p>
</body></html>
--BB
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="extrato.pdf.exe"
Content-Transfer-Encoding: base64

TVo=
--BB--
"""


def test_eml_legitimo():
    r = analisar_eml(EML_LEGITIMO)
    assert r.veredito == LEGITIMO, (r.pontuacao, codigos(r))


def test_eml_phishing_todos_os_sinais():
    r = analisar_eml(EML_PHISHING)
    assert r.veredito == PHISHING
    assert {"remetente_finge_marca", "reply_to_divergente",
            "autenticacao_falhou", "ancora_divergente",
            "anexo_dupla_extensao", "pede_senha_ou_codigo",
            "ameaca", "urgencia"} <= codigos(r), codigos(r)
    # mesmo fato não conta duas vezes (remetente finge marca x domínio)
    assert not any(c.startswith("remetente:marca") for c in codigos(r))


def test_eml_anexo_executavel_e_macro():
    base = ("From: alguem@exemplo.com\nSubject: arquivo\n"
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n"
            "--B\nContent-Type: text/plain\n\nsegue anexo\n"
            "--B\nContent-Type: application/octet-stream\n"
            "Content-Disposition: attachment; filename=\"{nome}\"\n\nTVo=\n--B--\n")
    assert "anexo_executavel" in codigos(analisar_eml(base.format(nome="nota.scr")))
    assert "anexo_macro" in codigos(analisar_eml(base.format(nome="planilha.xlsm")))
    assert "anexo_compactado" in codigos(analisar_eml(base.format(nome="fotos.zip")))
    r = analisar_eml(base.format(nome="extrato.pdf"))
    assert not any(c.startswith("anexo_") for c in codigos(r))


def test_eml_remetente_oficial_nao_finge_marca():
    eml = EML_LEGITIMO.replace("comunicados@itau.com.br", "alertas@itau.com.br")
    assert "remetente_finge_marca" not in codigos(analisar_eml(eml))


# --------------------------------------------------------------------- CLI
def test_cli_url_legitima_exit_0():
    p = cli("phishing", "https://www.itau.com.br/conta")
    assert p.returncode == 0 and "provavelmente legítimo" in p.stdout


def test_cli_url_phishing_exit_1_com_sinais():
    p = cli("phishing", "https://secure.itau-seguro.xyz/login")
    assert p.returncode == 1 and "provavelmente phishing" in p.stdout
    assert "Itaú" in p.stdout


def test_cli_uso_invalido_exit_2():
    assert cli("phishing").returncode == 2
    assert cli("phishing", "https://exemplo.com", "--texto",
               input_text="oi").returncode == 2
    assert cli("phishing", "--eml", "/nao/existe.eml").returncode == 2
    assert cli("phishing", "--texto", input_text="  \n").returncode == 2


def test_cli_texto_stdin_e_json():
    p = cli("phishing", "--texto", "--json",
            input_text="Informe sua senha em https://nubank.site/atualize urgente")
    assert p.returncode == 1
    dados = json.loads(p.stdout)
    assert dados["veredito"] == "phishing" and dados["pontuacao"] >= 50
    assert dados["sinais"]


def test_cli_eml(tmp_path):
    arquivo = tmp_path / "suspeito.eml"
    arquivo.write_text(EML_PHISHING)
    assert cli("phishing", "--eml", str(arquivo)).returncode == 1
    arquivo.write_text(EML_LEGITIMO)
    assert cli("phishing", "--eml", str(arquivo)).returncode == 0


def test_cli_registrar_so_suspeito_ou_phishing(tmp_path):
    home = tmp_path / "estado"
    p = cli("phishing", "https://www.itau.com.br/conta", "--registrar", home=home)
    assert p.returncode == 0 and "nada registrado" in p.stdout
    p = cli("phishing", "https://secure.itau-seguro.xyz/login?token=segredo",
            "--registrar", home=home)
    assert p.returncode == 1 and "alerta registrado" in p.stdout
    from orcs.store import Store
    store = Store(home)
    try:
        alertas = store.recent_alerts(10)
    finally:
        store.close()
    assert len(alertas) == 1
    # id, ts, source, rule, severity, process, detail, score, verdict
    assert alertas[0][2] == "phishing" and alertas[0][3] == "cli_phishing"
    assert "itau-seguro.xyz" in alertas[0][6]
    assert "segredo" not in alertas[0][6]      # URL inteira/token não grava
