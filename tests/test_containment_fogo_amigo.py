"""Contenção sem fogo amigo (P0.1/P0.2 + melhoria 8 da revisão de 27/12/2026).

Cada teste aqui falharia no comportamento anterior:
  - um único achado sev 5 bloqueava o IP E suspendia o processo;
  - três sinais fracos de programas diferentes no mesmo IP de CDN somavam e todos
    os pids do grupo eram suspensos;
  - listener suspeito sem IP remoto pulava direto para isolamento total.
"""
import subprocess
import sys
import time

import psutil

from orcs import netrules, response
from orcs.collector import ProcInfo
from orcs.containment import Containment
from orcs.rules import Finding

CDN = "203.0.113.50"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def F(rule, sev, pid=10, name="x", remotes=(), create_time=None):
    f = Finding(rule, sev, pid, name, "d", tuple(remotes))
    if create_time is not None:
        f.create_time = create_time
    return f


# ---------------------------------------------------------------- P0.1: sev5 sozinho
def test_sev5_isolado_bloqueia_ip_mas_nao_suspende():
    c = Containment("balanced", clock=Clock())          # resposta graduada (padrão)
    d = c.observe([F("shell_com_conexao", 5, pid=7, name="socat", remotes=(CDN,))])
    assert d.action == "block" and d.remotes == (CDN,)  # bloqueio de IP graduado continua
    assert d.suspend == [] and d.suspend_identities == []


def test_should_auto_suspend_exige_corroboração():
    assert response.should_auto_suspend(5) is False             # gravidade sozinha: nunca
    assert response.should_auto_suspend(5, corroborated=True) is True
    assert response.should_auto_suspend(4, corroborated=True) is False


def test_sev5_com_segunda_regra_distinta_suspende():
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=7, name="bash", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=7, name="bash", remotes=(CDN,))])
    assert d.suspend == [(7, "bash")]


def test_sev5_persistindo_em_ciclos_distintos_suspende():
    clk = Clock()
    c = Containment("balanced", clock=clk)
    d1 = c.observe([F("shell_com_conexao", 5, pid=7, name="nc", remotes=(CDN,))])
    assert d1.action == "block" and d1.suspend == []
    clk.t += 5                                          # ciclo seguinte, mesmo achado
    d2 = c.observe([F("shell_com_conexao", 5, pid=7, name="nc", remotes=(CDN,))])
    assert d2.suspend == [(7, "nc")]
    clk.t += 5                                          # mesmo episódio não suspende de novo
    d3 = c.observe([F("shell_com_conexao", 5, pid=7, name="nc", remotes=(CDN,))])
    assert d3.suspend == []


def test_segunda_regra_depois_da_decisao_ainda_corrobora():
    clk = Clock()
    c = Containment("balanced", clock=clk)
    assert c.observe([F("shell_com_conexao", 5, pid=7, name="bash", remotes=(CDN,))]).suspend == []
    clk.t += 5
    # a evidência sev5 já foi consumida pelo bloqueio; a regra nova corrobora mesmo assim
    d = c.observe([F("porta_suspeita", 3, pid=7, name="bash", remotes=(CDN,))])
    assert d is not None and d.suspend == [(7, "bash")]


def test_mesma_regra_repetida_no_mesmo_ciclo_nao_corrobora():
    d = Containment("balanced", clock=Clock()).observe(
        [F("shell_com_conexao", 5, pid=7, name="socat", remotes=(CDN,))] * 5)
    assert d.suspend == []


def test_max_sev4_sozinho_nao_suspende_mas_corroborado_sim():
    d = Containment("max", clock=Clock()).observe(
        [F("exe_apagado_com_rede", 4, pid=8, name="k", remotes=(CDN,))])
    assert d.action == "block" and d.suspend == []
    d = Containment("max", clock=Clock()).observe([
        F("exe_apagado_com_rede", 4, pid=8, name="k", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=8, name="k", remotes=(CDN,))])
    assert d.suspend == [(8, "k")]


def test_balanced_sev4_corroborado_nao_suspende_sem_sev5():
    d = Containment("balanced", clock=Clock()).observe([
        F("exe_apagado_com_rede", 4, pid=8, name="k", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=8, name="k", remotes=(CDN,))])
    assert d is not None and d.suspend == []            # decide a rede, não suspende


# ---------------------------------------------------------------- P0.2: grupo por IP
def test_tres_sinais_fracos_de_programas_diferentes_no_mesmo_ip_nao_decidem():
    # três programas inocentes falando com o mesmo IP de CDN: 30+30+30 somava 90 e suspendia todos
    d = Containment("balanced", clock=Clock()).observe([
        F("porta_suspeita", 3, pid=1, name="a", remotes=(CDN,)),
        F("exec_em_pasta_suspeita", 3, pid=2, name="b", remotes=(CDN,)),
        F("lolbin_com_rede", 3, pid=3, name="c", remotes=(CDN,))])
    assert d is None


def test_grupo_por_ip_bloqueia_so_o_ip_sem_suspender_ninguem():
    # soma entre processos distintos não isola tudo nem suspende quem entrou pelo IP;
    # e o bloqueio é só do IP do grupo (o outro IP de um item não entra)
    d = Containment("balanced", clock=Clock()).observe([
        F("exe_apagado_com_rede", 4, pid=1, name="a", remotes=(CDN, "198.51.100.9")),
        F("porta_suspeita", 3, pid=2, name="b", remotes=(CDN,)),
        F("lolbin_com_rede", 3, pid=3, name="c", remotes=(CDN,))])
    assert d.action == "block" and not d.isolate
    assert d.remotes == (CDN,)
    assert d.suspend == []
    # sev5 de um + fracos de outros no mesmo IP (160 somados): bloqueia, não isola, não suspende
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=1, name="socat", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=2, name="b", remotes=(CDN,)),
        F("lolbin_com_rede", 3, pid=3, name="c", remotes=(CDN,))])
    assert d.action == "block" and not d.isolate and d.suspend == []


def test_grupo_por_ip_com_ancora_grave_bloqueia_sem_suspender():
    d = Containment("balanced", clock=Clock()).observe([
        F("exe_apagado_com_rede", 4, pid=1, name="a", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=2, name="b", remotes=(CDN,)),
        F("lolbin_com_rede", 3, pid=3, name="c", remotes=(CDN,))])
    assert d.action == "block" and d.remotes == (CDN,) and d.suspend == []


def test_no_grupo_por_ip_so_suspende_quem_tem_evidencia_propria_corroborada():
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=1, name="bash", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=1, name="bash", remotes=(CDN,)),   # corroboração própria do pid 1
        F("lolbin_com_rede", 3, pid=2, name="b", remotes=(CDN,)),
        F("exec_em_pasta_suspeita", 3, pid=3, name="c", remotes=(CDN,))])
    assert d.suspend == [(1, "bash")]                   # pid 2 e 3, só pelo IP, ficam de fora


def test_evidencia_forte_do_mesmo_processo_nao_e_rebaixada_pelo_grupo_por_ip():
    # sev5+sev4 do mesmo processo = 160: isola na graduada, mesmo com inocente no mesmo IP
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=1, name="bash", remotes=(CDN,)),
        F("exe_apagado_com_rede", 4, pid=1, name="bash", remotes=(CDN,)),
        F("porta_suspeita", 3, pid=2, name="b", remotes=(CDN,))])
    assert d.action == "isolate" and d.suspend == [(1, "bash")]


# ---------------------------------------------------------------- identidade (pid, create_time)
def test_mesmo_pid_com_create_time_diferente_nao_soma_nem_corrobora():
    # PID reaproveitado: sev5 do processo antigo + sev4 do novo não são o mesmo alvo
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=7, name="bash", remotes=(CDN,), create_time=100.0),
        F("exe_apagado_com_rede", 4, pid=7, name="bash", remotes=(CDN,), create_time=200.0)])
    assert d.suspend == [] and d.action == "block"     # sem corroboração: ninguém suspenso
    d = Containment("balanced", clock=Clock()).observe([
        F("shell_com_conexao", 5, pid=7, name="bash", remotes=(CDN,), create_time=100.0),
        F("exe_apagado_com_rede", 4, pid=7, name="bash", remotes=(CDN,), create_time=100.0)])
    assert d.suspend == [(7, "bash")]
    assert d.suspend_identities == [(7, "bash", 100.0)]


def test_netrules_anexa_create_time_quando_disponivel():
    p = ProcInfo(pid=10, name="nc", exe="/usr/bin/nc", cmdline="nc", username="u", cpu=1.0,
                 mem_pct=0.5, n_conns=1, n_remote_ips=1, n_threads=1,
                 conns=[("ESTABLISHED", "10.0.0.2", 40000, CDN, 4444)])
    p.create_time = 12345.0
    f = netrules.evaluate(p)[0]
    assert f.rule == "shell_com_conexao" and f.create_time == 12345.0


def test_response_recusa_pid_reaproveitado_por_create_time():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        created = psutil.Process(p.pid).create_time()
        r = response.suspend(p.pid, expected_create_time=created - 3600)
        assert not r.ok and "create_time" in r.message
        assert psutil.Process(p.pid).status() != psutil.STATUS_STOPPED
        r = response.suspend(p.pid, expected_create_time=created)
        assert r.ok
        assert response.resume(p.pid).ok
    finally:
        try:
            psutil.Process(p.pid).resume()
        except Exception:
            pass
        p.kill(); p.wait()


# ---------------------------------------------------------------- P0.1: listener isolado
def test_listener_isolado_so_alerta_sem_isolar_nem_suspender():
    for resp in ("graduated", "isolate", "block"):
        d = Containment("balanced", clock=Clock(), response=resp).observe(
            [F("servico_oculto_escutando", 5, pid=3, name="nc")])
        assert d.action == "alert" and not d.isolate and d.suspend == [], resp
        assert "listener isolado" in d.reason
    d = Containment("max", clock=Clock()).observe(
        [F("servico_oculto_escutando", 4, pid=3, name="x")])
    assert d.action == "alert" and d.suspend == []


def test_listener_persistente_suspende_o_processo_sem_isolar_a_rede():
    clk = Clock()
    c = Containment("balanced", clock=clk)
    assert c.observe([F("servico_oculto_escutando", 5, pid=3, name="nc")]).suspend == []
    clk.t += 5
    d = c.observe([F("servico_oculto_escutando", 5, pid=3, name="nc")])
    assert d.action == "alert" and not d.isolate and d.suspend == [(3, "nc")]


def test_listener_com_corroboração_de_outra_regra_isola_e_suspende():
    d = Containment("balanced", clock=Clock()).observe([
        F("servico_oculto_escutando", 5, pid=3, name="nc"),
        F("comando_ofuscado", 4, pid=3, name="nc")])
    assert d.action == "isolate" and d.suspend == [(3, "nc")]
    # listener + conexão estabelecida do mesmo shell: bind shell em uso
    d = Containment("balanced", clock=Clock()).observe([
        F("servico_oculto_escutando", 5, pid=3, name="nc"),
        F("shell_com_conexao", 5, pid=3, name="nc", remotes=(CDN,))])
    assert d.suspend == [(3, "nc")] and d.action in ("block", "isolate")
