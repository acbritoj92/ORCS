"""Testes do isolamento de rede.

Parte 1: lógica e comandos gerados para Linux/Windows/macOS (modo simulado, sem tocar em nada).
Parte 2: teste REAL em namespace de rede descartável (precisa de root, unshare e nft/iptables).
"""
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from orcs import isolation as iso
from orcs.isolation import DryRunner, NetworkIsolator

ROOT = Path(__file__).resolve().parent.parent


def dry(tmp_path, os_name="linux", backend=None):
    r = DryRunner()
    return NetworkIsolator(tmp_path, os_name=os_name, runner=r, backend=backend), r


def flat(r):
    return [" ".join(c) for c in r.commands]


# ---------------------------------------------------------------- validação de entrada
def test_allow_list_is_validated(tmp_path):
    i, r = dry(tmp_path)
    for bad in ("1.2.3.4; rm -rf /", "$(reboot)", "não é ip", "999.1.1.1", "1.2.3.4 accept"):
        res = i.isolate(allow=[bad])
        assert not res.ok and "inválido" in res.message, bad
    assert r.commands == [], "nenhum comando pode rodar com entrada inválida"
    assert not i.is_active()


def test_allow_list_is_normalized():
    v4, v6 = iso.validate_allow(["192.168.1.10", "10.0.0.5/24", "2001:db8::1"])
    assert v4 == ["192.168.1.10/32", "10.0.0.0/24"] and v6 == ["2001:db8::1/128"]


# ---------------------------------------------------------------- Linux (nft)
def test_linux_nft_plan(tmp_path):
    i, r = dry(tmp_path)
    assert i.isolate(allow=["192.168.1.10", "2001:db8::1"]).ok
    cmds = flat(r)
    assert "nft add table inet orcs_isolation" in cmds
    assert any("input" in c and "priority -100" in c for c in cmds)
    # loopback liberado por endereço
    assert any("input ip saddr 127.0.0.0/8 ip daddr 127.0.0.0/8 accept" in c for c in cmds)
    assert any("input ip6 saddr ::1 ip6 daddr ::1 accept" in c for c in cmds)
    # liberados: entrada por origem, saída por destino
    assert any("input ip saddr 192.168.1.10/32 accept" in c for c in cmds)
    assert any("output ip daddr 192.168.1.10/32 accept" in c for c in cmds)
    assert any("output ip6 daddr 2001:db8::1/128 accept" in c for c in cmds)
    # o drop vem DEPOIS de todas as liberações (ordem importa)
    for chain in ("input", "output"):
        idx = [n for n, c in enumerate(cmds) if f"inet orcs_isolation {chain} " in c
               and "add rule" in c]
        assert "drop" in cmds[idx[-1]] and all("drop" not in cmds[n] for n in idx[:-1])
    assert any("forward counter drop" in c for c in cmds)
    # tudo vive na tabela própria: nunca mexe em tabelas do usuário
    assert not any(c.startswith("nft flush") or "delete table inet filter" in c for c in cmds)


def test_linux_iptables_plan(tmp_path):
    i, r = dry(tmp_path, backend="iptables")
    assert i.isolate(allow=["10.0.0.0/24"]).ok
    cmds = flat(r)
    assert "iptables -N ORCS_ISO_IN" in cmds and "ip6tables -N ORCS_ISO_OUT" in cmds
    assert "iptables -I INPUT 1 -j ORCS_ISO_IN" in cmds
    assert "iptables -A ORCS_ISO_OUT -d 10.0.0.0/24 -j ACCEPT" in cmds
    assert "iptables -A ORCS_ISO_IN -s 10.0.0.0/24 -j ACCEPT" in cmds
    assert "iptables -A ORCS_ISO_IN -j DROP" in cmds
    # restore remove só o que criou
    r2 = DryRunner()
    i2 = NetworkIsolator(tmp_path / "b", os_name="linux", runner=r2, backend="iptables")
    i2.plan_restore()
    plan = [" ".join(c) for c in i2.plan_restore()]
    assert "iptables -D INPUT -j ORCS_ISO_IN" in plan and "iptables -X ORCS_ISO_OUT" in plan
    assert not any(" -F INPUT" in c or " -F OUTPUT" in c or " -P " in c for c in plan)


# ---------------------------------------------------------------- Windows
def test_windows_plan(tmp_path):
    i, r = dry(tmp_path, os_name="windows")
    assert i.isolate(allow=["192.168.1.10"]).ok
    cmds = flat(r)
    export = next(n for n, c in enumerate(cmds) if c.startswith("netsh advfirewall export"))
    changing = [n for n, c in enumerate(cmds) if " set " in c or "add rule" in c]
    assert changing and export < min(changing)                      # backup ANTES de qualquer mudança
    assert all(c.startswith("netsh advfirewall firewall delete rule") for c in cmds[:export])
    assert "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound" in cmds
    assert any("add rule name=ORCS_ISOLATION_ALLOW_OUT_0 dir=out action=allow "
               "remoteip=192.168.1.10/32" in c for c in cmds)
    plan = [" ".join(c) for c in i.plan_restore(1)]
    assert plan[0].startswith("netsh advfirewall import")           # restaura pelo backup
    assert any("delete rule name=ORCS_ISOLATION_ALLOW_IN_0" in c for c in plan)


def test_windows_precleanup_never_imports_a_stale_backup(tmp_path):
    """Um backup antigo do firewall jamais pode ser reimportado ao iniciar um novo isolamento:
    isso desfaria mudanças que o usuário fez no firewall depois dele."""
    (tmp_path / "fw_backup.wfw").write_text("backup velho de um isolamento anterior")
    i, r = dry(tmp_path, os_name="windows")
    assert i.isolate(allow=["192.168.1.10"]).ok
    cmds = flat(r)
    imports = [n for n, c in enumerate(cmds) if "advfirewall import" in c]
    exports = [n for n, c in enumerate(cmds) if "advfirewall export" in c]
    assert imports == [] and len(exports) == 1, cmds     # import só ocorre no restore
    assert i.restore().ok
    assert any("advfirewall import" in c for c in flat(r))


def test_macos_precleanup_does_not_touch_pf(tmp_path):
    i, r = dry(tmp_path, os_name="macos")
    assert i.plan_cleanup(3) == []


# ---------------------------------------------------------------- macOS
def test_macos_plan(tmp_path):
    i, r = dry(tmp_path, os_name="macos")
    assert i.isolate(allow=["192.168.1.10"]).ok
    rules = (tmp_path / "pf_isolation.conf").read_text()
    assert rules.startswith("block drop all") and "pass quick on lo0 all" in rules
    assert "pass quick from any to 192.168.1.10/32" in rules
    cmds = flat(r)
    assert any(c.startswith("pfctl -f") and c.endswith("pf_isolation.conf") for c in cmds)
    plan = [" ".join(c) for c in i.plan_restore(0, pf_was_enabled=False)]
    assert plan == ["pfctl -f /etc/pf.conf", "pfctl -d"]            # desliga só se estava desligado
    assert [" ".join(c) for c in i.plan_restore(0, pf_was_enabled=True)] == ["pfctl -f /etc/pf.conf"]


def test_unsupported_os_is_refused(tmp_path):
    i, r = dry(tmp_path, os_name="plan9")
    res = i.isolate()
    assert not res.ok and "não suportado" in res.message and r.commands == []


# ---------------------------------------------------------------- estado e prazo
def test_state_lifecycle_and_timeout_clamping(tmp_path):
    i, r = dry(tmp_path)
    assert i.isolate(timeout_s=5).ok                      # abaixo do mínimo: sobe para 30 s
    s = i.status()
    assert s["active"] and iso.MIN_TIMEOUT_S - 2 <= s["remaining_s"] <= iso.MIN_TIMEOUT_S
    assert not i.isolate().ok                             # já isolado
    assert i.restore().ok and not i.is_active()
    assert i.isolate(timeout_s=10**9).ok                  # acima do máximo: limita a 24 h
    assert i.status()["remaining_s"] <= iso.MAX_TIMEOUT_S
    assert i.restore().ok


def test_default_timeout_when_none_given(tmp_path):
    i, _ = dry(tmp_path)
    assert i.isolate(timeout_s=None).ok
    assert iso.DEFAULT_TIMEOUT_S - 3 <= i.status()["remaining_s"] <= iso.DEFAULT_TIMEOUT_S


def test_restore_if_expired(tmp_path):
    i, r = dry(tmp_path)
    i.isolate(timeout_s=60)
    assert i.restore_if_expired() is False and i.is_active()      # ainda no prazo
    st = i._load()
    st["expires_at"] = 0
    i._save(st)
    assert i.restore_if_expired() is True and not i.is_active()   # venceu: restaura


def test_extend(tmp_path):
    i, _ = dry(tmp_path)
    i.isolate(timeout_s=60)
    before = i.status()["remaining_s"]
    assert i.extend(600) and i.status()["remaining_s"] >= before + 590
    i.restore()
    assert i.extend(60) is False


def test_restore_with_wrong_token_does_nothing(tmp_path):
    i, _ = dry(tmp_path)
    i.isolate(timeout_s=60)
    res = i.restore(token="token-de-outro-isolamento")
    assert res.ok and i.is_active()


def test_failure_midway_rolls_back_and_marks_inactive(tmp_path):
    class Falha(DryRunner):
        def run(self, cmd):
            super().run(cmd)
            return (1, "erro simulado") if "drop" in cmd and "output" in cmd else (0, "")
    r = Falha()
    i = NetworkIsolator(tmp_path, os_name="linux", runner=r)
    res = i.isolate(timeout_s=60)
    assert not res.ok and "desfeito" in res.message
    assert not i.is_active()
    assert ["nft", "delete", "table", "inet", "orcs_isolation"] == r.commands[-1]


def test_requires_admin_for_real_runner(tmp_path):
    saved = iso.is_admin
    iso.is_admin = lambda: False
    try:
        i = NetworkIsolator(tmp_path, os_name="linux", runner=iso.CommandRunner(), backend="nft")
        res = i.isolate()
        assert not res.ok and "administrador" in res.message and not i.is_active()
    finally:
        iso.is_admin = saved


def test_stale_state_from_crash_is_cleaned_before_isolating(tmp_path):
    i, r = dry(tmp_path)
    assert i.isolate().ok
    i.restore()
    r.commands.clear()
    assert i.isolate().ok
    assert r.commands[0] == ["nft", "delete", "table", "inet", "orcs_isolation"]


# ---------------------------------------------------------------- REAL (namespace descartável)
def test_real_isolation_in_disposable_network_namespace():
    if os.name != "posix" or not sys.platform.startswith("linux"):
        raise unittest.SkipTest("teste real só em Linux")
    if os.geteuid() != 0:
        raise unittest.SkipTest("precisa de root")
    from netns_probe import require_netns
    require_netns()          # sem permissão de aplicar regra: pula, não falha

    p = subprocess.run(["unshare", "--net", sys.executable, str(ROOT / "tests" / "netns_scenario.py")],
                       capture_output=True, text=True, timeout=240)
    out = p.stdout + p.stderr
    fails = [ln for ln in out.splitlines() if ln.startswith("FAIL")]
    assert p.returncode == 0 and not fails, out[-3000:]
    assert "RESUMO" in out and sum(ln.startswith("PASS") for ln in out.splitlines()) >= 40, out[-1500:]


def test_windows_isolation_blocks_complement_explicitly(tmp_path):
    """blockoutbound é só padrão: allow pré-existente furaria. Tem de haver
    regra block explícita cobrindo tudo fora da allowlist (e fora do loopback)."""
    i, r = dry(tmp_path, os_name="windows")
    assert i.isolate(allow=["192.168.1.10"]).ok
    cmds = flat(r)
    blocks = [c for c in cmds if "ORCS_ISOLATION_BLOCK_" in c and "add rule" in c]
    assert blocks and all("action=block" in c for c in blocks)
    assert any("remoteip=128.0.0.0-192.168.1.9" in c for c in blocks)
    assert any("remoteip=192.168.1.11-255.255.255.255" in c for c in blocks)
    assert not any("127." in c.split("remoteip=")[-1] for c in blocks)
    plan = [" ".join(c) for c in i.plan_restore(1)]
    assert any("delete rule name=ORCS_ISOLATION_BLOCK_OUT_0" in c for c in plan)
    assert any("delete rule name=ORCS_ISOLATION_BLOCK_IN_2" in c for c in plan)


def test_windows_isolation_without_allowlist_still_blocks(tmp_path):
    i, r = dry(tmp_path, os_name="windows")
    assert i.isolate().ok
    cmds = flat(r)
    assert any("ORCS_ISOLATION_BLOCK_OUT_0" in c and "action=block" in c for c in cmds)
    assert not any("ORCS_ISOLATION_ALLOW_" in c and "add rule" in c for c in cmds)


# ------------------------------------------------- fw_backup.wfw (validação Windows 0.9.0)
class FakeNetsh:
    """Simula o netsh real no ponto que quebrou: export NÃO sobrescreve."""

    def __init__(self, fail_import=False):
        self.commands = []
        self.fail_import = fail_import
        self.exports = 0

    def run(self, cmd):
        self.commands.append(list(cmd))
        if cmd[:3] == ["netsh", "advfirewall", "export"]:
            dest = Path(cmd[3])
            if dest.exists():
                return 1, "Cannot create a file when that file already exists"
            self.exports += 1
            dest.write_text(f"backup-{self.exports}")
            return 0, "Ok."
        if cmd[:3] == ["netsh", "advfirewall", "import"]:
            if self.fail_import:
                return 1, "import falhou"
            return (0, "Ok.") if Path(cmd[3]).exists() else (1, "arquivo não encontrado")
        if "firewallpolicy" in cmd:
            return 0, "BlockInbound,AllowOutbound"
        if "show" in cmd and "rule" in cmd:
            return 1, "No rules match the specified criteria."
        return 0, "Ok."


def _win(tmp_path, runner):
    return NetworkIsolator(tmp_path, os_name="windows", runner=runner,
                           require_admin=False, spawn_failsafe=False)


def test_windows_isolation_repeated_with_preexisting_backup(tmp_path):
    """Regressão da validação v0.9.0: segundo isolamento morria no export
    porque fw_backup.wfw do isolamento anterior continuava no disco."""
    (tmp_path / "fw_backup.wfw").write_text("backup velho")
    r = FakeNetsh()
    i = _win(tmp_path, r)
    assert i.isolate(timeout_s=120).ok
    assert (tmp_path / "fw_backup.wfw").read_text() == "backup-1"   # substituído, não o velho
    assert i.restore().ok
    assert not (tmp_path / "fw_backup.wfw").exists()                # restore limpa o backup
    # isolamento repetido: o ciclo inteiro de novo, sem erro de arquivo existente
    assert i.isolate(timeout_s=120).ok
    assert (tmp_path / "fw_backup.wfw").read_text() == "backup-2"
    assert i.restore().ok
    assert not list(tmp_path.glob("fw_backup*.wfw"))                # nem temporário sobra


def test_windows_restore_failure_keeps_backup_for_retry(tmp_path):
    r = FakeNetsh(fail_import=True)
    i = _win(tmp_path, r)
    assert i.isolate(timeout_s=120).ok
    assert not i.restore().ok
    assert (tmp_path / "fw_backup.wfw").exists(), "sem backup, blockoutbound tranca o dono"
    r.fail_import = False
    assert i.restore().ok
    assert not (tmp_path / "fw_backup.wfw").exists()


def test_windows_reconcile_discards_stale_backup(tmp_path):
    (tmp_path / "fw_backup.wfw").write_text("órfão")
    (tmp_path / "fw_backup.abc123.tmp.wfw").write_text("temporário órfão")
    i = _win(tmp_path, FakeNetsh())
    report = i.reconcile()
    assert report["action"] == "none" and report["ok"]
    assert not list(tmp_path.glob("fw_backup*.wfw"))
