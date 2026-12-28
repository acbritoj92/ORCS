"""Estado × firewall (lote 1, frente ESTADO×FIREWALL): lock agente×CLI, escrita atômica,
rollback que falha, estado corrompido, reconciliação na subida, failsafe de bloqueio de IP
e desinstalação que restaura o firewall antes do purge.

Tudo com runner roteirizado (não é DryRunner: a reconciliação automática só sonda o firewall
com runner real, e é esse caminho que estes testes exercitam sem tocar no firewall de verdade).
"""
import json
import os
import sys
import threading
import time
from pathlib import Path
from unittest import mock

from orcs import ipblock, isolation, service
from orcs.ipblock import IpBlocker
from orcs.isolation import DryRunner, NetworkIsolator


class Scripted:
    """Runner de verdade (não simulado) com respostas roteirizadas por função."""

    def __init__(self, handler=None):
        self.commands = []
        self.handler = handler or (lambda cmd: (0, ""))

    def run(self, cmd):
        self.commands.append(list(cmd))
        return self.handler(list(cmd))

    def flat(self):
        return [" ".join(c) for c in self.commands]


def iso(tmp_path, runner=None, **kw):
    kw.setdefault("require_admin", False)
    kw.setdefault("spawn_failsafe", False)
    return NetworkIsolator(tmp_path, os_name="linux", backend="nft",
                           runner=runner or Scripted(), **kw)


def blk(tmp_path, runner=None, **kw):
    kw.setdefault("require_admin", False)
    kw.setdefault("spawn_failsafe", False)
    kw.setdefault("check_system", False)
    return IpBlocker(tmp_path, os_name="linux", backend="nft",
                     runner=runner or Scripted(), **kw)


def state_of(path):
    return json.loads(Path(path).read_text())


# ---------------------------------------------------------------- 1. lock agente × CLI
def test_lock_blocks_concurrent_isolate_and_block(tmp_path):
    """Com o lock tomado (agente no meio de uma operação), CLI isolar/bloquear espera e
    desiste com erro claro — sem executar comando nenhum de firewall."""
    i = iso(tmp_path, lock_timeout_s=0.2)
    b = blk(tmp_path, lock_timeout_s=0.2)          # mesmo diretório: mesmo lock
    results = {}

    def contender():
        results["isolate"] = i.isolate(timeout_s=60)
        results["block"] = b.block(["203.0.113.9"], 60)

    with i._lock.acquire():
        t = threading.Thread(target=contender)
        t.start()
        t.join(timeout=10)
    assert not t.is_alive()
    assert not results["isolate"].ok and "lock" in results["isolate"].message
    assert not results["block"].ok and "lock" in results["block"].message
    assert i.runner.commands == [] and b.runner.commands == []
    # lock solto: volta a funcionar
    assert i.isolate(timeout_s=60).ok and i.restore().ok
    assert b.block(["203.0.113.9"], 60).ok and b.unblock().ok


def test_lock_is_reentrant_in_same_thread(tmp_path):
    i = iso(tmp_path)
    with i._lock.acquire():
        with i._lock.acquire():
            assert i.isolate(timeout_s=60).ok      # reconcile/restore aninhados não travam
    assert i.restore().ok


# ---------------------------------------------------------------- 2. escrita atômica
def test_state_save_is_atomic_fsynced_and_private(tmp_path):
    i = iso(tmp_path)
    with mock.patch("orcs.isolation.os.fsync", wraps=os.fsync) as fsync:
        assert i.isolate(timeout_s=60).ok
    assert fsync.call_count >= 1, "estado tem de ser fsyncado antes do replace"
    assert not (tmp_path / "isolation.tmp").exists(), "tmp fixo antigo não pode voltar"
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []
    st = state_of(tmp_path / "isolation.json")
    assert st["state"] == "active" and st["active"] is True
    if os.name == "posix":
        assert oct(os.stat(tmp_path / "isolation.json").st_mode & 0o777) == "0o600"
    b = blk(tmp_path / "b")
    assert b.block(["203.0.113.9"], 60).ok
    assert [p.name for p in (tmp_path / "b").iterdir() if p.name.endswith(".tmp")] == []
    assert state_of(tmp_path / "b" / "ipblock.json")["generation"] >= 1


# ---------------------------------------------------------------- 3. rollback/restauração que falha
def test_isolate_rollback_failure_keeps_state_active_for_retry(tmp_path):
    fail = {"on": True}

    def handler(cmd):
        if fail["on"] and "drop" in cmd and "output" in cmd:
            return 1, "erro ao aplicar"
        if fail["on"] and cmd[:2] == ["nft", "delete"]:
            return 1, "erro ao desfazer"
        return 0, ""

    i = iso(tmp_path, Scripted(handler))
    res = i.isolate(timeout_s=600)
    assert not res.ok and "reversão também falhou" in res.message
    assert i.is_active(), "regras podem estar vivas: estado NÃO pode dizer inativo"
    st = i.status()
    assert st["state"] == "restore_failed" and st["last_error"]
    assert not i.extend(600), "estender restauração pendente não faz sentido"
    fail["on"] = False
    assert i.restore().ok and not i.is_active()    # retry de restore funciona
    assert i.status()["state"] == "inactive"


def test_restore_failure_is_recorded_and_retryable(tmp_path):
    fail = {"on": False}
    i = iso(tmp_path, Scripted(
        lambda c: (1, "delete falhou") if fail["on"] and c[:2] == ["nft", "delete"] else (0, "")))
    assert i.isolate(timeout_s=600).ok
    fail["on"] = True
    res = i.restore()
    assert not res.ok and i.is_active() and i.status()["state"] == "restore_failed"
    assert state_of(tmp_path / "isolation.json")["restore_attempts"] == 1
    # restore_if_expired respeita o backoff, mas restore() manual sempre tenta
    assert i.restore_if_expired() is False
    fail["on"] = False
    assert i.restore().ok and not i.is_active()


def test_block_rollback_failure_marks_pending_and_reconcile_retries(tmp_path):
    mode = {"fail": False}

    def handler(cmd):
        if mode["fail"] and "add" in cmd and "rule" in cmd:
            return 1, "erro ao aplicar regra"
        return 0, ""

    b = blk(tmp_path, Scripted(handler))
    assert b.block(["203.0.113.1"], 600).ok
    mode["fail"] = True
    res = b.block(["203.0.113.2"], 600)            # aplicar falha E reverter falha
    assert not res.ok and "reconciliação" in res.message
    st = state_of(tmp_path / "ipblock.json")
    assert st["pending"] is True and st["last_error"]
    assert b.blocked_ips() == ["203.0.113.1"], "conjunto desejado continua registrado"
    mode["fail"] = False
    report = b.reconcile()
    assert report["ok"] and report["action"] == "pending_retried"
    assert state_of(tmp_path / "ipblock.json")["pending"] is False
    assert any("203.0.113.1" in c for c in b.runner.flat()[-6:])


def test_unblock_failure_keeps_blocks_and_pending(tmp_path):
    mode = {"fail": False}
    b = blk(tmp_path, Scripted(
        lambda c: (1, "erro") if mode["fail"] and "add" in c and "rule" in c else (0, "")))
    assert b.block(["203.0.113.1", "203.0.113.2"], 600).ok
    mode["fail"] = True
    res = b.unblock(["203.0.113.2"])
    assert not res.ok
    st = state_of(tmp_path / "ipblock.json")
    assert st["pending"] is True and set(st["blocks"]) == {"203.0.113.1", "203.0.113.2"}
    mode["fail"] = False
    assert b.unblock(["203.0.113.2"]).ok and b.blocked_ips() == ["203.0.113.1"]
    assert state_of(tmp_path / "ipblock.json")["pending"] is False


# ---------------------------------------------------------------- 4. estado corrompido
def test_corrupt_isolation_state_quarantines_and_cleans(tmp_path):
    (tmp_path / "isolation.json").write_text("{lixo")
    i = iso(tmp_path)
    st = i.status()                                # sem KeyError, sem fingir rede normal
    assert st["state"] == "corrupt" and st["active"] is True and i.is_active()
    res = i.restore()
    assert res.ok and not i.is_active()
    assert list(tmp_path.glob("isolation.json.corrupt-*")), "corrompido vai para quarentena"
    assert ["nft", "delete", "table", "inet", "orcs_isolation"] in i.runner.commands
    saved = state_of(tmp_path / "isolation.json")
    assert saved["state"] == "inactive" and saved["recovered_from_corrupt"]


def test_schema_invalid_isolation_states_are_recovered(tmp_path):
    for n, bad in enumerate(({"active": True},                      # sem backend/prazo
                             {"active": "sim"},
                             {"state": "active", "active": False, "backend": "nft",
                              "expires_at": 9999999999},
                             {"active": True, "backend": "nft", "expires_at": "amanhã"},
                             {"active": True, "backend": "nft", "expires_at": 9999999999,
                              "allow": ["não é ip"]},
                             ["não", "é", "objeto"])):
        d = tmp_path / str(n)
        d.mkdir()
        (d / "isolation.json").write_text(json.dumps(bad))
        i = iso(d)
        assert i.status()["state"] == "corrupt", bad
        assert i.restore().ok and not i.is_active(), bad
        assert list(d.glob("isolation.json.corrupt-*")), bad


def test_corrupt_isolation_with_failing_cleanup_stays_restore_failed(tmp_path):
    (tmp_path / "isolation.json").write_text("{lixo")
    fail = {"on": True}
    i = iso(tmp_path, Scripted(
        lambda c: (1, "delete falhou") if fail["on"] and c[:2] == ["nft", "delete"] else (0, "")))
    res = i.restore()
    assert not res.ok and i.is_active() and i.status()["state"] == "restore_failed"
    fail["on"] = False
    assert i.restore().ok and not i.is_active()    # failsafe não morre: retry limpa


def test_corrupt_ipblock_state_quarantines_and_cleans(tmp_path):
    (tmp_path / "ipblock.json").write_text(json.dumps(
        {"blocks": {"203.0.113.9": {"reason": "sem prazo"}}}))
    b = blk(tmp_path)
    assert b.blocked_ips() == []
    report = b.reconcile()
    assert report["ok"] and report["action"] == "recovered_corrupt"
    assert list(tmp_path.glob("ipblock.json.corrupt-*"))
    assert ["nft", "delete", "table", "inet", "orcs_ipblock"] in b.runner.commands
    assert b.block(["203.0.113.9"], 60).ok         # volta a funcionar depois da recuperação


def test_corrupt_ipblock_with_failing_cleanup_stays_pending(tmp_path):
    (tmp_path / "ipblock.json").write_text("{lixo")
    fail = {"on": True}
    b = blk(tmp_path, Scripted(
        lambda c: (1, "delete falhou") if fail["on"] and c[:2] == ["nft", "delete"] else (0, "")))
    report = b.reconcile()
    assert not report["ok"] and state_of(tmp_path / "ipblock.json")["pending"] is True
    fail["on"] = False
    assert b.unblock().ok                          # retry da limpeza pendente
    assert state_of(tmp_path / "ipblock.json")["pending"] is False


# ---------------------------------------------------------------- 5. reconciliação na subida
def test_reconcile_removes_orphan_isolation_rules(tmp_path):
    # regra nossa no firewall, nenhum estado: órfã sai e fica registrado
    i = iso(tmp_path, Scripted(lambda c: (0, "")))     # sonda: tabela existe
    report = i.reconcile()
    assert report["ok"] and report["action"] == "orphan_removed"
    assert ["nft", "delete", "table", "inet", "orcs_isolation"] in i.runner.commands


def test_reconcile_no_orphan_no_delete(tmp_path):
    i = iso(tmp_path, Scripted(lambda c: (1, "No such file or directory")))
    report = i.reconcile()
    assert report["ok"] and report["action"] == "none"
    assert not any(c[:2] == ["nft", "delete"] for c in i.runner.commands)


def test_reconcile_restores_expired_and_marks_missing_rules_inactive(tmp_path):
    i = iso(tmp_path)
    assert i.isolate(timeout_s=600).ok
    st = i._load()
    st["expires_at"] = time.time() - 1
    i._save(st)
    report = iso(tmp_path, i.runner).reconcile()       # "subida" nova
    assert report["ok"] and report["action"] == "restored_expired"
    assert not iso(tmp_path).is_active()

    # estado ativo dentro do prazo, mas as regras sumiram (reboot limpou o nft)
    j = iso(tmp_path / "b")
    assert j.isolate(timeout_s=600).ok
    gone = Scripted(lambda c: (1, "No such file or directory") if c[:2] == ["nft", "list"]
                    else (0, ""))
    report = iso(tmp_path / "b", gone).reconcile()
    assert report["action"] == "marked_inactive_rules_missing"
    assert not iso(tmp_path / "b").is_active()


def test_reconcile_ipblock_expired_orphan_and_missing(tmp_path):
    clock = {"t": 1000.0}
    b = blk(tmp_path, clock=lambda: clock["t"])
    assert b.block(["203.0.113.9"], 60).ok
    clock["t"] += 61                                    # agente "morreu" e voltou depois
    report = blk(tmp_path, b.runner, clock=lambda: clock["t"]).reconcile()
    assert report["action"] == "expired_removed" and report["expired"] == ["203.0.113.9"]
    assert blk(tmp_path).blocked_ips() == []

    orphan = blk(tmp_path / "o", Scripted(lambda c: (0, "")))
    report = orphan.reconcile()
    assert report["action"] == "orphan_removed"
    assert ["nft", "delete", "table", "inet", "orcs_ipblock"] in orphan.runner.commands

    c = blk(tmp_path / "m")
    assert c.block(["203.0.113.7"], 600).ok
    gone = Scripted(lambda cmd: (1, "No such file") if cmd[:2] == ["nft", "list"] else (0, ""))
    report = blk(tmp_path / "m", gone).reconcile()
    assert report["action"] == "rules_reapplied"
    assert any("203.0.113.7" in x for x in gone.flat())


def test_first_housekeeping_call_reconciles(tmp_path):
    """Sem editar o agente: restore_if_expired()/expire() da primeira chamada (subida)
    reconciliam — órfã de isolamento sai e bloqueio vencido expira."""
    i = iso(tmp_path, Scripted(lambda c: (0, "")))
    i.restore_if_expired()
    assert ["nft", "delete", "table", "inet", "orcs_isolation"] in i.runner.commands

    clock = {"t": 1000.0}
    b = blk(tmp_path / "b", clock=lambda: clock["t"])
    assert b.block(["203.0.113.9"], 60).ok
    clock["t"] += 3600
    b2 = blk(tmp_path / "b", b.runner, clock=lambda: clock["t"])
    assert b2.expire() == ["203.0.113.9"] and b2.blocked_ips() == []


# ---------------------------------------------------------------- 6. failsafe do bloqueio de IP
def test_ipblock_failsafe_spawned_on_first_block_only(tmp_path):
    b = blk(tmp_path, spawn_failsafe=True)
    spawns = []
    b._spawn_failsafe = lambda: spawns.append(1)
    assert b.block(["203.0.113.1"], 600).ok
    assert b.block(["203.0.113.2"], 600).ok        # já há failsafe vigiando o estado
    assert spawns == [1]
    assert b.unblock().ok
    assert b.block(["203.0.113.3"], 600).ok        # conjunto novo: novo failsafe
    assert spawns == [1, 1]


def test_ipblock_failsafe_expires_without_agent(tmp_path):
    b = blk(tmp_path)
    assert b.block(["203.0.113.9"], 600).ok
    st = state_of(tmp_path / "ipblock.json")
    st["blocks"]["203.0.113.9"]["expires_at"] = time.time() - 1
    (tmp_path / "ipblock.json").write_text(json.dumps(st))
    runner = Scripted()
    assert ipblock.failsafe_wait_and_expire(tmp_path, poll_s=0.05, runner=runner,
                                            require_admin=False) is True
    assert blk(tmp_path).blocked_ips() == []
    assert ["nft", "delete", "table", "inet", "orcs_ipblock"] in runner.commands


def test_ipblock_failsafe_recovers_corrupt_state(tmp_path):
    (tmp_path / "ipblock.json").write_text("{lixo")
    runner = Scripted()
    assert ipblock.failsafe_wait_and_expire(tmp_path, poll_s=0.05, runner=runner,
                                            require_admin=False) is True
    assert list(tmp_path.glob("ipblock.json.corrupt-*"))


# ---------------------------------------------------------------- 7. desinstalar restaura o firewall
def _spec(tmp_path, home):
    return service.ServiceSpec(install_dir=str(tmp_path / "opt"), home=str(home),
                               python=sys.executable)


def _home_with_firewall(tmp_path):
    home = tmp_path / "var"
    home.mkdir()
    i = NetworkIsolator(home, os_name="linux", backend="nft", runner=DryRunner())
    assert i.isolate(timeout_s=600).ok
    b = IpBlocker(home, os_name="linux", backend="nft", runner=DryRunner(),
                  check_system=False)
    assert b.block(["203.0.113.9"], 600).ok
    return home


def test_uninstall_restores_firewall_before_purge(tmp_path):
    home = _home_with_firewall(tmp_path)
    runner = Scripted()
    out = service.uninstall(_spec(tmp_path, home), os_name="linux", runner=runner,
                            unit_dir=str(tmp_path / "units"), purge=True,
                            require_admin=False)
    assert out.ok, out.message
    flat = runner.flat()
    assert "nft delete table inet orcs_isolation" in flat
    assert "nft delete table inet orcs_ipblock" in flat
    assert flat.index("systemctl disable --now orcs.service") < \
        flat.index("nft delete table inet orcs_isolation"), "para o serviço antes de restaurar"
    assert not home.exists(), "purge só depois de restaurar"


def test_uninstall_purge_refused_when_restore_fails(tmp_path):
    home = _home_with_firewall(tmp_path)
    (home / "fw_backup.wfw").write_text("backup")
    runner = Scripted(lambda c: (1, "delete falhou")
                      if c == ["nft", "delete", "table", "inet", "orcs_isolation"] else (0, ""))
    out = service.uninstall(_spec(tmp_path, home), os_name="linux", runner=runner,
                            unit_dir=str(tmp_path / "units"), purge=True,
                            require_admin=False)
    assert not out.ok and "purge NÃO executado" in out.message and out.problems
    assert home.exists() and (home / "fw_backup.wfw").exists()
    assert (home / "isolation.json").exists(), "estado preservado para nova tentativa"
    # segunda tentativa, firewall saudável: restaura e aí sim purga
    out2 = service.uninstall(_spec(tmp_path, home), os_name="linux", runner=Scripted(),
                             unit_dir=str(tmp_path / "units"), purge=True,
                             require_admin=False)
    assert out2.ok and not home.exists()


def test_uninstall_windows_purge_keeps_backup_when_import_fails(tmp_path):
    home = tmp_path / "var"
    home.mkdir()
    i = NetworkIsolator(home, os_name="windows", runner=DryRunner())
    assert i.isolate(allow=["192.168.1.10"], timeout_s=600).ok
    (home / "fw_backup.wfw").write_text("backup do firewall")
    runner = Scripted(lambda c: (1, "import falhou") if "import" in c else (0, ""))
    out = service.uninstall(_spec(tmp_path, home), os_name="windows", runner=runner,
                            unit_dir=str(tmp_path / "units"), purge=True,
                            require_admin=False)
    assert not out.ok and "purge NÃO executado" in out.message
    assert (home / "fw_backup.wfw").exists(), \
        "apagar o backup com blockoutbound ativo trancaria o dono fora"


def test_uninstall_dry_run_shows_firewall_plan_and_changes_nothing(tmp_path):
    home = _home_with_firewall(tmp_path)
    before = (home / "isolation.json").read_text()
    out = service.uninstall(_spec(tmp_path, home), os_name="linux", dry_run=True,
                            unit_dir=str(tmp_path / "units"), purge=True)
    assert out.ok
    flat = [" ".join(c) for c in out.commands]
    assert "nft delete table inet orcs_isolation" in flat
    assert "nft delete table inet orcs_ipblock" in flat
    assert (home / "isolation.json").read_text() == before
    assert home.exists()


def test_windows_blockoutbound_alone_is_not_assumed_orphan(tmp_path):
    """blockoutbound sem regra nossa e sem backup pode ser escolha do usuário: a
    reconciliação não marca estado nem mexe na política. Com backup nosso, é órfã."""
    def handler(cmd):
        if "show" in cmd and "rule" in cmd:
            return 1, "No rules match the specified criteria."
        if "firewallpolicy" in cmd:
            return 0, "BlockInbound,BlockOutbound"
        return 0, ""

    i = NetworkIsolator(tmp_path, os_name="windows", runner=Scripted(handler),
                        require_admin=False, spawn_failsafe=False)
    report = i.reconcile()
    assert report["action"] == "unverified" and not i.is_active()
    assert not (tmp_path / "isolation.json").exists()

    (tmp_path / "fw_backup.wfw").write_text("backup nosso")
    report = i.reconcile()
    assert report["action"] == "orphan_removed"
    assert any("import" in c for c in i.runner.flat())


def test_windows_corrupt_recovery_retry_probes_rule_indices(tmp_path):
    """Limpeza de corrompido que falha fica cleanup_unknown: o retry sonda os índices das
    regras com prefixo em vez de importar backup cegamente."""
    (tmp_path / "isolation.json").write_text("{lixo")
    fail = {"on": True}

    def handler(cmd):
        if "firewallpolicy" in cmd:
            return 0, "BlockInbound,AllowOutbound"
        if "show" in cmd and "rule" in cmd:
            return (0, "regra") if cmd[-1].endswith("_0") else (1, "No rules match")
        if fail["on"] and "delete" in cmd:
            return 1, "delete falhou"
        return 0, ""

    i = NetworkIsolator(tmp_path, os_name="windows", runner=Scripted(handler),
                        require_admin=False, spawn_failsafe=False)
    assert not i.restore().ok and i.status()["state"] == "restore_failed"
    fail["on"] = False
    i.runner.commands.clear()
    assert i.restore().ok and not i.is_active()
    flat = i.runner.flat()
    assert any("delete rule name=ORCS_ISOLATION_ALLOW_OUT_0" in c for c in flat)
    assert not any("import" in c for c in flat)


def test_windows_ipblock_pending_unknown_count_probes_indices(tmp_path):
    (tmp_path / "ipblock.json").write_text("{lixo")
    fail = {"on": True}

    def handler(cmd):
        if "show" in cmd and "rule" in cmd:
            return (0, "regra") if cmd[-1].endswith(("_0", "_1")) else (1, "No rules match")
        if fail["on"] and "delete" in cmd:
            return 1, "delete falhou"
        return 0, ""

    b = IpBlocker(tmp_path, os_name="windows", runner=Scripted(handler),
                  require_admin=False, check_system=False, spawn_failsafe=False)
    assert not b.reconcile()["ok"]
    assert state_of(tmp_path / "ipblock.json")["rules_unknown"] is True
    fail["on"] = False
    b.runner.commands.clear()
    assert b.unblock().ok
    flat = b.runner.flat()
    assert any("delete rule name=ORCS_BLOCK_OUT_1" in c for c in flat), flat
    assert state_of(tmp_path / "ipblock.json")["pending"] is False
