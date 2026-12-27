"""Log de auditoria: cadeia de hashes com HMAC (tamper-evident)."""
import json
import os
import subprocess
import sys
from pathlib import Path

from orcs.audit import AuditLog
from orcs.store import Store

ROOT = Path(__file__).resolve().parent.parent


def filled(tmp_path, n=6):
    a = AuditLog(tmp_path)
    for i in range(n):
        a.append("evento", numero=i, texto="ação " + str(i))
    return a


def lines(a):
    return a.path.read_bytes().split(b"\n")[:-1]


def write_lines(a, ls):
    a.path.write_bytes(b"\n".join(ls) + b"\n")


def test_empty_and_normal_log_verify(tmp_path):
    a = AuditLog(tmp_path)
    assert a.verify().ok and a.verify().entries == 0
    a = filled(tmp_path)
    rep = a.verify()
    assert rep.ok and rep.entries == 6 and rep.head.startswith("5:")


def test_editing_an_entry_is_detected(tmp_path):
    a = filled(tmp_path)
    ls = lines(a)
    e = json.loads(ls[2])
    e["data"]["numero"] = 999            # esconde o que aconteceu
    ls[2] = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    write_lines(a, ls)
    rep = a.verify()
    assert not rep.ok and any("linha 3" in p and "MAC" in p for p in rep.problems)


def test_deleting_a_middle_entry_is_detected_once(tmp_path):
    a = filled(tmp_path)
    ls = lines(a)
    del ls[2]
    write_lines(a, ls)
    rep = a.verify()
    assert not rep.ok and len(rep.problems) == 1 and "cadeia quebrada" in rep.problems[0]


def test_reordering_is_detected(tmp_path):
    a = filled(tmp_path)
    ls = lines(a)
    ls[1], ls[2] = ls[2], ls[1]
    write_lines(a, ls)
    assert not a.verify().ok


def test_inserting_a_forged_entry_without_the_key_is_detected(tmp_path):
    a = filled(tmp_path)
    ls = lines(a)
    last = json.loads(ls[-1])
    forged = {"i": last["i"] + 1, "ts": 1.0, "event": "tudo_certo", "data": {},
              "prev": last["mac"], "mac": "0" * 64}
    ls.append(json.dumps(forged, sort_keys=True, separators=(",", ":")).encode())
    write_lines(a, ls)
    rep = a.verify()
    assert not rep.ok and any("MAC" in p for p in rep.problems)


def test_attacker_recomputing_plain_sha256_chain_cannot_forge(tmp_path):
    """Sem o segredo HMAC, refazer a cadeia com SHA-256 simples não serve."""
    import hashlib
    a = filled(tmp_path, 4)
    prev = "0" * 64
    out = []
    for i, ln in enumerate(lines(a)):
        e = json.loads(ln)
        e["data"] = {"limpo": True}
        e["prev"] = prev
        e["mac"] = hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()
        prev = e["mac"]
        out.append(json.dumps(e, sort_keys=True, separators=(",", ":")).encode())
    write_lines(a, out)
    assert not a.verify().ok


def test_garbage_line_is_reported_and_log_keeps_working(tmp_path):
    a = filled(tmp_path, 3)
    with open(a.path, "ab") as f:
        f.write(b'{"i": 3, "event": "metade')      # escrita interrompida/ lixo no fim
    rep = a.verify()
    assert not rep.ok and any("ilegível" in p for p in rep.problems)
    a.append("depois")                              # o agente segue registrando
    rep2 = a.verify()
    assert len(rep2.problems) == 1 and rep2.entries == 4


def test_tail_truncation_needs_an_anchor(tmp_path):
    a = filled(tmp_path)
    anchor = a.anchor()                              # guardado fora do computador
    ls = lines(a)
    write_lines(a, ls[:3])                           # atacante apaga as últimas entradas
    assert a.verify().ok, "sem âncora, o corte do final não é detectável (limite conhecido)"
    rep = a.verify(anchor=anchor)
    assert not rep.ok and "âncora" in rep.problems[0]


def test_anchor_still_valid_after_new_entries(tmp_path):
    a = filled(tmp_path, 3)
    anchor = a.anchor()
    a.append("mais")
    assert a.verify(anchor=anchor).ok


def test_deleted_log_is_detected_with_anchor(tmp_path):
    a = filled(tmp_path)
    anchor = a.anchor()
    a.path.unlink()
    assert not a.verify(anchor=anchor).ok


def test_missing_secret_cannot_be_recreated_silently(tmp_path):
    """Apagar a chave do log e deixar o agente recriá-la não pode "limpar" o histórico."""
    a = filled(tmp_path)
    os.unlink(tmp_path / "keys" / "audit.key")
    rep = AuditLog(tmp_path).verify()
    assert not rep.ok and "não é possível verificar" in rep.problems[0]


def test_log_file_is_private(tmp_path):
    a = filled(tmp_path, 1)
    assert oct(os.stat(a.path).st_mode & 0o777) == "0o600"


WRITER = """
import sys
sys.path.insert(0, {root!r})
from orcs.audit import AuditLog
a = AuditLog({d!r})
for i in range(40):
    a.append("concorrente", proc=sys.argv[1], n=i)
"""


def test_concurrent_writers_keep_the_chain_valid(tmp_path):
    script = tmp_path / "w.py"
    script.write_text(WRITER.format(root=str(ROOT), d=str(tmp_path)))
    AuditLog(tmp_path).append("inicio")              # cria a chave antes (evita corrida na criação)
    procs = [subprocess.Popen([sys.executable, "-I", str(script), str(k)]) for k in range(5)]
    for p in procs:
        assert p.wait(timeout=60) == 0
    rep = AuditLog(tmp_path).verify()
    assert rep.ok, rep.problems[:3]
    assert rep.entries == 1 + 5 * 40


def test_store_writes_alerts_actions_and_verdicts_to_the_audit_log(tmp_path):
    s = Store(tmp_path)
    s.add_alert("regra", "possivel_minerador", 4, 123, "xmrig", "detalhe", 0.0, [1.0])
    s.log_action("suspend", 123, "xmrig", True, "suspenso", 1)
    s.set_verdict(1, "confirmado")
    ev = [e["event"] for e in s.audit.entries()]
    assert ev == ["alert", "action", "verdict"]
    assert s.audit.verify().ok
    # e uma edição no log é percebida
    ls = lines(s.audit)
    e = json.loads(ls[1])
    e["data"]["ok"] = False
    ls[1] = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    write_lines(s.audit, ls)
    assert not s.audit.verify().ok
