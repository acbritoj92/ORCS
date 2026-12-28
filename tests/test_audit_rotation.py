"""Rotação do log de auditoria: cadeia HMAC atravessa segmentos, retenção com teto."""
import json
import os

import pytest

from orcs.audit import AuditLog


def small(tmp_path, **kw):
    kw.setdefault("max_bytes", 1200)
    kw.setdefault("max_age_days", 0)
    kw.setdefault("retention_days", 0)
    return AuditLog(tmp_path, **kw)


def fill(a, n=30):
    for i in range(n):
        a.append("evento", numero=i, texto="x" * 40)


def test_rotation_by_size_keeps_chain_verifiable(tmp_path):
    a = small(tmp_path, keep_segments=10)
    fill(a)
    assert (tmp_path / "audit.log.1").exists()
    rep = a.verify()
    assert rep.ok, rep.problems
    assert rep.segments >= 3
    entries = a.entries()
    assert [e["i"] for e in entries] == list(range(len(entries)))   # numeração não reinicia
    markers = [e for e in entries if e["event"] == "audit_segment_start"]
    assert markers and all(m["data"]["reason"] == "tamanho" for m in markers)
    # marcador encadeado: previous_head é a entrada imediatamente anterior
    for m in markers:
        prev = entries[m["i"] - 1]
        assert m["data"]["previous_head"] == f"{prev['i']}:{prev['mac']}"
        assert m["prev"] == prev["mac"]


def test_anchor_from_before_rotation_still_verifies(tmp_path):
    a = small(tmp_path, keep_segments=10)
    fill(a, 5)
    anchor = a.anchor()
    fill(a, 30)
    assert a.verify(anchor=anchor).ok


def test_retention_caps_segments_and_disk(tmp_path):
    a = small(tmp_path, keep_segments=2)
    fill(a, 60)
    names = sorted(p.name for p in tmp_path.glob("audit.log*"))
    assert names == ["audit.log", "audit.log.1", "audit.log.2"]
    total = sum(p.stat().st_size for p in tmp_path.glob("audit.log*"))
    assert total <= 3 * 1200 + 2000          # teto ≈ (retidos+1) × max_bytes + folga de 1 entrada
    rep = a.verify()
    assert rep.ok, rep.problems             # começo podado não é "adulteração"
    first = a.entries()[0]
    assert first["i"] > 0                   # houve poda de verdade


def test_pruned_anchor_is_reported_not_faked(tmp_path):
    a = small(tmp_path, keep_segments=1)
    fill(a, 3)
    anchor = a.anchor()
    fill(a, 60)
    rep = a.verify(anchor=anchor)
    assert not rep.ok and any("anterior à retenção" in p for p in rep.problems)
    # mas a âncora do trecho podado ficou registrada num marcador encadeado
    markers = [e for e in a.entries() if e["event"] == "audit_segment_start"]
    pruned_heads = [p["head"] for m in markers for p in m["data"]["pruned"]]
    assert pruned_heads and all(":" in h for h in pruned_heads)


def test_tampering_in_rotated_segment_is_detected(tmp_path):
    a = small(tmp_path, keep_segments=10)
    fill(a)
    seg = tmp_path / "audit.log.1"
    ls = seg.read_bytes().split(b"\n")[:-1]
    e = json.loads(ls[0])
    e["data"]["numero"] = 999
    ls[0] = json.dumps(e, sort_keys=True, separators=(",", ":")).encode()
    seg.write_bytes(b"\n".join(ls) + b"\n")
    rep = a.verify()
    assert not rep.ok and any("audit.log.1" in p for p in rep.problems)


def test_deleting_a_rotated_segment_is_detected(tmp_path):
    a = small(tmp_path, keep_segments=10)
    fill(a)
    assert (tmp_path / "audit.log.2").exists()
    (tmp_path / "audit.log.1").unlink()     # some com o meio da retenção
    rep = a.verify()
    assert not rep.ok and any("ausente" in p or "cadeia quebrada" in p for p in rep.problems)


def test_rotation_by_age(tmp_path):
    clock = [1_700_000_000.0]
    a = AuditLog(tmp_path, max_bytes=0, max_age_days=30, retention_days=0,
                 keep_segments=5, now_fn=lambda: clock[0])
    a.append("velho")
    clock[0] += 31 * 86400
    a.append("novo")
    assert (tmp_path / "audit.log.1").exists()
    markers = [e for e in a.entries() if e["event"] == "audit_segment_start"]
    assert markers and markers[0]["data"]["reason"] == "idade"
    assert a.verify().ok


def test_retention_by_age_prunes_only_oldest(tmp_path):
    clock = [1_700_000_000.0]
    a = AuditLog(tmp_path, max_bytes=0, max_age_days=10, retention_days=25,
                 keep_segments=10, now_fn=lambda: clock[0])
    a.append("dia0")
    clock[0] += 11 * 86400
    a.append("dia11")                       # rotaciona (idade), .1 = dia0
    clock[0] += 11 * 86400
    a.append("dia22")                       # rotaciona; .2=dia0 (22d, fica), .1=dia11
    assert (tmp_path / "audit.log.2").exists()
    clock[0] += 11 * 86400
    a.append("dia33")                       # dia0 tem 33d > 25: podado; dia11 (22d) fica
    assert not (tmp_path / "audit.log.3").exists()
    assert (tmp_path / "audit.log.2").exists()
    rep = a.verify()
    assert rep.ok, rep.problems


def test_manual_rotate_and_empty_rotate(tmp_path):
    a = small(tmp_path)
    assert a.rotate() is None               # nada ainda: sem marcador órfão
    a.append("um")
    marker = a.rotate()
    assert marker["event"] == "audit_segment_start" and marker["data"]["reason"] == "manual"
    a.append("dois")
    assert a.verify().ok
    assert [e["event"] for e in a.entries()] == ["um", "audit_segment_start", "dois"]


def test_keep_zero_segments_still_chains(tmp_path):
    a = small(tmp_path, keep_segments=0)
    fill(a, 20)
    assert not (tmp_path / "audit.log.1").exists()
    rep = a.verify()
    assert rep.ok, rep.problems
    assert a.entries()[0]["i"] > 0


def test_rotation_disabled_by_zero(tmp_path):
    a = AuditLog(tmp_path, max_bytes=0, max_age_days=0, retention_days=0)
    fill(a, 20)
    assert not (tmp_path / "audit.log.1").exists()
    assert a.verify().ok


def test_env_config_and_invalid_env_falls_back(tmp_path, monkeypatch):
    monkeypatch.setenv("ORCS_AUDIT_MAX_BYTES", "1200")
    monkeypatch.setenv("ORCS_AUDIT_KEEP_SEGMENTS", "lixo")
    a = AuditLog(tmp_path)
    assert a.max_bytes == 1200
    assert a.keep_segments == 5             # inválido no ambiente: padrão, sem derrubar
    with pytest.raises(ValueError):
        AuditLog(tmp_path, max_bytes=-1)


def test_rotated_files_are_private(tmp_path):
    a = small(tmp_path)
    fill(a)
    for p in tmp_path.glob("audit.log*"):
        assert oct(os.stat(p).st_mode & 0o777) == "0o600", p


def test_symlink_segment_target_is_never_followed(tmp_path):
    victim = tmp_path / "vitima.txt"
    victim.write_text("intacto")
    a = small(tmp_path, keep_segments=5)
    a.append("inicio")
    os.symlink(victim, tmp_path / "audit.log.1")   # link plantado no caminho do rotacionado
    fill(a, 20)                                    # rotação substitui o LINK, não o alvo
    assert victim.read_text() == "intacto"
