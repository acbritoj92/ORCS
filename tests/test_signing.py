"""Testes da assinatura de modelos.

Ameaça: um atacante (sem ser root) consegue escrever na pasta de modelos. Sem assinatura, o agente
carrega o arquivo com pickle/joblib, e isso EXECUTA código do atacante dentro do agente, que roda
com privilégios. Também bastaria editar o limiar no JSON para desligar a detecção sem executar nada.
"""
import json
import os
import pickle
import shutil
from pathlib import Path

import numpy as np

from orcs import features
from orcs.collector import ProcInfo
from orcs.detector import Detector
from orcs.store import Store
from orcs.updater import try_update


def _proc(**kw):
    base = dict(pid=1, name="app", exe="/usr/bin/app", cmdline="app", username="u", cpu=1.0,
                mem_pct=0.5, n_conns=0, n_remote_ips=0, n_threads=4, remote_ports=[], age_s=5000.0)
    base.update(kw)
    return ProcInfo(**base)


def _normal_rows(n=600, seed=0):
    rng = np.random.default_rng(seed)
    return [features.vectorize(_proc(
        cpu=float(rng.gamma(1.5, 1.0)), mem_pct=float(rng.gamma(2, 0.4)),
        n_conns=int(rng.integers(0, 4)), n_remote_ips=int(rng.integers(0, 3)),
        n_threads=int(rng.integers(1, 20)), age_s=float(rng.uniform(60, 1e6)),
        cmdline="x" * int(rng.integers(5, 80)), name="p%d" % rng.integers(0, 50)))
        for _ in range(n)]


def trained(tmp_path):
    """Treina e ativa um modelo legítimo. Devolve (store, detector, pasta de modelos)."""
    s = Store(tmp_path)
    for r in _normal_rows():
        s.add_baseline("n", r)
    det = Detector(tmp_path / "models")
    assert try_update(s, det).updated
    return s, det, tmp_path / "models"


class _Boom:
    """Pickle malicioso: ao ser carregado, cria um arquivo-marcador (prova de execução de código)."""
    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        return (Path(self.marker).write_text, ("código do atacante executou",))


def _evil_pickle(marker) -> bytes:
    return pickle.dumps(_Boom(str(marker)))


def test_malicious_pickle_in_model_file_is_not_executed(tmp_path):
    _, _, mdir = trained(tmp_path)
    marker = tmp_path / "PWNED"
    (mdir / "model_v1.joblib").write_bytes(_evil_pickle(marker))   # atacante troca o arquivo
    det2 = Detector(mdir)                                          # reinício do agente
    assert not marker.exists(), "o agente executou código de um modelo adulterado!"
    assert det2.model is None


# ================================================================ mais ataques ao modelo
import base64
import stat

from orcs.signing import KeyRing, KeyringError, SignatureError


def _grow(s, det, target, max_tries=12):
    """Treina até haver `target` versões. O portão de validação pode rejeitar um candidato
    (é o comportamento desejado), então o teste insiste com dados novos."""
    seed = 100
    while det.version < target and seed < 100 + max_tries:
        for r in _normal_rows(seed=seed):
            s.add_baseline("n", r)
        try_update(s, det, shadow_s=0)  # quarentena do lote 2 fora do caminho deste teste
        seed += 1
    assert det.version >= target, "o atualizador não aprovou nenhum candidato"


def _events(det):
    return " | ".join(det.integrity_events)


def test_legit_model_loads_after_restart(tmp_path):
    _, det, mdir = trained(tmp_path)
    det2 = Detector(mdir)
    assert det2.model is not None and det2.version == det.version == 1
    assert det2.threshold == det.threshold and det2.integrity_events == []


def test_editing_the_threshold_disables_nothing(tmp_path):
    """Atacante muda o limiar para -999 (nada seria anômalo): a assinatura do meta quebra."""
    _, _, mdir = trained(tmp_path)
    meta = json.loads((mdir / "meta_v1.json").read_text())
    meta["threshold"] = -999.0
    (mdir / "meta_v1.json").write_text(json.dumps(meta))
    det2 = Detector(mdir)
    assert det2.model is None and "rejeitado" in _events(det2)


def test_unsigned_model_is_refused(tmp_path):
    _, _, mdir = trained(tmp_path)
    (mdir / "model_v1.sig").unlink()
    det2 = Detector(mdir)
    assert det2.model is None and "ausente" in _events(det2)


def test_signature_from_an_untrusted_key_is_refused(tmp_path):
    """Atacante gera a PRÓPRIA chave e assina o próprio modelo: não está em trusted/."""
    from orcs import detector as dmod
    _, _, mdir = trained(tmp_path)
    marker = tmp_path / "PWNED"
    evil = tmp_path / "evil_models"
    atk = Detector(evil, keyring=KeyRing(tmp_path / "atacante_keys"))
    # o atacante monta um "modelo" cujo pickle executaria código, assinado com a chave dele
    atk.register_candidate(_Boom(str(marker)), -0.1, {})
    for name in ("model_v1.joblib", "meta_v1.json", "model_v1.sig"):
        shutil.copy(evil / name, mdir / name)
    det2 = Detector(mdir)
    assert not marker.exists(), "executou código de um modelo assinado por chave não confiável!"
    assert det2.model is None and "não é confiável" in _events(det2)


def test_swapping_model_files_between_versions_is_refused(tmp_path):
    """Reaproveitar o arquivo de uma versão como se fosse outra (a assinatura amarra a versão)."""
    s, det, mdir = trained(tmp_path)
    _grow(s, det, 2)
    shutil.copy(mdir / "model_v1.joblib", mdir / "model_v2.joblib")   # v2 vira cópia da v1
    det2 = Detector(mdir)
    assert det2.version == 1, "deveria voltar para a versão válida (v1)"
    assert "v2 rejeitado" in _events(det2)


def test_tampered_latest_falls_back_to_previous_valid_version(tmp_path):
    s, det, mdir = trained(tmp_path)
    _grow(s, det, 2)
    marker = tmp_path / "PWNED"
    (mdir / f"model_v{det.version}.joblib").write_bytes(_evil_pickle(marker))
    det2 = Detector(mdir)
    assert not marker.exists() and det2.version == det.version - 1 and det2.model is not None
    assert "rejeitado" in _events(det2)


def test_deleting_or_forging_the_pointer_keeps_detection_on(tmp_path):
    _, det, mdir = trained(tmp_path)
    (mdir / "current.json").unlink()
    det2 = Detector(mdir)
    assert det2.model is not None and "ponteiro" in _events(det2)
    # ponteiro forjado: aponta para a versão certa mas com assinatura falsa
    forged = {"version": 1, "key_id": "0" * 16, "sig": base64.b64encode(b"x" * 64).decode()}
    (mdir / "current.json").write_text(json.dumps(forged))
    det3 = Detector(mdir)
    assert det3.model is not None and det3.version == 1      # o modelo em si é válido
    assert "ponteiro" in _events(det3)                       # ...mas o ponteiro forjado é denunciado


def test_old_unsigned_pointer_format_is_not_trusted(tmp_path):
    _, _, mdir = trained(tmp_path)
    (mdir / "current.json").write_text(json.dumps({"version": 1, "threshold": -999}))
    det2 = Detector(mdir)
    assert det2.model is not None and det2.threshold != -999
    assert det2.integrity_events, "um ponteiro sem assinatura deve gerar evento"


def test_symlinked_model_file_is_refused(tmp_path):
    _, _, mdir = trained(tmp_path)
    marker = tmp_path / "PWNED"
    target = tmp_path / "fora.joblib"
    target.write_bytes(_evil_pickle(marker))
    (mdir / "model_v1.joblib").unlink()
    (mdir / "model_v1.joblib").symlink_to(target)
    det2 = Detector(mdir)
    assert not marker.exists() and det2.model is None


def test_oversized_model_file_is_refused_without_loading(tmp_path):
    from orcs import detector as dmod
    _, _, mdir = trained(tmp_path)
    saved = dmod.MAX_MODEL_BYTES
    dmod.MAX_MODEL_BYTES = 1000          # qualquer modelo real passa a ser "grande demais"
    try:
        det2 = Detector(mdir)
    finally:
        dmod.MAX_MODEL_BYTES = saved
    assert det2.model is None and "grande demais" in _events(det2)


def test_insecure_keyring_makes_every_model_untrusted(tmp_path):
    """Se qualquer usuário pudesse escrever em keys/, poderia incluir a própria chave como confiável."""
    _, _, mdir = trained(tmp_path)
    os.chmod(tmp_path / "keys", 0o777)
    det2 = Detector(mdir)
    assert det2.model is None and "permiss" in _events(det2)
    os.chmod(tmp_path / "keys", 0o700)
    assert Detector(mdir).model is not None


def test_private_key_with_open_permissions_is_refused(tmp_path):
    _, _, mdir = trained(tmp_path)
    os.chmod(tmp_path / "keys" / "signing.key", 0o644)
    ring = KeyRing(tmp_path / "keys")
    try:
        ring.sign(b"x")
        assert False, "deveria recusar chave privada legível por outros"
    except KeyringError as e:
        assert "permiss" in str(e)


def test_trusted_vendor_key_is_accepted(tmp_path):
    """Modelo distribuído por um fornecedor: aceito só depois de 'keys trust'."""
    vendor = Detector(tmp_path / "vendor" / "models")           # chaveiro do fornecedor
    X = np.array(_normal_rows(400, seed=9))
    model, thr = Detector.build(X)
    v = vendor.register_candidate(model, thr, {"fornecedor": True})
    device_dir = tmp_path / "device"
    (device_dir / "models").mkdir(parents=True)
    for name in (f"model_v{v}.joblib", f"meta_v{v}.json", f"model_v{v}.sig"):
        shutil.copy(tmp_path / "vendor" / "models" / name, device_dir / "models" / name)
    dev = Detector(device_dir / "models")
    assert dev.model is None                                     # ainda não confia
    dev.keys.trust(vendor.keys.export_public())
    dev2 = Detector(device_dir / "models")
    assert dev2.model is not None and dev2.version == v          # agora confia (sem ponteiro: ok)


def test_rollback_skips_tampered_versions(tmp_path):
    s, det, mdir = trained(tmp_path)
    _grow(s, det, 3)
    assert det.version == 3
    (mdir / "model_v2.joblib").write_bytes(b"lixo")              # v2 adulterada
    assert det.rollback() and det.version == 1                   # pulou a v2
    assert "v2" in _events(det)


def test_activate_refuses_unverified_version(tmp_path):
    s, det, mdir = trained(tmp_path)
    (mdir / "model_v1.joblib").write_bytes(b"lixo")
    try:
        det.activate(1)
        assert False, "activate deveria recusar"
    except SignatureError:
        pass


def test_agent_turns_integrity_events_into_critical_alerts(tmp_path):
    from orcs.agent import Agent
    s, _, mdir = trained(tmp_path)
    (mdir / "meta_v1.json").write_text("{}")
    ag = Agent(store=Store(tmp_path))
    assert ag.det.model is None
    alerts = [a for a in ag.store.recent_alerts() if a[2] == "integridade"]
    assert alerts and alerts[0][4] == 5, "tentativa de adulteração deve virar alerta crítico"
    ev = [e["event"] for e in ag.store.audit.entries()]
    assert "alert" in ev


def test_state_dir_is_private(tmp_path):
    d = tmp_path / "estado"
    Store(d)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_replaying_an_old_signed_model_as_a_newer_version_is_refused(tmp_path):
    """Replay: copiar os TRÊS arquivos válidos da v1 e chamá-los de v2. Cada arquivo, sozinho,
    é autêntico, mas a assinatura e o meta dizem 'v1', e o detector exige que batam com o nome."""
    s, det, mdir = trained(tmp_path)
    for ext_src, ext_dst in (("joblib", "joblib"), ("json", "json"), ("sig", "sig")):
        src = mdir / (f"model_v1.{ext_src}" if ext_src != "json" else "meta_v1.json")
        dst = mdir / (f"model_v2.{ext_dst}" if ext_dst != "json" else "meta_v2.json")
        shutil.copy(src, dst)
    # com o ponteiro assinado intacto, a escolha é a v1 e a v2 forjada nem chega a ser considerada
    det2 = Detector(mdir)
    assert det2.version == 1 and det2.integrity_events == []
    # o atacante também apaga o ponteiro: agora a v2 (a "mais nova") seria candidata, e é recusada
    (mdir / "current.json").unlink()
    det3 = Detector(mdir)
    assert det3.version == 1, "a v2 forjada não pode ser aceita como versão nova"
    assert "v2 rejeitado" in _events(det3) and "outra versão" in _events(det3)


def test_signed_messages_bind_version_and_are_domain_separated():
    """Defesa em profundidade: a versão está DENTRO do que é assinado, e uma assinatura de modelo
    jamais vale como assinatura de ponteiro ou de manifesto."""
    from orcs import signing as sg
    d = "a" * 64
    assert sg.model_message(1, d, d) != sg.model_message(2, d, d)
    assert sg.pointer_message(1, d) != sg.pointer_message(2, d)
    assert len({sg.model_message(1, d, d), sg.pointer_message(1, d), sg.manifest_message(d)}) == 3
