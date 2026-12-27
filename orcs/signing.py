"""Assinatura digital (Ed25519) e chaveiro local.

Por que existe: o modelo de IA é gravado com joblib, que usa pickle, e carregar um pickle
EXECUTA código. Quem conseguir escrever na pasta de modelos controlaria o agente (que roda com
privilégios). Também bastaria editar o limiar no JSON para desligar a detecção, sem executar nada.
Por isso nada é carregado antes de a assinatura ser verificada, e a verificação é feita sobre os
mesmos bytes que depois são carregados (sem brecha entre "checar" e "usar").

Modelo de confiança (leia as limitações no README):
  - Existe uma chave PRIVADA local (``signing.key``, só legível pelo dono) que assina o que o
    próprio agente treina. As chaves PÚBLICAS confiáveis ficam em ``trusted/``. Uma chave pública
    de fornecedor (modelos distribuídos por um servidor) entra ali com ``keys trust``.
  - Protege contra processos SEM privilégio, corrupção acidental e troca de arquivos. Quem já é
    root/administrador pode assinar o que quiser: nenhuma proteção local resiste a isso.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import stat
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PRIVATE_NAME = "signing.key"


class SignatureError(Exception):
    """Algo não pôde ser verificado: assinatura ausente/ inválida, arquivo suspeito."""


class KeyringError(SignatureError):
    """O chaveiro está inseguro ou inutilizável (permissões, link simbólico, chave ausente)."""


# ---------------------------------------------------------------- utilidades
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(obj) -> bytes:
    """JSON determinístico: a mesma estrutura sempre gera os mesmos bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _posix() -> bool:
    return os.name == "posix"


def read_regular_file(path, max_bytes: int, *, private: bool = False,
                      no_other_write: bool = False) -> bytes:
    """Lê um arquivo comum, recusando links simbólicos, tamanhos absurdos e (opcional)
    permissões inseguras. Levanta FileNotFoundError se não existir."""
    p = Path(path)
    if p.is_symlink():
        raise SignatureError(f"{p.name}: link simbólico não é aceito")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(p, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SignatureError(f"{p.name}: não é um arquivo comum")
        if _posix():
            if private and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
                raise KeyringError(f"{p.name}: permissões inseguras ({oct(st.st_mode & 0o777)}); "
                                   "deve pertencer ao dono e ser ilegível para os demais")
            if no_other_write and st.st_mode & 0o022:
                raise KeyringError(f"{p.name}: gravável por grupo/outros")
        if st.st_size > max_bytes:
            raise SignatureError(f"{p.name}: grande demais ({st.st_size} bytes)")
        buf = bytearray()
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > max_bytes:
                raise SignatureError(f"{p.name}: grande demais")
        return bytes(buf)
    finally:
        os.close(fd)


def atomic_write(path, data: bytes, mode: int = 0o644) -> None:
    """Grava num arquivo temporário e troca de nome: nunca deixa um arquivo pela metade."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def check_private_dir(path: Path) -> None:
    """O diretório precisa ser do usuário atual e fechado para os demais."""
    p = Path(path)
    if p.is_symlink():
        raise KeyringError(f"{p}: link simbólico não é aceito")
    if not _posix():
        return  # no Windows, o instalador aplica as ACLs (icacls)
    st = p.stat()
    if st.st_uid != os.geteuid():
        raise KeyringError(f"{p}: pertence a outro usuário (uid {st.st_uid})")
    if st.st_mode & 0o077:
        raise KeyringError(f"{p}: permissões abertas ({oct(st.st_mode & 0o777)}); use 0700")


def key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


# ---------------------------------------------------------------- mensagens assinadas
# Cada tipo de objeto tem um prefixo próprio: uma assinatura de modelo nunca vale como
# assinatura de ponteiro ou de manifesto (separação de domínios).
def model_message(version: int, model_sha: str, meta_sha: str) -> bytes:
    return f"orcs/model/v1\n{int(version)}\n{model_sha}\n{meta_sha}".encode("ascii")


def pointer_message(version: int, meta_sha: str) -> bytes:
    return f"orcs/current/v1\n{int(version)}\n{meta_sha}".encode("ascii")


def manifest_message(files_sha: str) -> bytes:
    return f"orcs/manifest/v1\n{files_sha}".encode("ascii")


# ---------------------------------------------------------------- chaveiro
class KeyRing:
    """Chaves em ``<dir>/``: ``signing.key`` (privada), ``trusted/*.pub`` (públicas confiáveis)
    e segredos auxiliares (ex.: chave do log de auditoria)."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.trusted_dir = self.dir / "trusted"
        self.private_path = self.dir / PRIVATE_NAME
        self.warnings: list[str] = []

    # --- preparo e permissões ---
    def _ready(self, create: bool) -> bool:
        d = self.dir
        if d.is_symlink():
            raise KeyringError(f"{d}: link simbólico não é aceito")
        if not d.exists():
            if not create:
                return False
            d.mkdir(parents=True, exist_ok=True)
            if _posix():
                os.chmod(d, 0o700)
        check_private_dir(d)
        t = self.trusted_dir
        if t.is_symlink():
            raise KeyringError(f"{t}: link simbólico não é aceito")
        if not t.exists():
            if not create:
                return False
            t.mkdir(exist_ok=True)
            if _posix():
                os.chmod(t, 0o700)
        check_private_dir(t)
        return True

    def has_private(self) -> bool:
        return os.path.lexists(self.private_path)

    # --- chave local ---
    def _load_private(self) -> Ed25519PrivateKey:
        data = read_regular_file(self.private_path, 4096, private=True)
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError) as e:
            raise KeyringError(f"chave privada ilegível: {e}") from e
        if not isinstance(key, Ed25519PrivateKey):
            raise KeyringError("a chave privada não é Ed25519")
        return key

    @staticmethod
    def _pub_pem(public_key: Ed25519PublicKey) -> bytes:
        return public_key.public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo)

    def ensure_local_key(self) -> str:
        """Gera a chave local se ainda não existir. Devolve o id da chave."""
        self._ready(True)
        if self.has_private():
            priv = self._load_private()
        else:
            priv = Ed25519PrivateKey.generate()
            pem = priv.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
            fd = os.open(self.private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
        kid = key_id(priv.public_key())
        pub = self.trusted_dir / f"{kid}.pub"
        if not os.path.lexists(pub):
            atomic_write(pub, self._pub_pem(priv.public_key()), 0o644)
        return kid

    def export_public(self) -> bytes:
        self.ensure_local_key()
        return self._pub_pem(self._load_private().public_key())

    def sign(self, message: bytes) -> tuple[str, bytes]:
        kid = self.ensure_local_key()
        return kid, self._load_private().sign(message)

    # --- chaves confiáveis ---
    def trusted_keys(self) -> dict[str, Ed25519PublicKey]:
        if not self._ready(False):
            return {}
        out: dict[str, Ed25519PublicKey] = {}
        for p in sorted(self.trusted_dir.glob("*.pub")):
            try:
                key = serialization.load_pem_public_key(
                    read_regular_file(p, 4096, no_other_write=True))
                if isinstance(key, Ed25519PublicKey):
                    out[key_id(key)] = key  # o id vem do CONTEÚDO, nunca do nome do arquivo
            except (SignatureError, OSError, ValueError, TypeError) as e:
                self.warnings.append(f"{p.name}: {e}")
        return out

    def trust(self, pem: bytes) -> str:
        """Passa a confiar numa chave pública (ex.: a do fornecedor dos modelos)."""
        self._ready(True)
        try:
            key = serialization.load_pem_public_key(pem)
        except (ValueError, TypeError) as e:
            raise KeyringError(f"chave pública inválida: {e}") from e
        if not isinstance(key, Ed25519PublicKey):
            raise KeyringError("só chaves Ed25519 são aceitas")
        kid = key_id(key)
        atomic_write(self.trusted_dir / f"{kid}.pub", self._pub_pem(key), 0o644)
        return kid

    def verify(self, kid: str, message: bytes, signature: bytes) -> None:
        key = self.trusted_keys().get(kid)
        if key is None:
            raise SignatureError(f"a chave {kid!r} não é confiável neste computador")
        try:
            key.verify(signature, message)
        except InvalidSignature as e:
            raise SignatureError("assinatura inválida") from e

    # --- segredos auxiliares (ex.: HMAC do log de auditoria) ---
    def secret(self, name: str, size: int = 32, create: bool = True) -> bytes:
        if "/" in name or "\\" in name or name.startswith("."):
            raise KeyringError("nome de segredo inválido")
        if not self._ready(create):
            raise KeyringError("chaveiro inexistente")
        path = self.dir / name
        if os.path.lexists(path):
            return read_regular_file(path, 4096, private=True)
        if not create:
            raise KeyringError(f"segredo {name!r} ausente")
        data = secrets.token_bytes(size)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return data
