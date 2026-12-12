from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from dapr_ledger.errors import KeyNotFoundError


class Signer(Protocol):
    key_id: str
    algorithm: str
    public_key: ec.EllipticCurvePublicKey

    async def sign(self, digest: bytes) -> bytes: ...


class KeyResolver(Protocol):
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey: ...


def compute_local_key_id(public_key: ec.EllipticCurvePublicKey) -> tuple[str, bytes]:
    """Return the deterministic local key_id and SubjectPublicKeyInfo PEM bytes."""
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fingerprint = hashlib.sha256(pub_pem).hexdigest()
    return f"local-es256-{fingerprint}", pub_pem


class SignerKeyResolver:
    """Single-key KeyResolver backed by an active Signer's public key."""

    def __init__(self, signer: Signer) -> None:
        self._signer = signer

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id != self._signer.key_id:
            raise KeyNotFoundError(f"Signing key {key_id!r} does not match active signer")
        return self._signer.public_key


class LocalSigner:
    """ECDSA P-256 (ES256) signer backed by a local PEM file."""

    algorithm: str = "ES256"

    def __init__(
        self, key_path: Path | str, public_key_export_path: Path | str | None = None
    ) -> None:
        self.key_path = Path(key_path)
        if self.key_path.exists():
            pem_bytes = self.key_path.read_bytes()
            private_key = serialization.load_pem_private_key(pem_bytes, password=None)
            if not isinstance(private_key, ec.EllipticCurvePrivateKey):
                raise ValueError(f"Expected EC private key in {self.key_path}")
            self._private_key = private_key
        else:
            self.key_path.parent.mkdir(parents=True, exist_ok=True)
            self._private_key = ec.generate_private_key(ec.SECP256R1())
            pem_bytes = self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(pem_bytes)
            os.chmod(self.key_path, 0o600)

        self.public_key = self._private_key.public_key()
        self.key_id, pub_pem = compute_local_key_id(self.public_key)
        self._pub_pem = pub_pem
        if public_key_export_path is not None:
            export_path = Path(public_key_export_path)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            export_path.write_bytes(pub_pem)
            os.chmod(export_path, 0o644)

    @property
    def public_pem(self) -> bytes:
        return self._pub_pem

    async def sign(self, digest: bytes) -> bytes:
        der_sig = self._private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der_sig)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class LocalPemKeyResolver:
    """Resolves ES256 public keys from local PEM file(s) or in-memory PEM bytes."""

    def __init__(
        self,
        key_path: Path | str | None = None,
        keys_by_id: dict[str, Path | str] | None = None,
        inline_pems: dict[str, bytes] | None = None,
    ) -> None:
        self._key_path = Path(key_path) if key_path is not None else None
        self._keys_by_id = {k: Path(v) for k, v in (keys_by_id or {}).items()}
        self._cache: dict[str, ec.EllipticCurvePublicKey] = {}

        for kid, pem in (inline_pems or {}).items():
            _, pub_key = self._parse_pem_bytes(pem, source=kid)
            self._cache[kid] = pub_key

    @staticmethod
    def _parse_pem_bytes(pub_bytes: bytes, *, source: str) -> tuple[str, ec.EllipticCurvePublicKey]:
        key = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise KeyNotFoundError(f"Expected EC public key in {source}")
        key_id, _ = compute_local_key_id(key)
        return key_id, key

    @classmethod
    def _load_pem(cls, path: Path) -> tuple[str, ec.EllipticCurvePublicKey]:
        return cls._parse_pem_bytes(path.read_bytes(), source=str(path))

    def _scan_path(self) -> None:
        if self._key_path is None or not self._key_path.exists():
            return
        if self._key_path.is_dir():
            for pem_file in sorted(self._key_path.glob("*.pem")):
                key_id, pub_key = self._load_pem(pem_file)
                self._cache[key_id] = pub_key
        else:
            key_id, pub_key = self._load_pem(self._key_path)
            self._cache[key_id] = pub_key

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id in self._cache:
            return self._cache[key_id]
        if key_id in self._keys_by_id:
            path = self._keys_by_id[key_id]
            if not path.exists():
                raise KeyNotFoundError(f"Public key file missing for {key_id}: {path}")
            _, pub_key = self._load_pem(path)
            self._cache[key_id] = pub_key
            return pub_key
        self._scan_path()
        if key_id in self._cache:
            return self._cache[key_id]
        raise KeyNotFoundError(f"Local public key not found for {key_id}")
