from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from dapr_ledger.errors import KeyNotFoundError
from dapr_ledger.models import AllowlistConfig


class Signer(Protocol):
    key_id: str
    algorithm: str

    async def sign(self, digest: bytes) -> bytes: ...

    async def verify(self, digest: bytes, signature: bytes) -> bool: ...


class KeyResolver(Protocol):
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey: ...


def verify_es256_signature(
    public_key: ec.EllipticCurvePublicKey, digest: bytes, sig_b64: str
) -> bool:
    """Verify a base64-encoded 64-byte IEEE P1363 (r || s) ES256 signature."""
    try:
        signature = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der_sig = utils.encode_dss_signature(r, s)
    try:
        public_key.verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


class LocalSigner:
    """ECDSA P-256 (ES256) signer backed by a local PEM file."""

    algorithm: str = "ES256"

    def __init__(self, key_path: Path | str, public_key_export_path: Path | str | None = None) -> None:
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
            self.key_path.write_bytes(pem_bytes)
            os.chmod(self.key_path, 0o600)

        self._public_key = self._private_key.public_key()
        pub_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if public_key_export_path is not None:
            export_path = Path(public_key_export_path)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            export_path.write_bytes(pub_pem)
            os.chmod(export_path, 0o644)

        fingerprint = hashlib.sha256(pub_pem).hexdigest()[:12]
        self.key_id = f"local-es256-{fingerprint}"

    @property
    def public_pem(self) -> bytes:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    async def sign(self, digest: bytes) -> bytes:
        der_sig = self._private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der_sig)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    async def verify(self, digest: bytes, signature: bytes) -> bool:
        if len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        try:
            self._public_key.verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return True
        except InvalidSignature:
            return False


class AllowlistPolicy:
    """Enforces app_id -> (ledgers + key_ids) authorization and optional start version pins."""

    def __init__(self, config: AllowlistConfig) -> None:
        self.config = config

    def is_authorized(self, app_id: str, ledger_id: str, key_id: str) -> tuple[bool, str | None]:
        if self.config.allow_all_local and not self.config.apps:
            return True, None
        entry = self.config.apps.get(app_id)
        if entry is None:
            return False, f"unauthorized_app_id:{app_id}"
        if ledger_id not in entry.ledgers:
            return False, f"unauthorized_ledger_id:{app_id}/{ledger_id}"
        if key_id not in entry.key_ids:
            return False, f"unauthorized_key_id:{key_id}"
        return True, None

    def expected_start_version(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        pins = self.config.expected_start_versions
        for candidate in (
            f"{app_id}/{ledger_id}/{stream_key}",
            f"{app_id}/{ledger_id}/*",
            f"{app_id}/*/*",
        ):
            if candidate in pins:
                return pins[candidate]
        return None

    @classmethod
    def from_env(cls) -> AllowlistPolicy:
        raw_json = os.getenv("ALLOWLIST_JSON", "").strip()
        raw_path = os.getenv("ALLOWLIST_PATH", "").strip()
        backend = os.getenv("KEY_RESOLVER_BACKEND", "local").strip().lower()

        if raw_json:
            return cls(AllowlistConfig.model_validate_json(raw_json))
        if raw_path:
            data = json.loads(Path(raw_path).read_text(encoding="utf-8"))
            return cls(AllowlistConfig.model_validate(data))
        if backend == "azure":
            raise ValueError(
                "ALLOWLIST_JSON or ALLOWLIST_PATH is required when KEY_RESOLVER_BACKEND=azure"
            )
        return cls(AllowlistConfig(allow_all_local=True))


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
        self._fallback_key: ec.EllipticCurvePublicKey | None = None

        for kid, pem in (inline_pems or {}).items():
            _, pub_key = self._parse_pem_bytes(pem, source=kid)
            self._cache[kid] = pub_key
            if self._fallback_key is None:
                self._fallback_key = pub_key

    @staticmethod
    def _parse_pem_bytes(pub_bytes: bytes, *, source: str) -> tuple[str, ec.EllipticCurvePublicKey]:
        key = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise KeyNotFoundError(f"Expected EC public key in {source}")
        canonical_pub = key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fingerprint = hashlib.sha256(canonical_pub).hexdigest()[:12]
        return f"local-es256-{fingerprint}", key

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
                self._cache[pem_file.stem] = pub_key
                if self._fallback_key is None:
                    self._fallback_key = pub_key
        else:
            key_id, pub_key = self._load_pem(self._key_path)
            self._cache[key_id] = pub_key
            self._fallback_key = pub_key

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
        if self._fallback_key is not None:
            return self._fallback_key
        raise KeyNotFoundError(f"Local public key not found for {key_id}")
