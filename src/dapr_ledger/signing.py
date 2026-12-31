from __future__ import annotations

import hashlib
import logging
import os
import time
import uuid
from collections.abc import Callable, Collection
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from dapr_ledger._internal import _MISSING, FailClosedReloader, stat_fingerprint
from dapr_ledger.errors import KeyNotFoundError
from dapr_ledger.models import UNSIGNED_ALGORITHM, UNSIGNED_KEY_ID

logger = logging.getLogger(__name__)


class Signer(Protocol):
    @property
    def key_id(self) -> str: ...
    @property
    def algorithm(self) -> str: ...
    @property
    def public_key(self) -> ec.EllipticCurvePublicKey | None: ...

    async def sign(self, digest: bytes) -> bytes: ...


async def sign_digest(signer: Signer, digest: bytes) -> tuple[bytes, str, str]:
    """Sign digest and atomically return (signature_bytes, key_id, algorithm).

    Delegates to ``signer.sign_with_metadata(digest)`` when implemented so
    rotating signers cannot tear between the signing key and stamped key_id.
    """
    sign_with_meta = getattr(signer, "sign_with_metadata", None)
    if callable(sign_with_meta):
        return await sign_with_meta(digest)
    sig = await signer.sign(digest)
    return sig, signer.key_id, signer.algorithm


class KeyResolver(Protocol):
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey: ...


class NoopSigner:
    """Unsigned signer for RBAC-protected Direct-to-WORM hash-chain mode."""

    algorithm: str = UNSIGNED_ALGORITHM
    key_id: str = UNSIGNED_KEY_ID
    public_key: ec.EllipticCurvePublicKey | None = None

    async def sign(self, digest: bytes) -> bytes:
        return b""


class NoopKeyResolver:
    """Sentinel KeyResolver enabling unsigned hash-chain verification."""

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        raise KeyNotFoundError(f"NoopKeyResolver has no public keys for {key_id!r}")


def is_supported_algorithm(algorithm: str, key_resolver: KeyResolver) -> bool:
    """Return True when algorithm is accepted by key_resolver."""
    return algorithm == "ES256" or (
        algorithm == UNSIGNED_ALGORITHM and isinstance(key_resolver, NoopKeyResolver)
    )


def is_authorized_signer(
    key_id: str,
    algorithm: str,
    key_resolver: KeyResolver,
    *,
    allowed_key_ids: Collection[str] | None = None,
) -> bool:
    """Return True when key_id is allowed and algorithm is supported by key_resolver."""
    return (allowed_key_ids is None or key_id in allowed_key_ids) and is_supported_algorithm(
        algorithm, key_resolver
    )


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
        if key_id != self._signer.key_id or self._signer.public_key is None:
            raise KeyNotFoundError(f"Signing key {key_id!r} does not match active signer")
        return self._signer.public_key


def _write_temp_pem(target: Path, data: bytes, mode: int) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write writing PEM")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, mode)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return tmp


class LocalSigner:
    """ECDSA P-256 (ES256) signer backed by a local PEM file."""

    algorithm: str = "ES256"

    @staticmethod
    def _load_p256_private(path: Path) -> ec.EllipticCurvePrivateKey:
        private_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
            private_key.curve, ec.SECP256R1
        ):
            raise ValueError(f"Expected EC P-256 private key in {path}")
        return private_key

    def __init__(
        self, key_path: Path | str, public_key_export_path: Path | str | None = None
    ) -> None:
        self.key_path = Path(key_path)
        try:
            self._private_key = self._load_p256_private(self.key_path)
        except FileNotFoundError:
            generated = ec.generate_private_key(ec.SECP256R1())
            pem_bytes = generated.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            tmp = _write_temp_pem(self.key_path, pem_bytes, 0o600)
            try:
                try:
                    os.link(tmp, self.key_path)
                    self._private_key = generated
                except FileExistsError:
                    self._private_key = self._load_p256_private(self.key_path)
                except OSError:
                    if self.key_path.exists():
                        self._private_key = self._load_p256_private(self.key_path)
                    else:
                        os.replace(tmp, self.key_path)
                        self._private_key = generated
            finally:
                tmp.unlink(missing_ok=True)

        self.public_key = self._private_key.public_key()
        self.key_id, pub_pem = compute_local_key_id(self.public_key)
        self._pub_pem = pub_pem
        if public_key_export_path is not None:
            export_path = Path(public_key_export_path)
            tmp_pub = _write_temp_pem(export_path, pub_pem, 0o644)
            try:
                os.replace(tmp_pub, export_path)
            finally:
                tmp_pub.unlink(missing_ok=True)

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
        *,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._key_path = Path(key_path) if key_path is not None else None
        self._keys_by_id = {k: Path(v) for k, v in (keys_by_id or {}).items()}
        self._inline_keys: dict[str, ec.EllipticCurvePublicKey] = {}
        self._loaded_by_id_keys: set[str] = set()
        self._had_key_path_keys = False
        self._ignored_bad_files: dict[Path, tuple[int, int, int] | None] = {}
        has_sources = self._key_path is not None or bool(self._keys_by_id)
        self._reloader: FailClosedReloader[dict[str, ec.EllipticCurvePublicKey]] = (
            FailClosedReloader(
                fingerprint=self._compute_fingerprint if has_sources else None,
                loader=self._load_disk_keys_snapshot if has_sources else None,
                initial=_MISSING if has_sources else {},
                reload_interval_seconds=reload_interval_seconds,
                clock=clock,
                error_types=(KeyNotFoundError, OSError, ValueError),
                on_error=lambda exc: logger.warning(
                    "Failed reloading public keys; keeping last known-good keys: %s", exc
                ),
            )
        )

        for kid, pem in (inline_pems or {}).items():
            _, pub_key = self._parse_pem_bytes(pem, source=kid)
            self._inline_keys[kid] = pub_key

    @staticmethod
    def _parse_pem_bytes(pub_bytes: bytes, *, source: str) -> tuple[str, ec.EllipticCurvePublicKey]:
        try:
            key = serialization.load_pem_public_key(pub_bytes)
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise KeyNotFoundError(f"Invalid public key PEM in {source}: {exc}") from exc
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise KeyNotFoundError(f"Expected EC P-256 public key in {source}")
        key_id, _ = compute_local_key_id(key)
        return key_id, key

    @classmethod
    def _load_pem(cls, path: Path) -> tuple[str, ec.EllipticCurvePublicKey]:
        return cls._parse_pem_bytes(path.read_bytes(), source=str(path))

    def _compute_fingerprint(self) -> Any:
        kp_fp: Any = None
        if self._key_path is not None:
            kp_stat = stat_fingerprint(self._key_path)
            if kp_stat is None:
                kp_fp = ("missing",)
            elif self._key_path.is_dir():
                entries = tuple(
                    (p.name, stat_fingerprint(p)) for p in sorted(self._key_path.glob("*.pem"))
                )
                kp_fp = ("dir", kp_stat, entries)
            else:
                kp_fp = ("file", kp_stat)
        by_id_fp = tuple((kid, stat_fingerprint(p)) for kid, p in sorted(self._keys_by_id.items()))
        return (kp_fp, by_id_fp)

    def _load_disk_keys(
        self, *, fail_on_error: bool
    ) -> tuple[dict[str, ec.EllipticCurvePublicKey], bool, set[str]]:
        loaded: dict[str, ec.EllipticCurvePublicKey] = {}
        loaded_by_id: set[str] = set()
        for kid, path in self._keys_by_id.items():
            if not path.exists():
                if fail_on_error and kid in self._loaded_by_id_keys:
                    raise KeyNotFoundError(f"Public key file missing for {kid}: {path}")
                continue
            _, pub_key = self._load_pem(path)
            loaded[kid] = pub_key
            loaded_by_id.add(kid)

        kp_loaded = False
        if self._key_path is not None:
            if not self._key_path.exists():
                if fail_on_error and self._had_key_path_keys:
                    raise KeyNotFoundError(f"Public key path missing: {self._key_path}")
                return loaded, False, loaded_by_id
            if self._key_path.is_dir():
                pem_files = sorted(self._key_path.glob("*.pem"))
                pem_set = set(pem_files)
                for stale in set(self._ignored_bad_files) - pem_set:
                    del self._ignored_bad_files[stale]
                dir_keys = 0
                for pem_file in pem_files:
                    fp = stat_fingerprint(pem_file)
                    try:
                        key_id, pub_key = self._load_pem(pem_file)
                        loaded[key_id] = pub_key
                        dir_keys += 1
                    except (KeyNotFoundError, OSError) as exc:
                        if fail_on_error and self._ignored_bad_files.get(pem_file, object()) != fp:
                            raise KeyNotFoundError(
                                f"Invalid public key PEM during reload {pem_file}: {exc}"
                            ) from exc
                        if not fail_on_error:
                            self._ignored_bad_files[pem_file] = fp
                        logger.warning("Skipping invalid public key PEM %s: %s", pem_file, exc)
                if fail_on_error and self._had_key_path_keys and dir_keys == 0:
                    raise KeyNotFoundError(f"No valid public keys found in {self._key_path}")
                kp_loaded = dir_keys > 0
            else:
                key_id, pub_key = self._load_pem(self._key_path)
                loaded[key_id] = pub_key
                kp_loaded = True
        return loaded, kp_loaded, loaded_by_id

    def _load_disk_keys_snapshot(self, is_reload: bool) -> dict[str, ec.EllipticCurvePublicKey]:
        new_keys, kp_loaded, loaded_by_id = self._load_disk_keys(fail_on_error=is_reload)
        self._loaded_by_id_keys |= loaded_by_id
        self._had_key_path_keys = kp_loaded
        return new_keys

    def reload(self, *, force: bool = False) -> bool:
        """Reload public keys from disk if changed, failing closed to last known-good."""
        return self._reloader.reload(force=force)

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id in self._inline_keys:
            return self._inline_keys[key_id]
        file_keys = self._reloader.get()
        if key_id in file_keys:
            return file_keys[key_id]
        if key_id in self._keys_by_id and not self._keys_by_id[key_id].exists():
            raise KeyNotFoundError(
                f"Public key file missing for {key_id}: {self._keys_by_id[key_id]}"
            )
        raise KeyNotFoundError(f"Local public key not found for {key_id}")
