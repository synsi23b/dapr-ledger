from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec

from dapr_ledger._internal import close_resource, close_resources, validate_pos_float
from dapr_ledger.azure_blob import (
    DEFAULT_BLOB_CONCURRENCY as DEFAULT_BLOB_CONCURRENCY,
)
from dapr_ledger.azure_blob import (
    AzureBlobCheckpointStorage as AzureBlobCheckpointStorage,
)
from dapr_ledger.azure_blob import (
    AzureBlobClient as AzureBlobClient,
)
from dapr_ledger.azure_blob import (
    _close_on_init_error as _close_on_init_error,
)
from dapr_ledger.azure_blob import (
    if_not_modified_match_condition as if_not_modified_match_condition,
)
from dapr_ledger.azure_blob import (
    is_azure_error as is_azure_error,
)
from dapr_ledger.azure_blob import (
    is_blob_conflict as is_blob_conflict,
)
from dapr_ledger.errors import KeyNotFoundError, KeyResolutionTransientError

logger = logging.getLogger(__name__)
_KV_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9_-]{1,128}\Z")


def _require_azure_keyvault():
    try:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import CryptographyClient, SignatureAlgorithm
    except ImportError as exc:
        raise ImportError(
            'Azure Key Vault support requires the "azure" extra: pip install "dapr-ledger[azure]"'
        ) from exc
    return DefaultAzureCredential, KeyClient, CryptographyClient, SignatureAlgorithm


def _jwk_to_ec_public_key(kv_key: Any, key_id: str) -> ec.EllipticCurvePublicKey:
    jwk = getattr(kv_key, "key", None)
    if not jwk:
        raise KeyNotFoundError(f"Key Vault key {key_id} has no JWK")
    kty = getattr(jwk, "kty", None)
    if kty is not None and str(getattr(kty, "value", kty)).upper() not in ("EC", "EC-HSM"):
        raise KeyNotFoundError(f"Key Vault key {key_id} is not an EC key")
    crv = getattr(jwk, "crv", None)
    if crv is not None and str(getattr(crv, "value", crv)).upper() != "P-256":
        raise KeyNotFoundError(f"Key Vault key {key_id} is not P-256")
    raw_x, raw_y = getattr(jwk, "x", None), getattr(jwk, "y", None)
    if (
        not isinstance(raw_x, (bytes, bytearray))
        or not isinstance(raw_y, (bytes, bytearray))
        or not raw_x
        or not raw_y
    ):
        raise KeyNotFoundError(f"Key Vault key {key_id} has no EC public coordinates")
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(raw_x, "big"), int.from_bytes(raw_y, "big"), ec.SECP256R1()
        ).public_key()
    except ValueError as exc:
        raise KeyNotFoundError(f"Invalid P-256 public key {key_id}: {exc}") from exc


@dataclass(slots=True, eq=False)
class _SignerKeyState:
    key_id: str
    public_key: ec.EllipticCurvePublicKey
    crypto: Any
    owns_crypto: bool
    inflight: int = 0
    retired: bool = False


class AzureKeyVaultSigner:
    """ECDSA P-256 (ES256) signer backed by Azure Key Vault CryptographyClient."""

    algorithm: str = "ES256"

    def __init__(
        self,
        vault_url: str | None = None,
        key_name: str | None = None,
        *,
        key_client: Any = None,
        crypto_client: Any = None,
        crypto_client_factory: Callable[[Any], Any] | None = None,
        key_id: str | None = None,
        public_key: ec.EllipticCurvePublicKey | None = None,
        refresh_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._refresh_interval_seconds = validate_pos_float(
            "refresh_interval_seconds", refresh_interval_seconds, allow_none=True
        )
        self._clock = clock
        self._credential: Any = None
        self._owned_key_client: Any = None
        self._key_client: Any = key_client
        self._key_name: str | None = key_name
        self._crypto_client_factory: Callable[[Any], Any] | None = None
        self._state_lock = threading.Lock()
        self._refresh_lock = asyncio.Lock()
        self._retired_states: set[_SignerKeyState] = set()

        if crypto_client is not None and crypto_client_factory is not None:
            raise ValueError("Pass either crypto_client or crypto_client_factory, not both")
        if crypto_client is not None:
            if self._refresh_interval_seconds is not None:
                raise ValueError(
                    "refresh_interval_seconds requires vault_url/key_name or crypto_client_factory"
                )
            kid, pub = self._resolve_static_key(key_client, key_name, key_id, public_key)
            self._state = _SignerKeyState(kid, pub, crypto_client, owns_crypto=False)
        elif crypto_client_factory is not None:
            if key_client is None or not key_name:
                raise ValueError("Injected crypto_client_factory requires key_client and key_name")
            self._crypto_client_factory = crypto_client_factory
            kv_key = key_client.get_key(key_name)
            kid = str(kv_key.id)
            pub = _jwk_to_ec_public_key(kv_key, kid)
            self._state = _SignerKeyState(kid, pub, crypto_client_factory(kv_key), owns_crypto=True)
        else:
            if not vault_url or not key_name:
                raise ValueError("vault_url and key_name are required")
            self._state = self._init_production_client(vault_url, key_name, key_client)

        self._last_checked = clock()

    @staticmethod
    def _resolve_static_key(
        key_client: Any,
        key_name: str | None,
        key_id: str | None,
        public_key: ec.EllipticCurvePublicKey | None,
    ) -> tuple[str, ec.EllipticCurvePublicKey]:
        if key_id is not None and public_key is not None:
            if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
                public_key.curve, ec.SECP256R1
            ):
                raise ValueError("Expected EC P-256 public_key")
            return key_id, public_key
        if key_client is not None and key_name:
            kv_key = key_client.get_key(key_name)
            kid = str(kv_key.id)
            return kid, _jwk_to_ec_public_key(kv_key, kid)
        raise ValueError(
            "Injected crypto_client requires (key_id, public_key) or (key_client, key_name)"
        )

    def _init_production_client(
        self, vault_url: str, key_name: str, key_client: Any
    ) -> _SignerKeyState:
        DefaultAzureCredential, KeyClient, CryptographyClient, _ = _require_azure_keyvault()
        self._credential = DefaultAzureCredential()
        try:
            if key_client is None:
                resolved_key_client = KeyClient(vault_url=vault_url, credential=self._credential)
                self._owned_key_client = resolved_key_client
            else:
                resolved_key_client = key_client
            kv_key = resolved_key_client.get_key(key_name)
            kid = str(kv_key.id)
            pub = _jwk_to_ec_public_key(kv_key, kid)
            self._key_client = resolved_key_client
            self._crypto_client_factory = lambda kv: CryptographyClient(
                kv, credential=self._credential
            )
            return _SignerKeyState(kid, pub, self._crypto_client_factory(kv_key), owns_crypto=True)
        except BaseException:
            _close_on_init_error(self._owned_key_client, self._credential)
            raise

    @property
    def key_id(self) -> str:
        """Active versioned Azure Key Vault key URL."""
        return self._state.key_id

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        """Active EC P-256 public key retrieved from Azure Key Vault."""
        return self._state.public_key

    @property
    def refresh_interval_seconds(self) -> float | None:
        """Optional automatic refresh interval in seconds, or None when manual-only."""
        return self._refresh_interval_seconds

    def _is_throttled(self, now: float, *, force: bool) -> bool:
        return (
            not force
            and self._refresh_interval_seconds is not None
            and (now - self._last_checked) < self._refresh_interval_seconds
        )

    async def _close_retired_crypto(self, state: _SignerKeyState) -> None:
        try:
            await close_resource(state.crypto)
        except Exception as exc:
            logger.warning(
                "Failed closing retired Azure Key Vault crypto client for %s: %s",
                state.key_id,
                exc,
            )

    async def reload(self, *, force: bool = False) -> bool:
        """Refresh the active signing key version from Azure Key Vault when changed.

        Returns True when rotated to a new versioned key_id, or False when
        non-refreshable, throttled, unchanged, or when refresh fails (keeping
        the last known-good key).
        """
        key_client = self._key_client
        key_name = self._key_name
        factory = self._crypto_client_factory
        if key_client is None or not key_name or factory is None:
            return False
        if self._is_throttled(self._clock(), force=force):
            return False
        async with self._refresh_lock:
            now = self._clock()
            if self._is_throttled(now, force=force):
                return False
            self._last_checked = now
            try:
                kv_key = await asyncio.to_thread(key_client.get_key, key_name)
                new_kid = str(kv_key.id)
                if new_kid == self._state.key_id:
                    return False
                new_pub = _jwk_to_ec_public_key(kv_key, new_kid)
                new_crypto = factory(kv_key)
            except Exception as exc:
                logger.warning(
                    "Failed refreshing Azure Key Vault signing key %s; keeping active key %s: %s",
                    key_name,
                    self._state.key_id,
                    exc,
                )
                return False
            with self._state_lock:
                old_state = self._state
                old_state.retired = True
                self._state = _SignerKeyState(new_kid, new_pub, new_crypto, owns_crypto=True)
                close_now = old_state.inflight == 0
                if not close_now:
                    self._retired_states.add(old_state)
            logger.info("Rotated AzureKeyVaultSigner key from %s to %s", old_state.key_id, new_kid)
            if close_now:
                await self._close_retired_crypto(old_state)
            return True

    async def sign_with_metadata(self, digest: bytes) -> tuple[bytes, str, str]:
        """Sign digest and atomically return (signature_bytes, key_id, algorithm)."""
        if self._refresh_interval_seconds is not None:
            await self.reload(force=False)
        try:
            from azure.keyvault.keys.crypto import SignatureAlgorithm

            alg: Any = SignatureAlgorithm.es256
        except ImportError:
            alg = "ES256"
        with self._state_lock:
            state = self._state
            state.inflight += 1
        try:
            result = await asyncio.to_thread(state.crypto.sign, alg, digest)
            sig = bytes(result.signature)
            if len(sig) != 64:
                raise ValueError(f"Expected 64-byte ES256 signature, got {len(sig)} bytes")
            return sig, state.key_id, self.algorithm
        finally:
            with self._state_lock:
                state.inflight -= 1
                close_retired = (
                    state.retired and state.inflight == 0 and state in self._retired_states
                )
                if close_retired:
                    self._retired_states.discard(state)
            if close_retired:
                await self._close_retired_crypto(state)

    async def sign(self, digest: bytes) -> bytes:
        sig, _, _ = await self.sign_with_metadata(digest)
        return sig

    async def close(self) -> None:
        with self._state_lock:
            cryptos = [self._state.crypto] if self._state.owns_crypto else []
            cryptos.extend(s.crypto for s in self._retired_states)
            self._retired_states.clear()
        await close_resources(*cryptos, self._owned_key_client, self._credential)


class AzureKeyVaultKeyResolver:
    """Resolves ES256 public keys from Azure Key Vault by exact versioned key_id."""

    def __init__(
        self,
        *,
        allowed_vault_hosts: Iterable[str] | None = None,
        allowed_key_names: Iterable[str] | None = None,
        key_client_factory: Callable[[str], Any] | None = None,
        _allow_any_host: bool = False,
    ) -> None:
        self._key_client_factory = key_client_factory
        if _allow_any_host:
            self._allowed_hosts: frozenset[str] | None = None
        else:
            parsed_hosts: list[str] = []
            for h in allowed_vault_hosts or ():
                raw_h = h.strip().lower().removesuffix(":443")
                if not raw_h:
                    continue
                if (
                    "://" in raw_h
                    or any(c in raw_h for c in "\\/?#@")
                    or any(c.isspace() for c in raw_h)
                ):
                    raise ValueError(
                        f"Invalid Key Vault host {h!r}; pass host[:port] without URL scheme or path"
                    )
                parsed_hosts.append(raw_h)
            hosts = frozenset(parsed_hosts)
            if not hosts:
                raise ValueError(
                    "allowed_vault_hosts is required; use AzureKeyVaultKeyResolver.create_unsafe() "
                    "to allow any host"
                )
            self._allowed_hosts = hosts
        if allowed_key_names is not None:
            names = frozenset(n.strip() for n in allowed_key_names if n.strip())
            if not names:
                raise ValueError("allowed_key_names cannot be empty when specified")
            self._allowed_key_names: frozenset[str] | None = names
        else:
            self._allowed_key_names = None
        self._credential: Any = None
        if key_client_factory is None:
            DefaultAzureCredential, _, _, _ = _require_azure_keyvault()
            self._credential = DefaultAzureCredential()
        self._clients: dict[str, Any] = {}
        self._cache: dict[tuple[str, str, str], ec.EllipticCurvePublicKey] = {}

    @property
    def allowed_vault_hosts(self) -> frozenset[str] | None:
        """Allowed Key Vault host[:port] values, or None when unsafe any-host mode is enabled."""
        return self._allowed_hosts

    @classmethod
    def create_unsafe(
        cls,
        *,
        key_client_factory: Callable[[str], Any] | None = None,
        allowed_key_names: Iterable[str] | None = None,
    ) -> AzureKeyVaultKeyResolver:
        """Create a Key Vault resolver allowing any HTTPS host (insecure dev/test only)."""
        return cls(
            key_client_factory=key_client_factory,
            allowed_key_names=allowed_key_names,
            _allow_any_host=True,
        )

    def _parse_key_id(self, key_id: str) -> tuple[str, str, str]:
        if (
            not isinstance(key_id, str)
            or len(key_id) > 512
            or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F or c in "?#;@\\" for c in key_id)
        ):
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        parsed = urlparse(key_id)
        try:
            port = parsed.port
        except ValueError as exc:
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}") from exc
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.params
            or parsed.query
            or parsed.fragment
        ):
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        host = parsed.hostname.lower()
        netloc = f"{host}:{port}" if port and port != 443 else host
        if parsed.netloc.lower() not in (netloc, f"{host}:443"):
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        parts = parsed.path.split("/")
        if (
            len(parts) != 4
            or parts[0] != ""
            or parts[1] != "keys"
            or not _KV_SEGMENT_RE.fullmatch(parts[2])
            or not _KV_SEGMENT_RE.fullmatch(parts[3])
        ):
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        key_name, key_version = parts[2], parts[3]
        if self._allowed_hosts is not None and netloc not in self._allowed_hosts:
            raise KeyNotFoundError(f"Key Vault host not allowed: {netloc}")
        if self._allowed_key_names is not None and key_name not in self._allowed_key_names:
            raise KeyNotFoundError(f"Key Vault key name not allowed: {key_name}")
        return f"https://{netloc}", key_name, key_version

    def _get_client(self, vault_url: str) -> Any:
        if vault_url not in self._clients:
            if self._key_client_factory is not None:
                self._clients[vault_url] = self._key_client_factory(vault_url)
            else:
                _, KeyClient, _, _ = _require_azure_keyvault()
                self._clients[vault_url] = KeyClient(
                    vault_url=vault_url, credential=self._credential
                )
        return self._clients[vault_url]

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        cache_key = self._parse_key_id(key_id)
        if cache_key in self._cache:
            return self._cache[cache_key]

        vault_url, key_name, key_version = cache_key
        client = self._get_client(vault_url)
        try:
            kv_key = await asyncio.to_thread(client.get_key, key_name, version=key_version)
        except Exception as exc:
            if is_azure_error(exc, "ResourceNotFoundError"):
                raise KeyNotFoundError(f"Key Vault key not found: {key_id}") from exc
            if is_azure_error(exc, "HttpResponseError"):
                if getattr(exc, "status_code", None) in (403, 404):
                    raise KeyNotFoundError(f"Key Vault key inaccessible: {key_id}") from exc
                raise KeyResolutionTransientError(f"Key Vault error for {key_id}: {exc}") from exc
            raise KeyResolutionTransientError(f"Key Vault unavailable for {key_id}: {exc}") from exc

        pub_key = _jwk_to_ec_public_key(kv_key, key_id)
        self._cache[cache_key] = pub_key
        return pub_key

    async def close(self) -> None:
        clients = list(self._clients.values())
        self._clients.clear()
        await close_resources(*clients, self._credential)
