from __future__ import annotations

import asyncio
import inspect
import logging
import re
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Self, cast
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec

from dapr_ledger._internal import close_resource, close_resources, validate_pos_float
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    KeyNotFoundError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import (
    LEDGER_POLICY_MARKERS,
    BaseCheckpointStorage,
    checkpoint_blob_name,
    cursor_blob_name,
    halt_blob_name,
    incident_blob_name,
    policy_blob_name,
    select_latest_checkpoint_blob,
    stream_blob_prefix,
)

logger = logging.getLogger(__name__)
DEFAULT_BLOB_CONCURRENCY = 16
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


def is_azure_error(exc: Exception, *names: str) -> bool:
    """Return True if exc matches any named Azure SDK exception class."""
    try:
        from azure.core import exceptions as azure_exceptions

        for name in names:
            cls = getattr(azure_exceptions, name, None)
            if isinstance(cls, type) and isinstance(exc, cls):
                return True
    except ImportError:
        pass
    return any(base.__name__ in names for base in type(exc).__mro__)


def is_blob_conflict(exc: Exception) -> bool:
    """Return True if exc represents an Azure Blob precondition or already-exists conflict."""
    return (
        is_azure_error(exc, "ResourceExistsError", "ResourceModifiedError")
        or (
            is_azure_error(exc, "HttpResponseError")
            and getattr(exc, "status_code", None) in (409, 412)
        )
        or "BlobAlreadyExists" in str(exc)
        or "ConditionNotMet" in str(exc)
    )


def _close_on_init_error(*objs: Any) -> None:
    for obj in objs:
        if obj is None:
            continue
        close_fn = getattr(obj, "close", None)
        if not callable(close_fn):
            continue
        try:
            res = close_fn()
            if inspect.isawaitable(res):
                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(cast(Any, res))
                except RuntimeError:
                    asyncio.run(cast(Any, res))
        except Exception as exc:
            logger.debug("Ignoring close error during init cleanup: %s", exc)


def if_not_modified_match_condition() -> Any:
    """Return Azure MatchConditions.IfNotModified, or a string fallback without azure-core."""
    try:
        from azure.core import MatchConditions

        return MatchConditions.IfNotModified
    except ImportError:
        return "IfNotModified"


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
                await close_resource(old_state.crypto)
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
                await close_resource(state.crypto)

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


def _open_blob_service_client(
    *,
    connection_string: str | None,
    account_url: str | None,
    blob_service_client: Any,
    caller_name: str,
) -> tuple[Any, Any, bool]:
    if blob_service_client is not None:
        return blob_service_client, None, False
    try:
        from azure.storage.blob.aio import BlobServiceClient
    except ImportError as exc:
        raise ImportError(
            f'{caller_name} requires the "azure" extra: pip install "dapr-ledger[azure]"'
        ) from exc
    if connection_string:
        return BlobServiceClient.from_connection_string(connection_string), None, True
    if account_url:
        from azure.identity.aio import DefaultAzureCredential

        credential = DefaultAzureCredential()
        try:
            service = BlobServiceClient(account_url=account_url, credential=credential)
        except BaseException:
            _close_on_init_error(credential)
            raise
        return service, credential, True
    raise ValueError("Either connection_string, account_url, or blob_service_client is required")


class AzureBlobClient:
    """Deep Azure Blob helper owning client lifecycle, concurrency, and error mapping."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        blob_service_client: Any = None,
        concurrency: int = DEFAULT_BLOB_CONCURRENCY,
        caller_name: str = "AzureBlobClient",
    ) -> None:
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self._service, self._credential, self._owns_service = _open_blob_service_client(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name=caller_name,
        )
        self.concurrency = concurrency

    @property
    def service(self) -> Any:
        """Return the underlying BlobServiceClient for container-level operations."""
        return self._service

    async def close(self) -> None:
        """Close owned Azure client/credential resources, leaving injected clients open."""
        await close_resources(self._service if self._owns_service else None, self._credential)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def ensure_container(self, container_name: str) -> None:
        """Create a container idempotently, mapping unexpected errors to StorageUnavailableError."""
        container = self._service.get_container_client(container_name)
        try:
            await container.create_container()
        except Exception as exc:
            if not is_azure_error(exc, "ResourceExistsError"):
                raise StorageUnavailableError(f"Azure container create failed: {exc}") from exc

    async def download_blob_with_etag(
        self, container_name: str, blob_name: str, *, label: str = "blob"
    ) -> tuple[bytes | None, str | None]:
        """Download a blob's bytes and ETag, returning (None, None) when absent."""
        blob = self._service.get_blob_client(container_name, blob_name)
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = getattr(getattr(stream, "properties", None), "etag", None)
            return raw, str(etag) if etag is not None else None
        except Exception as exc:
            if is_azure_error(exc, "ResourceNotFoundError"):
                return None, None
            raise StorageUnavailableError(f"Failed reading {label}: {exc}") from exc

    async def download_blob(
        self, container_name: str, blob_name: str, *, label: str = "blob"
    ) -> bytes | None:
        """Download a blob's bytes, returning None when absent."""
        raw, _ = await self.download_blob_with_etag(container_name, blob_name, label=label)
        return raw

    async def list_blob_names(
        self,
        container_name: str,
        prefix: str,
        *,
        label: str = "blobs",
        ignore_missing_container: bool = False,
    ) -> list[str]:
        """List blob names matching `prefix`."""
        container = self._service.get_container_client(container_name)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                names.append(props.name)
        except Exception as exc:
            if ignore_missing_container and is_azure_error(exc, "ResourceNotFoundError"):
                return []
            raise StorageUnavailableError(f"Failed listing {label}: {exc}") from exc
        return names

    async def download_blobs_with_prefix(
        self,
        container_name: str,
        prefix: str,
        *,
        label: str = "blobs",
        limit: int | None = None,
        sort: bool = True,
        reverse: bool = False,
        ignore_missing_container: bool = False,
        ignore_missing_blob: bool = False,
    ) -> list[tuple[str, bytes | None]]:
        """List blobs under `prefix` and download them concurrently."""
        names = await self.list_blob_names(
            container_name,
            prefix,
            label=label,
            ignore_missing_container=ignore_missing_container,
        )
        if reverse:
            names.sort(reverse=True)
        elif sort:
            names.sort()
        target = names[:limit] if limit is not None else names
        if not target:
            return []
        sem = asyncio.Semaphore(self.concurrency)

        async def _download(name: str) -> bytes | None:
            blob = self._service.get_blob_client(container_name, name)
            async with sem:
                try:
                    stream = await blob.download_blob()
                    return await stream.readall()
                except Exception as exc:
                    if ignore_missing_blob and is_azure_error(exc, "ResourceNotFoundError"):
                        return None
                    raise StorageUnavailableError(f"Failed reading blob {name}: {exc}") from exc

        blobs = await asyncio.gather(*(_download(n) for n in target))
        return list(zip(target, blobs, strict=True))

    async def upload_blob_if_absent(
        self, container_name: str, blob_name: str, data: bytes, *, label: str = "blob"
    ) -> None:
        """Upload a blob only if absent, mapping conflicts to BlobAlreadyExistsError."""
        blob = self._service.get_blob_client(container_name, blob_name)
        try:
            await blob.upload_blob(data, overwrite=False, if_none_match="*")
        except Exception as exc:
            if is_blob_conflict(exc):
                raise BlobAlreadyExistsError(f"{label} already exists: {blob_name}") from exc
            raise StorageUnavailableError(f"Failed writing {label}: {exc}") from exc

    async def upload_blob_with_etag(
        self,
        container_name: str,
        blob_name: str,
        data: bytes,
        etag: str | None,
        *,
        label: str = "blob",
    ) -> None:
        """Upload a blob conditionally using if-none-match or ETag match."""
        blob = self._service.get_blob_client(container_name, blob_name)
        try:
            if etag is None:
                await blob.upload_blob(data, overwrite=False, if_none_match="*")
            else:
                await blob.upload_blob(
                    data,
                    overwrite=True,
                    etag=etag,
                    match_condition=if_not_modified_match_condition(),
                )
        except Exception as exc:
            if is_blob_conflict(exc):
                raise PreconditionFailedError(f"{label} ETag conflict for {blob_name}") from exc
            raise StorageUnavailableError(f"Failed writing {label}: {exc}") from exc


class AzureBlobCheckpointStorage(BaseCheckpointStorage):
    """Three-container Azure Blob Storage adapter (checkpoints, incidents, mutable state)."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        state_container: str = "receiver-state",
        blob_service_client: Any = None,
    ) -> None:
        if len({checkpoints_container, incidents_container, state_container}) != 3:
            raise ValueError(
                "checkpoints_container, incidents_container, and state_container must be distinct"
            )
        self._blobs = AzureBlobClient(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name="AzureBlobCheckpointStorage",
        )
        self._checkpoints_container = checkpoints_container
        self._incidents_container = incidents_container
        self._state_container = state_container

    async def close(self) -> None:
        await self._blobs.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def ensure_containers(self) -> None:
        for container_name in (
            self._checkpoints_container,
            self._incidents_container,
            self._state_container,
        ):
            await self._blobs.ensure_container(container_name)

    async def _raw_get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> bytes | None:
        return await self._blobs.download_blob(
            self._checkpoints_container,
            checkpoint_blob_name(app_id, ledger_id, stream_key, version),
            label="checkpoint",
        )

    async def _raw_get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, bytes | None] | None:
        prefix = stream_blob_prefix(app_id, ledger_id, stream_key)
        names = await self._blobs.list_blob_names(
            self._checkpoints_container, prefix, label="checkpoints"
        )
        selected = select_latest_checkpoint_blob(names, app_id, ledger_id, stream_key)
        if selected is None:
            return None
        best_ver, best_name = selected
        raw = await self._blobs.download_blob(
            self._checkpoints_container, best_name, label=f"checkpoint {best_name}"
        )
        return (best_ver, raw) if raw is not None else None

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        name = checkpoint_blob_name(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        await self._blobs.upload_blob_if_absent(
            self._checkpoints_container,
            name,
            record.model_dump_json().encode("utf-8"),
            label="checkpoint",
        )

    async def _raw_get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[bytes | None, str | None]:
        return await self._blobs.download_blob_with_etag(
            self._state_container, cursor_blob_name(app_id, ledger_id, stream_key), label="cursor"
        )

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        await self._blobs.upload_blob_with_etag(
            self._state_container,
            name,
            cursor.model_dump_json().encode("utf-8"),
            etag,
            label="cursor",
        )

    async def _raw_list_cursors(self) -> list[tuple[str, bytes | None]]:
        return await self._blobs.download_blobs_with_prefix(
            self._state_container, "cursors/", label="cursors", sort=False, ignore_missing_blob=True
        )

    async def _raw_put_incident(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None:
        payload = incident.model_dump_json().encode("utf-8")
        try:
            await self._blobs.upload_blob_if_absent(
                self._incidents_container,
                incident_blob_name(incident.detected_at, incident.incident_id),
                payload,
                label="incident",
            )
        except BlobAlreadyExistsError:
            pass
        if halt_stream is not None:
            try:
                await self._blobs.upload_blob_if_absent(
                    self._incidents_container,
                    halt_blob_name(*halt_stream),
                    payload,
                    label="halt marker",
                )
            except BlobAlreadyExistsError:
                pass

    async def _raw_get_halt(self, app_id: str, ledger_id: str, stream_key: str) -> bytes | None:
        return await self._blobs.download_blob(
            self._incidents_container,
            halt_blob_name(app_id, ledger_id, stream_key),
            label="halt marker",
        )

    async def _raw_list_halts(self) -> list[tuple[str, bytes | None]]:
        return await self._blobs.download_blobs_with_prefix(
            self._incidents_container, "halts/", label="halts", sort=False, ignore_missing_blob=True
        )

    async def _raw_list_incidents(self, limit: int | None) -> list[tuple[str, bytes | None]]:
        return await self._blobs.download_blobs_with_prefix(
            self._incidents_container,
            "incidents/",
            label="incidents",
            limit=limit,
            reverse=True,
            ignore_missing_blob=True,
        )

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        try:
            await self._blobs.upload_blob_if_absent(
                self._incidents_container,
                policy_blob_name(record.app_id, record.ledger_id, record.marker),
                record.model_dump_json().encode("utf-8"),
                label="ledger policy",
            )
        except BlobAlreadyExistsError:
            pass

    async def _raw_get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> dict[LedgerPolicyMarker, bytes | None]:
        sem = asyncio.Semaphore(len(LEDGER_POLICY_MARKERS))

        async def _get(marker: LedgerPolicyMarker) -> bytes | None:
            async with sem:
                return await self._blobs.download_blob(
                    self._incidents_container,
                    policy_blob_name(app_id, ledger_id, marker),
                    label="ledger policy",
                )

        raws = await asyncio.gather(*(_get(marker) for marker in LEDGER_POLICY_MARKERS))
        return dict(zip(LEDGER_POLICY_MARKERS, raws, strict=True))
