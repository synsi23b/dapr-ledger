from __future__ import annotations

import asyncio
import inspect
import logging
import re
from collections.abc import Callable, Iterable
from typing import Any, Self
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

from dapr_ledger._internal import close_resources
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
    checkpoint_blob_name,
    cursor_blob_name,
    halt_blob_name,
    halt_stream_id,
    incident_blob_name,
    latest_checkpoint_blob,
    parse_cursor_payload,
    parse_cursor_records,
    parse_incident_records,
    parse_ledger_policy_markers,
    policy_blob_name,
    stream_blob_prefix,
    validate_incident_limit,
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
                    loop.create_task(res)
                except RuntimeError:
                    asyncio.run(res)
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
        key_id: str | None = None,
        public_key: ec.EllipticCurvePublicKey | None = None,
    ) -> None:
        self._credential: Any = None
        self._owned_key_client: Any = None
        self._owns_crypto = crypto_client is None
        if crypto_client is not None:
            if key_id is not None and public_key is not None:
                if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
                    public_key.curve, ec.SECP256R1
                ):
                    raise ValueError("Expected EC P-256 public_key")
                self.key_id = key_id
                self.public_key = public_key
            elif key_client is not None and key_name:
                key = key_client.get_key(key_name)
                self.key_id = str(key.id)
                self.public_key = _jwk_to_ec_public_key(key, self.key_id)
            else:
                raise ValueError(
                    "Injected crypto_client requires (key_id, public_key) or (key_client, key_name)"
                )
            self._crypto = crypto_client
            return

        if not vault_url or not key_name:
            raise ValueError("vault_url and key_name are required")

        DefaultAzureCredential, KeyClient, CryptographyClient, _ = _require_azure_keyvault()
        self._credential = DefaultAzureCredential()
        try:
            if key_client is None:
                resolved_key_client = KeyClient(vault_url=vault_url, credential=self._credential)
                self._owned_key_client = resolved_key_client
            else:
                resolved_key_client = key_client
            key = resolved_key_client.get_key(key_name)
            self.key_id = str(key.id)
            self.public_key = _jwk_to_ec_public_key(key, self.key_id)
            self._crypto = CryptographyClient(key, credential=self._credential)
        except BaseException:
            _close_on_init_error(self._owned_key_client, self._credential)
            raise

    async def sign(self, digest: bytes) -> bytes:
        try:
            from azure.keyvault.keys.crypto import SignatureAlgorithm

            alg: Any = SignatureAlgorithm.es256
        except ImportError:
            alg = "ES256"
        result = await asyncio.to_thread(self._crypto.sign, alg, digest)
        sig = bytes(result.signature)
        if len(sig) != 64:
            raise ValueError(f"Expected 64-byte ES256 signature, got {len(sig)} bytes")
        return sig

    async def close(self) -> None:
        crypto = self._crypto if self._owns_crypto else None
        await close_resources(crypto, self._owned_key_client, self._credential)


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


async def download_blobs_with_prefix(
    *,
    container_name: str,
    prefix: str,
    connection_string: str | None = None,
    account_url: str | None = None,
    blob_service_client: Any = None,
    concurrency: int = DEFAULT_BLOB_CONCURRENCY,
    caller_name: str = "download_blobs_with_prefix",
) -> list[tuple[str, bytes]]:
    """List blobs matching `prefix` sorted by name and download their bytes concurrently."""
    async with AzureBlobClient(
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        concurrency=concurrency,
        caller_name=caller_name,
    ) as blobs:
        pairs = await blobs.download_blobs_with_prefix(
            container_name, prefix, label=caller_name, sort=True
        )
        return [(name, raw) for name, raw in pairs if raw is not None]


class AzureBlobCheckpointStorage:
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

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        raw = await self._blobs.download_blob(
            self._checkpoints_container,
            checkpoint_blob_name(app_id, ledger_id, stream_key, version),
            label="checkpoint",
        )
        if raw is None:
            return None
        try:
            return CheckpointRecord.model_validate_json(raw)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted checkpoint blob: {exc}") from exc

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        prefix = stream_blob_prefix(app_id, ledger_id, stream_key)
        names = await self._blobs.list_blob_names(
            self._checkpoints_container, prefix, label="checkpoints"
        )
        best_name = latest_checkpoint_blob(names, app_id, ledger_id, stream_key)
        if best_name is None:
            return None
        raw = await self._blobs.download_blob(
            self._checkpoints_container, best_name, label=f"checkpoint {best_name}"
        )
        if raw is None:
            return None
        try:
            return CheckpointRecord.model_validate_json(raw)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted checkpoint blob {best_name}: {exc}") from exc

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

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        name = cursor_blob_name(app_id, ledger_id, stream_key)
        raw, etag = await self._blobs.download_blob_with_etag(
            self._state_container, name, label="cursor"
        )
        if raw is None:
            return None, None
        cursor = parse_cursor_payload(raw, app_id, ledger_id, stream_key, log=logger, label=name)
        return cursor, etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        await self._blobs.upload_blob_with_etag(
            self._state_container,
            name,
            cursor.model_dump_json().encode("utf-8"),
            etag,
            label="cursor",
        )

    async def list_cursors(self) -> list[StreamCursor]:
        pairs = await self._blobs.download_blobs_with_prefix(
            self._state_container, "cursors/", label="cursors", sort=False, ignore_missing_blob=True
        )
        return parse_cursor_records(pairs, log=logger)

    async def put_incident(self, incident: SecurityIncident) -> None:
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
        if sid := halt_stream_id(incident):
            try:
                await self._blobs.upload_blob_if_absent(
                    self._incidents_container, halt_blob_name(*sid), payload, label="halt marker"
                )
            except BlobAlreadyExistsError:
                pass

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        raw = await self._blobs.download_blob(
            self._incidents_container,
            halt_blob_name(app_id, ledger_id, stream_key),
            label="halt marker",
        )
        if raw is None:
            return None
        try:
            return SecurityIncident.model_validate_json(raw)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted halt blob: {exc}") from exc

    async def list_halts(self) -> list[SecurityIncident]:
        pairs = await self._blobs.download_blobs_with_prefix(
            self._incidents_container, "halts/", label="halts", sort=False, ignore_missing_blob=True
        )
        return parse_incident_records(pairs, label="halt", log=logger)

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if validate_incident_limit(limit) == 0:
            return []
        pairs = await self._blobs.download_blobs_with_prefix(
            self._incidents_container,
            "incidents/",
            label="incidents",
            limit=limit,
            reverse=True,
            ignore_missing_blob=True,
        )
        return parse_incident_records(pairs, log=logger)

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

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        sem = asyncio.Semaphore(len(LEDGER_POLICY_MARKERS))

        async def _get(marker: LedgerPolicyMarker) -> bytes | None:
            async with sem:
                return await self._blobs.download_blob(
                    self._incidents_container,
                    policy_blob_name(app_id, ledger_id, marker),
                    label="ledger policy",
                )

        raws = await asyncio.gather(*(_get(marker) for marker in LEDGER_POLICY_MARKERS))
        return parse_ledger_policy_markers(
            dict(zip(LEDGER_POLICY_MARKERS, raws, strict=True)), app_id, ledger_id
        )
