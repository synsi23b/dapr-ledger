from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec

from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    KeyNotFoundError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import CheckpointRecord, SecurityIncident, StreamCursor
from dapr_ledger.storage import checkpoint_blob_name, cursor_blob_name, incident_blob_name

_LIST_DOWNLOAD_CONCURRENCY = 16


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


def _is_azure_error(exc: Exception, *names: str) -> bool:
    try:
        from azure.core import exceptions as azure_exceptions

        for name in names:
            cls = getattr(azure_exceptions, name, None)
            if isinstance(cls, type) and isinstance(exc, cls):
                return True
    except ImportError:
        pass
    return any(base.__name__ in names for base in type(exc).__mro__)


def _if_not_modified_match_condition() -> Any:
    try:
        from azure.core import MatchConditions

        return MatchConditions.IfNotModified
    except ImportError:
        return "IfNotModified"


def _jwk_to_ec_public_key(kv_key: Any, key_id: str) -> ec.EllipticCurvePublicKey:
    jwk = getattr(kv_key, "key", None)
    if not jwk or not jwk.x or not jwk.y:
        raise KeyNotFoundError(f"Key Vault key {key_id} has no EC public coordinates")
    x = int.from_bytes(jwk.x, "big")
    y = int.from_bytes(jwk.y, "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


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
        if crypto_client is not None:
            if key_id is not None and public_key is not None:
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
        credential = DefaultAzureCredential()
        resolved_key_client = key_client or KeyClient(vault_url=vault_url, credential=credential)
        key = resolved_key_client.get_key(key_name)
        self.key_id = str(key.id)
        self.public_key = _jwk_to_ec_public_key(key, self.key_id)
        self._crypto = CryptographyClient(key, credential=credential)

    async def sign(self, digest: bytes) -> bytes:
        try:
            from azure.keyvault.keys.crypto import SignatureAlgorithm

            alg: Any = SignatureAlgorithm.es256
        except ImportError:
            alg = "ES256"
        result = await asyncio.to_thread(self._crypto.sign, alg, digest)
        return result.signature


class AzureKeyVaultKeyResolver:
    """Resolves ES256 public keys from Azure Key Vault by exact versioned key_id.

    `allowed_vault_hosts` (for example {"my-vault.vault.azure.net"}) limits which hosts the
    resolver will ever contact, as defence in depth next to the AllowlistPolicy key_ids.
    """

    def __init__(
        self,
        *,
        key_client_factory: Callable[[str], Any] | None = None,
        allowed_vault_hosts: Iterable[str] | None = None,
    ) -> None:
        self._key_client_factory = key_client_factory
        self._allowed_hosts = (
            frozenset(h.strip().lower() for h in allowed_vault_hosts if h.strip())
            if allowed_vault_hosts is not None
            else None
        )
        self._credential: Any = None
        if key_client_factory is None:
            DefaultAzureCredential, _, _, _ = _require_azure_keyvault()
            self._credential = DefaultAzureCredential()
        self._clients: dict[str, Any] = {}
        self._cache: dict[str, ec.EllipticCurvePublicKey] = {}

    def _parse_key_id(self, key_id: str) -> tuple[str, str, str]:
        parsed = urlparse(key_id)
        parts = [p for p in parsed.path.split("/") if p]
        if parsed.scheme != "https" or not parsed.netloc or len(parts) != 3 or parts[0] != "keys":
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        if self._allowed_hosts is not None and parsed.netloc.lower() not in self._allowed_hosts:
            raise KeyNotFoundError(f"Key Vault host not allowed: {parsed.netloc}")
        return f"https://{parsed.netloc}", parts[1], parts[2]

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
        if key_id in self._cache:
            return self._cache[key_id]

        vault_url, key_name, key_version = self._parse_key_id(key_id)
        client = self._get_client(vault_url)

        try:
            kv_key = await asyncio.to_thread(client.get_key, key_name, version=key_version)
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                raise KeyNotFoundError(f"Key Vault key not found: {key_id}") from exc
            if _is_azure_error(exc, "HttpResponseError"):
                if getattr(exc, "status_code", None) in (403, 404):
                    raise KeyNotFoundError(f"Key Vault key inaccessible: {key_id}") from exc
                raise KeyResolutionTransientError(f"Key Vault error for {key_id}: {exc}") from exc
            raise KeyResolutionTransientError(f"Key Vault unavailable for {key_id}: {exc}") from exc

        pub_key = _jwk_to_ec_public_key(kv_key, key_id)
        self._cache[key_id] = pub_key
        return pub_key


class AzureBlobCheckpointStorage:
    """Two-container Azure Blob Storage adapter (Azurite locally, Managed Identity in Azure)."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        state_container: str = "receiver-state",
        blob_service_client: Any = None,
    ) -> None:
        if blob_service_client is not None:
            self._service = blob_service_client
        else:
            try:
                from azure.storage.blob.aio import BlobServiceClient
            except ImportError as exc:
                raise ImportError(
                    'AzureBlobCheckpointStorage requires the "azure" extra: '
                    'pip install "dapr-ledger[azure]"'
                ) from exc

            if connection_string:
                self._service = BlobServiceClient.from_connection_string(connection_string)
            elif account_url:
                from azure.identity.aio import DefaultAzureCredential

                self._service = BlobServiceClient(
                    account_url=account_url,
                    credential=DefaultAzureCredential(),
                )
            else:
                raise ValueError(
                    "Either connection_string, account_url, or blob_service_client is required"
                )

        self._checkpoints_container = checkpoints_container
        self._state_container = state_container

    async def close(self) -> None:
        await self._service.close()

    async def ensure_containers(self) -> None:
        for container_name in (self._checkpoints_container, self._state_container):
            client = self._service.get_container_client(container_name)
            try:
                await client.create_container()
            except Exception as exc:
                if not _is_azure_error(exc, "ResourceExistsError"):
                    raise

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        blob = self._service.get_blob_client(
            self._checkpoints_container,
            checkpoint_blob_name(app_id, ledger_id, stream_key, version),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None
            raise StorageUnavailableError(f"Failed reading checkpoint: {exc}") from exc
        return CheckpointRecord.model_validate_json(raw)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        name = checkpoint_blob_name(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        blob = self._service.get_blob_client(self._checkpoints_container, name)
        try:
            await blob.upload_blob(
                record.model_dump_json().encode("utf-8"),
                overwrite=False,
                if_none_match="*",
            )
        except Exception as exc:
            if _is_azure_error(exc, "ResourceExistsError") or (
                "BlobAlreadyExists" in str(exc) or "ConditionNotMet" in str(exc)
            ):
                raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
            raise StorageUnavailableError(f"Failed writing checkpoint: {exc}") from exc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        blob = self._service.get_blob_client(
            self._state_container,
            cursor_blob_name(app_id, ledger_id, stream_key),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = stream.properties.etag
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None, None
            raise StorageUnavailableError(f"Failed reading cursor: {exc}") from exc
        return StreamCursor.model_validate_json(raw), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        blob = self._service.get_blob_client(self._state_container, name)
        data = cursor.model_dump_json().encode("utf-8")
        try:
            if etag is None:
                await blob.upload_blob(data, overwrite=False, if_none_match="*")
            else:
                await blob.upload_blob(
                    data,
                    overwrite=True,
                    etag=etag,
                    match_condition=_if_not_modified_match_condition(),
                )
        except Exception as exc:
            if _is_azure_error(exc, "ResourceExistsError", "ResourceModifiedError") or (
                "ConditionNotMet" in str(exc) or "BlobAlreadyExists" in str(exc)
            ):
                raise PreconditionFailedError(f"Cursor ETag conflict for {name}") from exc
            raise StorageUnavailableError(f"Failed writing cursor: {exc}") from exc

    async def _download_blob_bytes(
        self, container_name: str, blob_name: str, *, sem: asyncio.Semaphore
    ) -> bytes | None:
        blob = self._service.get_blob_client(container_name, blob_name)
        async with sem:
            try:
                stream = await blob.download_blob()
                return await stream.readall()
            except Exception as exc:
                if _is_azure_error(exc, "ResourceNotFoundError"):
                    return None
                raise StorageUnavailableError(f"Failed reading blob {blob_name}: {exc}") from exc

    async def list_cursors(self) -> list[StreamCursor]:
        container = self._service.get_container_client(self._state_container)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with="cursors/"):
                names.append(props.name)
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing cursors: {exc}") from exc
        if not names:
            return []
        sem = asyncio.Semaphore(_LIST_DOWNLOAD_CONCURRENCY)
        blobs = await asyncio.gather(
            *(self._download_blob_bytes(self._state_container, n, sem=sem) for n in names)
        )
        cursors = [StreamCursor.model_validate_json(raw) for raw in blobs if raw is not None]
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    async def put_incident(self, incident: SecurityIncident) -> None:
        name = incident_blob_name(incident.detected_at, incident.incident_id)
        blob = self._service.get_blob_client(self._state_container, name)
        try:
            await blob.upload_blob(
                incident.model_dump_json().encode("utf-8"),
                overwrite=False,
                if_none_match="*",
            )
        except Exception as exc:
            raise StorageUnavailableError(f"Failed writing incident: {exc}") from exc

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        container = self._service.get_container_client(self._state_container)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with="incidents/"):
                names.append(props.name)
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing incidents: {exc}") from exc
        names.sort(reverse=True)
        target = names[:limit]
        if not target:
            return []
        sem = asyncio.Semaphore(_LIST_DOWNLOAD_CONCURRENCY)
        blobs = await asyncio.gather(
            *(self._download_blob_bytes(self._state_container, n, sem=sem) for n in target)
        )
        return [SecurityIncident.model_validate_json(raw) for raw in blobs if raw is not None]
