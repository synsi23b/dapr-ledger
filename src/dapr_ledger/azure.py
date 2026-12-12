from __future__ import annotations

import asyncio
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


class AzureKeyVaultSigner:
    """ECDSA P-256 (ES256) signer backed by Azure Key Vault CryptographyClient."""

    algorithm: str = "ES256"

    def __init__(self, vault_url: str, key_name: str) -> None:
        DefaultAzureCredential, KeyClient, CryptographyClient, _ = _require_azure_keyvault()
        credential = DefaultAzureCredential()
        key_client = KeyClient(vault_url=vault_url, credential=credential)
        key = key_client.get_key(key_name)
        self.key_id = str(key.id)
        self._crypto = CryptographyClient(key, credential=credential)

    async def sign(self, digest: bytes) -> bytes:
        _, _, _, SignatureAlgorithm = _require_azure_keyvault()
        result = await asyncio.to_thread(self._crypto.sign, SignatureAlgorithm.es256, digest)
        return result.signature

    async def verify(self, digest: bytes, signature: bytes) -> bool:
        _, _, _, SignatureAlgorithm = _require_azure_keyvault()
        result = await asyncio.to_thread(
            self._crypto.verify, SignatureAlgorithm.es256, digest, signature
        )
        return bool(result.is_valid)


class AzureKeyVaultKeyResolver:
    """Resolves ES256 public keys from Azure Key Vault by exact versioned key_id."""

    def __init__(self) -> None:
        DefaultAzureCredential, _, _, _ = _require_azure_keyvault()
        self._credential = DefaultAzureCredential()
        self._clients: dict[str, object] = {}
        self._cache: dict[str, ec.EllipticCurvePublicKey] = {}

    @staticmethod
    def _parse_key_id(key_id: str) -> tuple[str, str, str]:
        parsed = urlparse(key_id)
        parts = [p for p in parsed.path.split("/") if p]
        if parsed.scheme != "https" or not parsed.netloc or len(parts) != 3 or parts[0] != "keys":
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        return f"https://{parsed.netloc}", parts[1], parts[2]

    def _get_client(self, vault_url: str):
        if vault_url not in self._clients:
            _, KeyClient, _, _ = _require_azure_keyvault()
            self._clients[vault_url] = KeyClient(vault_url=vault_url, credential=self._credential)
        return self._clients[vault_url]

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id in self._cache:
            return self._cache[key_id]

        vault_url, key_name, key_version = self._parse_key_id(key_id)
        client = self._get_client(vault_url)

        from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

        try:
            kv_key = await asyncio.to_thread(client.get_key, key_name, version=key_version)
        except ResourceNotFoundError as exc:
            raise KeyNotFoundError(f"Key Vault key not found: {key_id}") from exc
        except HttpResponseError as exc:
            if exc.status_code in (403, 404):
                raise KeyNotFoundError(f"Key Vault key inaccessible: {key_id}") from exc
            raise KeyResolutionTransientError(f"Key Vault error for {key_id}: {exc}") from exc
        except Exception as exc:
            raise KeyResolutionTransientError(f"Key Vault unavailable for {key_id}: {exc}") from exc

        jwk = kv_key.key
        if not jwk or not jwk.x or not jwk.y:
            raise KeyNotFoundError(f"Key Vault key {key_id} has no EC public coordinates")

        x = int.from_bytes(jwk.x, "big")
        y = int.from_bytes(jwk.y, "big")
        pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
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
    ) -> None:
        try:
            from azure.storage.blob.aio import BlobServiceClient
        except ImportError as exc:
            raise ImportError(
                'AzureBlobCheckpointStorage requires the "azure" extra: pip install "dapr-ledger[azure]"'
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
            raise ValueError("Either connection_string or account_url is required")

        self._checkpoints_container = checkpoints_container
        self._state_container = state_container

    async def close(self) -> None:
        await self._service.close()

    async def ensure_containers(self) -> None:
        from azure.core.exceptions import ResourceExistsError

        for container_name in (self._checkpoints_container, self._state_container):
            client = self._service.get_container_client(container_name)
            try:
                await client.create_container()
            except ResourceExistsError:
                pass

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        from azure.core.exceptions import ResourceNotFoundError

        blob = self._service.get_blob_client(
            self._checkpoints_container,
            checkpoint_blob_name(app_id, ledger_id, stream_key, version),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
        except ResourceNotFoundError:
            return None
        except Exception as exc:
            raise StorageUnavailableError(f"Failed reading checkpoint: {exc}") from exc
        return CheckpointRecord.model_validate_json(raw)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        from azure.core.exceptions import ResourceExistsError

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
        except ResourceExistsError as exc:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
        except Exception as exc:
            if "BlobAlreadyExists" in str(exc) or "ConditionNotMet" in str(exc):
                raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
            raise StorageUnavailableError(f"Failed writing checkpoint: {exc}") from exc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        from azure.core.exceptions import ResourceNotFoundError

        blob = self._service.get_blob_client(
            self._state_container,
            cursor_blob_name(app_id, ledger_id, stream_key),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = stream.properties.etag
        except ResourceNotFoundError:
            return None, None
        except Exception as exc:
            raise StorageUnavailableError(f"Failed reading cursor: {exc}") from exc
        return StreamCursor.model_validate_json(raw), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str:
        from azure.core import MatchConditions
        from azure.core.exceptions import ResourceExistsError, ResourceModifiedError

        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        blob = self._service.get_blob_client(self._state_container, name)
        data = cursor.model_dump_json().encode("utf-8")
        try:
            if etag is None:
                resp = await blob.upload_blob(data, overwrite=False, if_none_match="*")
            else:
                resp = await blob.upload_blob(
                    data,
                    overwrite=True,
                    etag=etag,
                    match_condition=MatchConditions.IfNotModified,
                )
            return str(resp.get("etag", ""))
        except (ResourceExistsError, ResourceModifiedError) as exc:
            raise PreconditionFailedError(f"Cursor ETag conflict for {name}") from exc
        except Exception as exc:
            if "ConditionNotMet" in str(exc) or "BlobAlreadyExists" in str(exc):
                raise PreconditionFailedError(f"Cursor ETag conflict for {name}") from exc
            raise StorageUnavailableError(f"Failed writing cursor: {exc}") from exc

    async def list_cursors(self) -> list[StreamCursor]:
        container = self._service.get_container_client(self._state_container)
        cursors: list[StreamCursor] = []
        async for props in container.list_blobs(name_starts_with="cursors/"):
            blob = self._service.get_blob_client(self._state_container, props.name)
            stream = await blob.download_blob()
            raw = await stream.readall()
            cursors.append(StreamCursor.model_validate_json(raw))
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
        async for props in container.list_blobs(name_starts_with="incidents/"):
            names.append(props.name)
        names.sort(reverse=True)
        out: list[SecurityIncident] = []
        for name in names[:limit]:
            blob = self._service.get_blob_client(self._state_container, name)
            stream = await blob.download_blob()
            raw = await stream.readall()
            out.append(SecurityIncident.model_validate_json(raw))
        return out
