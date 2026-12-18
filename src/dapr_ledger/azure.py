from __future__ import annotations

import asyncio
import inspect
import logging
import re
from collections.abc import Callable, Iterable
from typing import Any, TypeVar
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import ValidationError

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
    checkpoint_blob_name,
    cursor_blob_name,
    halt_blob_name,
    incident_blob_name,
    parse_cursor_payload,
    policy_blob_name,
)

logger = logging.getLogger(__name__)
_LIST_DOWNLOAD_CONCURRENCY = 16
_TModel = TypeVar("_TModel", StreamCursor, SecurityIncident)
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


async def _close_resource(obj: Any) -> None:
    if obj is None:
        return
    close_fn = getattr(obj, "close", None)
    if callable(close_fn):
        res = close_fn()
        if inspect.isawaitable(res):
            await res


async def _close_resources(*objs: Any) -> None:
    first_exc: BaseException | None = None
    for obj in objs:
        try:
            await _close_resource(obj)
        except BaseException as exc:
            if first_exc is None:
                first_exc = exc
    if first_exc is not None:
        raise first_exc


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


def _if_not_modified_match_condition() -> Any:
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
        await _close_resources(crypto, self._owned_key_client, self._credential)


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
            if _is_azure_error(exc, "ResourceNotFoundError"):
                raise KeyNotFoundError(f"Key Vault key not found: {key_id}") from exc
            if _is_azure_error(exc, "HttpResponseError"):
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
        await _close_resources(*clients, self._credential)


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


async def download_blobs_with_prefix(
    *,
    container_name: str,
    prefix: str,
    connection_string: str | None = None,
    account_url: str | None = None,
    blob_service_client: Any = None,
    concurrency: int = _LIST_DOWNLOAD_CONCURRENCY,
    caller_name: str = "download_blobs_with_prefix",
) -> list[tuple[str, bytes]]:
    """List blobs matching `prefix` sorted by name and download their bytes concurrently."""
    service, credential, owns_service = _open_blob_service_client(
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        caller_name=caller_name,
    )
    try:
        container = service.get_container_client(container_name)
        blob_names: list[str] = []
        async for props in container.list_blobs(name_starts_with=prefix):
            blob_names.append(props.name)
        blob_names.sort()

        sem = asyncio.Semaphore(concurrency)

        async def _download(name: str) -> tuple[str, bytes]:
            blob = service.get_blob_client(container_name, name)
            async with sem:
                stream = await blob.download_blob()
                return name, await stream.readall()

        return await asyncio.gather(*(_download(n) for n in blob_names))
    finally:
        try:
            if owns_service:
                await service.close()
        finally:
            if credential is not None:
                await credential.close()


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
        self._service, self._credential, _ = _open_blob_service_client(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name="AzureBlobCheckpointStorage",
        )
        self._checkpoints_container = checkpoints_container
        self._incidents_container = incidents_container
        self._state_container = state_container

    async def close(self) -> None:
        try:
            await self._service.close()
        finally:
            if self._credential is not None:
                await self._credential.close()

    async def ensure_containers(self) -> None:
        for container_name in (
            self._checkpoints_container,
            self._incidents_container,
            self._state_container,
        ):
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
        try:
            return CheckpointRecord.model_validate_json(raw)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted checkpoint blob: {exc}") from exc

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        prefix = checkpoint_blob_name(app_id, ledger_id, stream_key, 0).rsplit("/", 1)[0] + "/"
        container = self._service.get_container_client(self._checkpoints_container)
        best_ver, best_name = 0, ""
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                if not props.name.startswith(prefix):
                    continue
                rel = props.name[len(prefix) :]
                if "/" not in rel and rel.endswith(".json"):
                    stem = rel[:-5]
                    if stem.isascii() and stem.isdigit():
                        ver = int(stem)
                        if ver > best_ver:
                            best_ver, best_name = ver, props.name
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing checkpoints: {exc}") from exc
        if not best_name:
            return None
        blob = self._service.get_blob_client(self._checkpoints_container, best_name)
        try:
            raw = await (await blob.download_blob()).readall()
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None
            raise StorageUnavailableError(f"Failed reading checkpoint {best_name}: {exc}") from exc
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
        blob = self._service.get_blob_client(self._checkpoints_container, name)
        try:
            await blob.upload_blob(
                record.model_dump_json().encode("utf-8"),
                overwrite=False,
                if_none_match="*",
            )
        except Exception as exc:
            if self._is_already_exists_error(exc):
                raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
            raise StorageUnavailableError(f"Failed writing checkpoint: {exc}") from exc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        name = cursor_blob_name(app_id, ledger_id, stream_key)
        blob = self._service.get_blob_client(self._state_container, name)
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = stream.properties.etag
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None, None
            raise StorageUnavailableError(f"Failed reading cursor: {exc}") from exc
        cursor = parse_cursor_payload(raw, app_id, ledger_id, stream_key, log=logger, label=name)
        return cursor, etag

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

    async def _list_and_parse(
        self,
        container_name: str,
        prefix: str,
        model_cls: type[_TModel],
        label: str,
        *,
        limit: int | None = None,
        reverse: bool = False,
    ) -> list[_TModel]:
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
                raise ValueError("limit must be a non-negative integer")
            if limit == 0:
                return []
        container = self._service.get_container_client(container_name)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                names.append(props.name)
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing {label}: {exc}") from exc
        if reverse:
            names.sort(reverse=True)
        target = names[:limit] if limit is not None else names
        if not target:
            return []
        sem = asyncio.Semaphore(_LIST_DOWNLOAD_CONCURRENCY)
        blobs = await asyncio.gather(
            *(self._download_blob_bytes(container_name, n, sem=sem) for n in target)
        )
        out: list[_TModel] = []
        for n, raw in zip(target, blobs, strict=True):
            if raw is None:
                continue
            try:
                parsed = model_cls.model_validate_json(raw)
                if isinstance(parsed, StreamCursor) and (
                    cursor_blob_name(parsed.app_id, parsed.ledger_id, parsed.stream_key) != n
                ):
                    logger.warning("Ignoring mismatched cursor blob %s", n)
                    continue
                out.append(parsed)
            except ValidationError as exc:
                logger.warning("Skipping corrupted %s blob %s: %s", label, n, exc)
        return out

    async def list_cursors(self) -> list[StreamCursor]:
        cursors = await self._list_and_parse(
            self._state_container, "cursors/", StreamCursor, "cursors"
        )
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    @staticmethod
    def _is_already_exists_error(exc: Exception) -> bool:
        return _is_azure_error(exc, "ResourceExistsError") or (
            "BlobAlreadyExists" in str(exc) or "ConditionNotMet" in str(exc)
        )

    async def put_incident(self, incident: SecurityIncident) -> None:
        payload = incident.model_dump_json().encode("utf-8")
        blob = self._service.get_blob_client(
            self._incidents_container,
            incident_blob_name(incident.detected_at, incident.incident_id),
        )
        try:
            await blob.upload_blob(payload, overwrite=False, if_none_match="*")
        except Exception as exc:
            if not self._is_already_exists_error(exc):
                raise StorageUnavailableError(f"Failed writing incident: {exc}") from exc
        if incident.halted and incident.app_id and incident.ledger_id and incident.stream_key:
            halt_blob = self._service.get_blob_client(
                self._incidents_container,
                halt_blob_name(incident.app_id, incident.ledger_id, incident.stream_key),
            )
            try:
                await halt_blob.upload_blob(payload, overwrite=False, if_none_match="*")
            except Exception as exc:
                if not self._is_already_exists_error(exc):
                    raise StorageUnavailableError(f"Failed writing halt marker: {exc}") from exc

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        blob = self._service.get_blob_client(
            self._incidents_container, halt_blob_name(app_id, ledger_id, stream_key)
        )
        try:
            raw = await (await blob.download_blob()).readall()
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None
            raise StorageUnavailableError(f"Failed reading halt marker: {exc}") from exc
        try:
            return SecurityIncident.model_validate_json(raw)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted halt blob: {exc}") from exc

    async def list_halts(self) -> list[SecurityIncident]:
        return await self._list_and_parse(
            self._incidents_container, "halts/", SecurityIncident, "halts"
        )

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        return await self._list_and_parse(
            self._incidents_container,
            "incidents/",
            SecurityIncident,
            "incidents",
            limit=limit,
            reverse=True,
        )

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        blob = self._service.get_blob_client(
            self._incidents_container,
            policy_blob_name(record.app_id, record.ledger_id, record.marker),
        )
        try:
            await blob.upload_blob(
                record.model_dump_json().encode("utf-8"), overwrite=False, if_none_match="*"
            )
        except Exception as exc:
            if not self._is_already_exists_error(exc):
                raise StorageUnavailableError(f"Failed writing ledger policy: {exc}") from exc

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        markers: set[LedgerPolicyMarker] = set()
        for marker in ("opt_in", "sealed"):
            blob = self._service.get_blob_client(
                self._incidents_container, policy_blob_name(app_id, ledger_id, marker)
            )
            try:
                raw = await (await blob.download_blob()).readall()
            except Exception as exc:
                if _is_azure_error(exc, "ResourceNotFoundError"):
                    continue
                raise StorageUnavailableError(f"Failed reading ledger policy: {exc}") from exc
            try:
                rec = LedgerPolicyRecord.model_validate_json(raw)
            except ValidationError as exc:
                raise StorageUnavailableError(f"Corrupted ledger policy blob: {exc}") from exc
            if (rec.app_id, rec.ledger_id, rec.marker) != (app_id, ledger_id, marker):
                raise StorageUnavailableError("Mismatched ledger policy blob")
            markers.add(rec.marker)
        return frozenset(markers)
