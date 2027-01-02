from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
from collections.abc import Sequence
from typing import Any, Self, cast

from dapr_ledger._internal import (
    BoundedLRUMap,
    IncidentCacheValue,
    IncidentIndexEntry,
    build_cached_incident_index,
    cache_incident_index_entry,
    close_resources,
    encode_incident_metadata,
    validate_pos_float,
    validate_pos_int,
)
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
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

logger = logging.getLogger("dapr_ledger.azure")
DEFAULT_BLOB_CONCURRENCY = 16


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
        validate_pos_int("concurrency", concurrency)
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

    async def has_blob_with_prefix(
        self, container_name: str, prefix: str, *, label: str = "blobs"
    ) -> bool:
        """Return True if at least one blob exists with the given `prefix`."""
        container = self._service.get_container_client(container_name)
        try:
            async for _ in container.list_blobs(name_starts_with=prefix):
                return True
        except Exception as exc:
            raise StorageUnavailableError(f"Failed checking {label}: {exc}") from exc
        return False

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

    async def list_blobs_with_metadata(
        self, container_name: str, prefix: str, *, label: str = "blobs"
    ) -> list[tuple[str, dict[str, str] | None]]:
        """List blob names and metadata under `prefix` without downloading blob bodies."""
        container = self._service.get_container_client(container_name)
        items: list[tuple[str, dict[str, str] | None]] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix, include=["metadata"]):
                items.append((props.name, getattr(props, "metadata", None)))
        except Exception as exc:
            raise StorageUnavailableError(f"Failed listing {label}: {exc}") from exc
        return items

    async def download_blobs(
        self,
        container_name: str,
        names: Sequence[str],
        *,
        label: str = "blobs",
        ignore_missing_blob: bool = False,
    ) -> list[tuple[str, bytes | None]]:
        """Download the specified blob names concurrently."""
        if not names:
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

        blobs = await asyncio.gather(*(_download(n) for n in names))
        return list(zip(names, blobs, strict=True))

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
            container_name, prefix, label=label, ignore_missing_container=ignore_missing_container
        )
        if reverse:
            names.sort(reverse=True)
        elif sort:
            names.sort()
        target = names[:limit] if limit is not None else names
        return await self.download_blobs(
            container_name, target, label=label, ignore_missing_blob=ignore_missing_blob
        )

    async def upload_blob_if_absent(
        self,
        container_name: str,
        blob_name: str,
        data: bytes,
        *,
        label: str = "blob",
        metadata: dict[str, str] | None = None,
    ) -> None:
        """Upload a blob only if absent, mapping conflicts to BlobAlreadyExistsError."""
        blob = self._service.get_blob_client(container_name, blob_name)
        kwargs: dict[str, Any] = {"overwrite": False, "if_none_match": "*"}
        if metadata is not None:
            kwargs["metadata"] = metadata
        try:
            await blob.upload_blob(data, **kwargs)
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

    async def delete_blob(
        self,
        container_name: str,
        blob_name: str,
        *,
        label: str = "blob",
        ignore_missing: bool = True,
    ) -> bool:
        """Delete a blob, returning True if deleted or False if missing with ignore_missing."""
        blob = self._service.get_blob_client(container_name, blob_name)
        try:
            await blob.delete_blob()
            return True
        except Exception as exc:
            if ignore_missing and is_azure_error(exc, "ResourceNotFoundError"):
                return False
            raise StorageUnavailableError(f"Failed deleting {label}: {exc}") from exc

    @staticmethod
    def _blob_summary(props: Any) -> dict[str, Any]:
        lm = getattr(props, "last_modified", None)
        if lm is None:
            lm_iso: str | None = None
        elif hasattr(lm, "isoformat"):
            lm_iso = str(lm.isoformat())
        else:
            lm_iso = str(lm)
        etag = getattr(props, "etag", None)
        return {
            "name": props.name,
            "size": getattr(props, "size", None),
            "last_modified": lm_iso,
            "etag": str(etag) if etag is not None else None,
        }

    async def walk_prefix(
        self,
        container_name: str,
        prefix: str = "",
        *,
        delimiter: str = "/",
        limit: int = 200,
        label: str = "blobs",
        ignore_missing_container: bool = True,
    ) -> tuple[list[str], list[dict[str, Any]], bool]:
        """Walk virtual folders and blobs under prefix, returning (prefixes, blobs, truncated)."""
        validate_pos_int("limit", limit)
        container = self._service.get_container_client(container_name)
        prefixes: list[str] = []
        blobs: list[dict[str, Any]] = []
        seen_prefixes: set[str] = set()
        truncated = False

        def _record_prefix(name: str) -> bool:
            if name in seen_prefixes:
                return True
            if len(prefixes) + len(blobs) >= limit:
                return False
            seen_prefixes.add(name)
            prefixes.append(name)
            return True

        try:
            walker = getattr(container, "walk_blobs", None)
            if callable(walker):
                async for item in walker(name_starts_with=prefix, delimiter=delimiter):
                    name = item.name
                    if type(item).__name__ == "BlobPrefix" or (
                        bool(delimiter) and name.endswith(delimiter)
                    ):
                        if not _record_prefix(name):
                            truncated = True
                            break
                    elif len(prefixes) + len(blobs) >= limit:
                        truncated = True
                        break
                    else:
                        blobs.append(self._blob_summary(item))
            else:
                async for item in container.list_blobs(name_starts_with=prefix):
                    name = item.name
                    rest = name[len(prefix) :] if name.startswith(prefix) else name
                    if delimiter and delimiter in rest:
                        if not _record_prefix(prefix + rest.split(delimiter, 1)[0] + delimiter):
                            truncated = True
                            break
                    elif len(prefixes) + len(blobs) >= limit:
                        truncated = True
                        break
                    else:
                        blobs.append(self._blob_summary(item))
        except Exception as exc:
            if ignore_missing_container and is_azure_error(exc, "ResourceNotFoundError"):
                return [], [], False
            raise StorageUnavailableError(f"Failed listing {label}: {exc}") from exc
        return prefixes, blobs, truncated

    async def try_acquire_lock_blob(
        self,
        container_name: str,
        blob_name: str,
        owner: str,
        *,
        ttl_seconds: float = 120.0,
        now: float | None = None,
    ) -> bool:
        """Acquire or renew an ETag-guarded advisory lock blob."""
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner is required")
        validate_pos_float("ttl_seconds", ttl_seconds)
        ts = time.time() if now is None else now
        raw, etag = await self.download_blob_with_etag(container_name, blob_name, label="lock blob")
        if raw is not None:
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                data = None
            if isinstance(data, dict):
                cur_owner = data.get("owner")
                exp = data.get("expires_at")
                if (
                    cur_owner != owner
                    and isinstance(exp, (int, float))
                    and not isinstance(exp, bool)
                    and exp > ts
                ):
                    return False
        payload = json.dumps({"owner": owner, "expires_at": ts + ttl_seconds}).encode("utf-8")
        try:
            await self.upload_blob_with_etag(
                container_name, blob_name, payload, etag, label="lock blob"
            )
            return True
        except PreconditionFailedError:
            return False

    async def release_lock_blob(self, container_name: str, blob_name: str, owner: str) -> None:
        """Release an advisory lock blob only if currently owned by owner."""
        raw, etag = await self.download_blob_with_etag(container_name, blob_name, label="lock blob")
        if raw is None:
            return
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return
        if not isinstance(data, dict) or data.get("owner") != owner:
            return
        blob = self._service.get_blob_client(container_name, blob_name)
        try:
            if etag is not None:
                await blob.delete_blob(etag=etag, match_condition=if_not_modified_match_condition())
            else:
                await blob.delete_blob()
        except Exception as exc:
            if not is_azure_error(exc, "ResourceNotFoundError") and not is_blob_conflict(exc):
                raise StorageUnavailableError(f"Failed releasing lock blob: {exc}") from exc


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
        self._legacy_inc_meta: BoundedLRUMap[str, IncidentCacheValue] = BoundedLRUMap(
            max_entries=10_000
        )

    def _storage_logger(self) -> logging.Logger:
        return logger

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

    async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool:
        prefix = stream_blob_prefix(app_id, ledger_id)
        return await self._blobs.has_blob_with_prefix(
            self._checkpoints_container, prefix, label="checkpoints"
        )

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
                metadata=encode_incident_metadata(incident),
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

    async def _cache_hydrated_incident(self, key: Any, entry: IncidentIndexEntry | None) -> None:
        cache_incident_index_entry(self._legacy_inc_meta, str(key), entry)

    async def _raw_list_incident_index(self) -> list[IncidentIndexEntry]:
        items = await self._blobs.list_blobs_with_metadata(
            self._incidents_container, "incidents/", label="incidents"
        )
        return build_cached_incident_index(
            items, self._legacy_inc_meta, prefix="incidents/", sep="_", suffix=".json"
        )

    async def _raw_fetch_incidents(self, keys: Sequence[Any]) -> list[tuple[str, bytes | None]]:
        return await self._blobs.download_blobs(
            self._incidents_container,
            [str(k) for k in keys],
            label="incidents",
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
