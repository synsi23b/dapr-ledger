from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import atomic_write_bytes, file_lock
from dapr_ledger.models import validate_identifier
from dapr_ledger.storage import encode_storage_segment

logger = logging.getLogger(__name__)

_REQUEST_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

ChangeRequestAction = Literal["subject_rename", "subject_erase", "kek_rewrap"]
ChangeRequestStatus = Literal[
    "pending_approval",
    "approved",
    "executing",
    "executed",
    "failed",
    "rejected",
    "cancelled",
    "expired",
]

__all__ = [
    "AzureBlobChangeRequestStore",
    "ChangeRequestAction",
    "ChangeRequestStatus",
    "ChangeRequestStore",
    "FileChangeRequestStore",
    "InMemoryChangeRequestStore",
    "SubjectChangeRequest",
]


def _validate_app_id(app_id: str) -> str:
    return validate_identifier(app_id, field_name="app_id")


def _validate_request_id(request_id: str) -> str:
    if (
        not isinstance(request_id, str)
        or ".." in request_id
        or _REQUEST_ID_RE.fullmatch(request_id) is None
    ):
        raise ValueError(f"Invalid request_id: {request_id!r}")
    return request_id


def _requested_at_key(raw_iso: str) -> datetime:
    dt = datetime.fromisoformat(raw_iso)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _sort_and_limit(items: list[SubjectChangeRequest], limit: int) -> list[SubjectChangeRequest]:
    items.sort(key=lambda r: (_requested_at_key(r.requested_at), r.request_id), reverse=True)
    return items[:limit]


def _sha256_etag(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class SubjectChangeRequest(BaseModel):
    """Persisted dual-approval / scheduled privacy change request (GDPR-safe, no plaintext IDs)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    app_id: str
    action: ChangeRequestAction
    status: ChangeRequestStatus
    subject_id: str | None = None
    encrypted_new_external_id: str | None = None
    source_key_id: str | None = None
    batch_size: int | None = None
    plan_summary: dict[str, Any] = Field(default_factory=dict)
    reason: str
    requested_by: str
    requested_at: str
    scheduled_for: str | None = None
    approval_expires_at: str
    approved_by: str | None = None
    approved_at: str | None = None
    approval_comment: str | None = None
    rejected_by: str | None = None
    rejected_at: str | None = None
    rejection_reason: str | None = None
    cancelled_by: str | None = None
    cancelled_at: str | None = None
    cancellation_reason: str | None = None
    executed_at: str | None = None
    executed_by: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    audit_entry_hash: str | None = None


class ChangeRequestStore(Protocol):
    """ETag-CAS persistence protocol for SubjectChangeRequest records."""

    async def create(self, request: SubjectChangeRequest) -> str: ...

    async def get(
        self, app_id: str, request_id: str
    ) -> tuple[SubjectChangeRequest, str] | None: ...

    async def update_cas(self, request: SubjectChangeRequest, expected_etag: str) -> str: ...

    async def list_requests(
        self,
        app_id: str | None = None,
        *,
        status: ChangeRequestStatus | None = None,
        limit: int = 100,
    ) -> list[SubjectChangeRequest]: ...

    async def close(self) -> None: ...


class InMemoryChangeRequestStore:
    """Async-safe in-memory ChangeRequestStore storing serialized JSON copies with version ETags."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._items: dict[tuple[str, str], tuple[bytes, int]] = {}

    async def create(self, request: SubjectChangeRequest) -> str:
        key = (_validate_app_id(request.app_id), _validate_request_id(request.request_id))
        raw = request.model_dump_json().encode("utf-8")
        async with self._lock:
            if key in self._items:
                raise BlobAlreadyExistsError(f"Change request already exists: {key[1]}")
            self._items[key] = (raw, 1)
            return "1"

    async def get(self, app_id: str, request_id: str) -> tuple[SubjectChangeRequest, str] | None:
        key = (_validate_app_id(app_id), _validate_request_id(request_id))
        async with self._lock:
            entry = self._items.get(key)
            if entry is None:
                return None
            raw, ver = entry
            return SubjectChangeRequest.model_validate_json(raw), str(ver)

    async def update_cas(self, request: SubjectChangeRequest, expected_etag: str) -> str:
        key = (_validate_app_id(request.app_id), _validate_request_id(request.request_id))
        raw = request.model_dump_json().encode("utf-8")
        async with self._lock:
            entry = self._items.get(key)
            if entry is None or str(entry[1]) != expected_etag:
                raise PreconditionFailedError(f"Change request ETag conflict for {key[1]}")
            next_ver = entry[1] + 1
            self._items[key] = (raw, next_ver)
            return str(next_ver)

    async def list_requests(
        self,
        app_id: str | None = None,
        *,
        status: ChangeRequestStatus | None = None,
        limit: int = 100,
    ) -> list[SubjectChangeRequest]:
        validate_pos_int("limit", limit)
        clean_app = _validate_app_id(app_id) if app_id is not None else None
        async with self._lock:
            snapshots = [
                raw
                for (item_app, _), (raw, _) in self._items.items()
                if clean_app is None or item_app == clean_app
            ]
        items: list[SubjectChangeRequest] = []
        for raw in snapshots:
            req = SubjectChangeRequest.model_validate_json(raw)
            if status is None or req.status == status:
                items.append(req)
        return _sort_and_limit(items, limit)

    async def close(self) -> None:
        return None


class FileChangeRequestStore:
    """Atomic local-directory ChangeRequestStore using SHA-256 content ETags and flock."""

    def __init__(self, request_dir: Path | str) -> None:
        self.request_dir = Path(request_dir)
        self._lock = threading.Lock()

    def _app_dir(self, app_id: str) -> Path:
        return self.request_dir / encode_storage_segment(_validate_app_id(app_id))

    def _request_path(self, app_id: str, request_id: str) -> Path:
        return self._app_dir(app_id) / f"{_validate_request_id(request_id)}.json"

    def _create_sync(self, request: SubjectChangeRequest) -> str:
        path = self._request_path(request.app_id, request.request_id)
        raw = request.model_dump_json().encode("utf-8")
        lock_path = path.parent / ".requests.lock"
        with self._lock, file_lock(lock_path):
            if path.exists():
                raise BlobAlreadyExistsError(f"Change request already exists: {request.request_id}")
            atomic_write_bytes(path, raw)
        return _sha256_etag(raw)

    def _get_sync(self, app_id: str, request_id: str) -> tuple[SubjectChangeRequest, str] | None:
        path = self._request_path(app_id, request_id)
        with self._lock:
            if not path.is_file():
                return None
            raw = path.read_bytes()
        return SubjectChangeRequest.model_validate_json(raw), _sha256_etag(raw)

    def _update_cas_sync(self, request: SubjectChangeRequest, expected_etag: str) -> str:
        path = self._request_path(request.app_id, request.request_id)
        raw = request.model_dump_json().encode("utf-8")
        lock_path = path.parent / ".requests.lock"
        with self._lock, file_lock(lock_path):
            if not path.is_file() or _sha256_etag(path.read_bytes()) != expected_etag:
                raise PreconditionFailedError(
                    f"Change request ETag conflict for {request.request_id}"
                )
            atomic_write_bytes(path, raw)
        return _sha256_etag(raw)

    def _list_sync(
        self, app_id: str | None, status: ChangeRequestStatus | None, limit: int
    ) -> list[SubjectChangeRequest]:
        if app_id is not None:
            app_dirs = [self._app_dir(app_id)]
        elif self.request_dir.is_dir():
            app_dirs = sorted(p for p in self.request_dir.iterdir() if p.is_dir())
        else:
            return []
        items: list[SubjectChangeRequest] = []
        with self._lock:
            for app_dir in app_dirs:
                if not app_dir.is_dir():
                    continue
                for path in sorted(app_dir.iterdir()):
                    if not path.is_file() or path.suffix != ".json":
                        continue
                    try:
                        req = SubjectChangeRequest.model_validate_json(path.read_bytes())
                    except (ValidationError, ValueError, OSError) as exc:
                        logger.warning(
                            "Skipping unreadable change request file %s: %s", path.name, exc
                        )
                        continue
                    if status is None or req.status == status:
                        items.append(req)
        return _sort_and_limit(items, limit)

    async def create(self, request: SubjectChangeRequest) -> str:
        return await asyncio.to_thread(self._create_sync, request)

    async def get(self, app_id: str, request_id: str) -> tuple[SubjectChangeRequest, str] | None:
        return await asyncio.to_thread(self._get_sync, app_id, request_id)

    async def update_cas(self, request: SubjectChangeRequest, expected_etag: str) -> str:
        return await asyncio.to_thread(self._update_cas_sync, request, expected_etag)

    async def list_requests(
        self,
        app_id: str | None = None,
        *,
        status: ChangeRequestStatus | None = None,
        limit: int = 100,
    ) -> list[SubjectChangeRequest]:
        validate_pos_int("limit", limit)
        return await asyncio.to_thread(self._list_sync, app_id, status, limit)

    async def close(self) -> None:
        return None


class AzureBlobChangeRequestStore:
    """Mutable-container Azure Blob ChangeRequestStore guarded by ETag conditional writes."""

    def __init__(
        self,
        *,
        blobs: AzureBlobClient | None = None,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "reconcile-state",
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name must be non-empty")
        self._owns_blobs = blobs is None
        self._blobs = (
            blobs
            if blobs is not None
            else AzureBlobClient(
                connection_string=connection_string,
                account_url=account_url,
                caller_name="AzureBlobChangeRequestStore",
            )
        )
        self.container_name = clean_container

    def _app_prefix(self, app_id: str) -> str:
        return f"change-requests/{encode_storage_segment(_validate_app_id(app_id))}/"

    def _blob_name(self, app_id: str, request_id: str) -> str:
        return f"{self._app_prefix(app_id)}{_validate_request_id(request_id)}.json"

    async def create(self, request: SubjectChangeRequest) -> str:
        blob_name = self._blob_name(request.app_id, request.request_id)
        raw = request.model_dump_json().encode("utf-8")
        await self._blobs.upload_blob_if_absent(
            self.container_name, blob_name, raw, label="change request"
        )
        _, etag = await self._blobs.download_blob_with_etag(
            self.container_name, blob_name, label="change request"
        )
        if not etag:
            raise StorageUnavailableError(
                f"Missing ETag after creating change request: {blob_name}"
            )
        return etag

    async def get(self, app_id: str, request_id: str) -> tuple[SubjectChangeRequest, str] | None:
        blob_name = self._blob_name(app_id, request_id)
        raw, etag = await self._blobs.download_blob_with_etag(
            self.container_name, blob_name, label="change request"
        )
        if raw is None:
            return None
        return SubjectChangeRequest.model_validate_json(raw), etag or ""

    async def update_cas(self, request: SubjectChangeRequest, expected_etag: str) -> str:
        if not expected_etag:
            raise PreconditionFailedError(
                f"Change request ETag is required for {request.request_id}"
            )
        blob_name = self._blob_name(request.app_id, request.request_id)
        raw = request.model_dump_json().encode("utf-8")
        await self._blobs.upload_blob_with_etag(
            self.container_name, blob_name, raw, expected_etag, label="change request"
        )
        _, etag = await self._blobs.download_blob_with_etag(
            self.container_name, blob_name, label="change request"
        )
        return etag or ""

    async def list_requests(
        self,
        app_id: str | None = None,
        *,
        status: ChangeRequestStatus | None = None,
        limit: int = 100,
    ) -> list[SubjectChangeRequest]:
        validate_pos_int("limit", limit)
        prefix = self._app_prefix(app_id) if app_id is not None else "change-requests/"
        names = sorted(
            n
            for n in await self._blobs.list_blob_names(
                self.container_name,
                prefix,
                label="change requests",
                ignore_missing_container=True,
            )
            if n.endswith(".json")
        )
        if not names:
            return []
        downloaded = await self._blobs.download_blobs(
            self.container_name,
            names,
            label="change requests",
            ignore_missing_blob=True,
        )
        items: list[SubjectChangeRequest] = []
        for _, raw in downloaded:
            if raw is None:
                continue
            req = SubjectChangeRequest.model_validate_json(raw)
            if status is None or req.status == status:
                items.append(req)
        return _sort_and_limit(items, limit)

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()
