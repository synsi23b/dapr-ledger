from __future__ import annotations

import asyncio
import json
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, Protocol, Self

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from dapr_ledger._internal import utc_now_iso
from dapr_ledger.azure import DEFAULT_BLOB_CONCURRENCY, AzureBlobClient
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    validate_path_segment,
)
from dapr_ledger.errors import (
    LedgerTamperedError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import atomic_write_bytes, file_lock
from dapr_ledger.jcs import MAX_SAFE_INT
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import encode_storage_segment, stream_blob_prefix
from dapr_ledger.verification import safe_compute_checkpoint_hash, verify_entry

if TYPE_CHECKING:
    from dapr_ledger.allowlist import AllowlistPolicy

DEFAULT_WATERMARK_KEY_PREFIX = "dapr-ledger-wm"
_MAX_CAS_RETRIES = 5


class VerificationWatermark(BaseModel):
    """Persisted per-stream high-water mark verified by the reconciliation cron job."""

    model_config = ConfigDict(extra="forbid")

    format_version: int = Field(default=1, strict=True, ge=1, le=1)
    app_id: str = Field(min_length=1)
    ledger_id: str = Field(min_length=1)
    stream_key: str = Field(min_length=1)
    verified_version: int = Field(strict=True, ge=1, le=MAX_SAFE_INT)
    verified_entry_hash: str = Field(min_length=1)
    verified_at: str = Field(min_length=1)
    verified_checkpoint_hash: str | None = None


def validate_watermark_identity(
    watermark: VerificationWatermark,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> VerificationWatermark:
    """Verify watermark identity matches (app_id, ledger_id, stream_key); fail closed."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")
    if (watermark.app_id, watermark.ledger_id, watermark.stream_key) != (
        app_clean,
        ledger_clean,
        stream_clean,
    ):
        raise LedgerTamperedError(stream_clean, ["corrupted_watermark"])
    return watermark


def validate_watermark_advance(
    existing: VerificationWatermark | None,
    incoming: VerificationWatermark,
) -> bool:
    """Enforce monotonic watermark progression; return True if a write is needed."""
    if existing is None:
        return True
    if existing.verified_checkpoint_hash is not None and incoming.verified_checkpoint_hash is None:
        raise LedgerTamperedError(incoming.stream_key, ["mixed_worm_record_formats"])
    if incoming.verified_version < existing.verified_version:
        raise LedgerTamperedError(
            incoming.stream_key,
            [f"watermark_regression:v{incoming.verified_version}<v{existing.verified_version}"],
        )
    if incoming.verified_version == existing.verified_version:
        if (
            incoming.verified_entry_hash != existing.verified_entry_hash
            or incoming.verified_checkpoint_hash != existing.verified_checkpoint_hash
        ):
            raise LedgerTamperedError(
                incoming.stream_key,
                [f"watermark_fork:v{incoming.verified_version}"],
            )
        return False
    return True


WatermarkIssueKind = Literal["rollback_detected", "fork_detected", "tampered"]


@dataclass(frozen=True, slots=True)
class WatermarkAnchor:
    """Observed authoritative WORM hashes at one verified Stream version."""

    version: int
    entry_hash: str
    checkpoint_hash: str | None = None


@dataclass(frozen=True, slots=True)
class WatermarkCheckResult:
    """Outcome of checking observed Stream state against a stored Verification Watermark."""

    ok: bool
    issue_kind: WatermarkIssueKind | None = None
    reasons: tuple[str, ...] = ()


def verify_against_watermark(
    watermark: VerificationWatermark,
    *,
    worm_head_version: int | None,
    producer_head_version: int | None,
    anchor: WatermarkAnchor | None,
    is_direct_records: bool = False,
    require_producer_at_watermark: bool = True,
) -> WatermarkCheckResult:
    """Enforce Verification Watermark regression, presence, format, and fork invariants."""
    wm_ver = watermark.verified_version
    if (worm_head_version or 0) < wm_ver or (
        require_producer_at_watermark and (producer_head_version or 0) < wm_ver
    ):
        return WatermarkCheckResult(
            ok=False,
            issue_kind="rollback_detected",
            reasons=(f"rollback_detected:watermark_v{wm_ver}",),
        )
    if anchor is None:
        return WatermarkCheckResult(
            ok=False,
            issue_kind="tampered",
            reasons=(f"missing_worm_checkpoint:v{wm_ver}",),
        )
    if watermark.verified_checkpoint_hash is not None and (
        is_direct_records or anchor.checkpoint_hash is None
    ):
        return WatermarkCheckResult(
            ok=False,
            issue_kind="tampered",
            reasons=("mixed_worm_record_formats",),
        )
    if anchor.entry_hash != watermark.verified_entry_hash or (
        watermark.verified_checkpoint_hash is not None
        and anchor.checkpoint_hash != watermark.verified_checkpoint_hash
    ):
        return WatermarkCheckResult(
            ok=False,
            issue_kind="fork_detected",
            reasons=(f"fork_detected:v{wm_ver}",),
        )
    return WatermarkCheckResult(ok=True)


async def verify_watermark_anchor_record(
    record: CheckpointRecord | LedgerEntryAppendedEvent | None,
    *,
    watermark: VerificationWatermark,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> tuple[WatermarkAnchor | None, tuple[str, ...]]:
    """Verify the WORM record at watermark.verified_version against keys, hashes, and policy."""
    if record is None:
        return None, ()
    entry = record.entry
    ver = watermark.verified_version
    reasons: list[str] = []
    if (entry.app_id, entry.ledger_id, entry.stream_key, entry.version) != (
        app_id,
        ledger_id,
        stream_key,
        ver,
    ):
        reasons.append(f"v{ver}:context_mismatch")
    if isinstance(record, CheckpointRecord):
        expected_cp = safe_compute_checkpoint_hash(
            entry_hash=record.entry_hash,
            prev_checkpoint_hash=record.prev_checkpoint_hash,
            start_version=record.start_version,
            key_id=record.key_id,
            algorithm=record.algorithm,
            signature=record.signature,
            chain_reset=record.chain_reset,
        )
        if expected_cp is None or record.checkpoint_hash != expected_cp:
            reasons.append(f"v{ver}:checkpoint_hash_mismatch")
    if policy is not None:
        decision = policy.is_authorized(app_id, ledger_id, record.key_id)
        if not decision:
            reasons.append(f"v{ver}:{decision.detail or 'unauthorized_producer'}")
    check = await verify_entry(
        entry,
        entry_hash=record.entry_hash,
        key_id=record.key_id,
        algorithm=record.algorithm,
        signature=record.signature,
        key_resolver=key_resolver,
        allowed_key_ids=frozenset(allowed_key_ids) if allowed_key_ids is not None else None,
    )
    reasons.extend(f"v{ver}:{r}" for r in check.tamper_reasons)
    anchor = WatermarkAnchor(
        version=ver,
        entry_hash=record.entry_hash,
        checkpoint_hash=record.checkpoint_hash if isinstance(record, CheckpointRecord) else None,
    )
    return anchor, tuple(reasons)


async def verify_watermark_tail_anchor(
    records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent],
    missing_versions: Sequence[int],
    *,
    watermark: VerificationWatermark,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> tuple[
    tuple[CheckpointRecord | LedgerEntryAppendedEvent, ...],
    tuple[int, ...],
    WatermarkAnchor | None,
    bool,
    list[str],
]:
    """Split a WORM tail at watermark.verified_version and verify the anchor record."""
    wm_ver = watermark.verified_version
    anchor_rec = next((r for r in records if r.entry.version == wm_ver), None)
    tail_records = tuple(r for r in records if r.entry.version > wm_ver)
    missing_worm = (
        tuple(sorted({wm_ver, *missing_versions}))
        if anchor_rec is None
        else tuple(missing_versions)
    )
    obs_anchor, anchor_tamper = await verify_watermark_anchor_record(
        anchor_rec,
        watermark=watermark,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    is_direct = (
        isinstance(anchor_rec, LedgerEntryAppendedEvent)
        if anchor_rec is not None
        else (
            isinstance(tail_records[0], LedgerEntryAppendedEvent)
            if tail_records
            else watermark.verified_checkpoint_hash is None
        )
    )
    return tail_records, missing_worm, obs_anchor, is_direct, list(anchor_tamper)


async def advance_watermark(
    store: WatermarkStore | None,
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    target: WatermarkAnchor | None,
    current: VerificationWatermark | None = None,
    dry_run: bool = False,
) -> VerificationWatermark | None:
    """Monotonically persist a Verification Watermark when target advances past current."""
    if store is None or dry_run or target is None or target.version < 1:
        return None
    incoming = VerificationWatermark(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        verified_version=target.version,
        verified_entry_hash=target.entry_hash,
        verified_at=utc_now_iso(),
        verified_checkpoint_hash=target.checkpoint_hash,
    )
    if current is not None and not validate_watermark_advance(current, incoming):
        return None
    await store.put_watermark(incoming)
    return incoming


def _parse_watermark_strict(
    raw: Any,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> VerificationWatermark:
    stream_clean = validate_identifier(stream_key, field_name="stream_key")
    try:
        wm = (
            VerificationWatermark.model_validate_json(raw)
            if isinstance(raw, (bytes, bytearray, str))
            else VerificationWatermark.model_validate(raw)
        )
    except (ValidationError, ValueError, TypeError, RecursionError) as exc:
        raise LedgerTamperedError(stream_clean, ["corrupted_watermark"]) from exc
    return validate_watermark_identity(wm, app_id, ledger_id, stream_clean)


def _watermark_map_key(app_id: str, ledger_id: str, stream_key: str) -> str:
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")
    return (
        f"{encode_storage_segment(app_clean)}"
        f":{encode_storage_segment(ledger_clean)}"
        f":{encode_storage_segment(stream_clean)}"
    )


class WatermarkStore(Protocol):
    """Persistence seam for incremental reconciler verification watermarks."""

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None: ...

    async def put_watermark(self, watermark: VerificationWatermark) -> None: ...

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]: ...

    async def delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool: ...

    async def clear_watermarks(self, app_id: str, ledger_id: str) -> int: ...

    async def close(self) -> None: ...


class _BaseWatermarkStore(ABC):
    """Template base class enforcing Verification Watermark invariants and lifecycle."""

    def _watermark_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        return _watermark_map_key(app_id, ledger_id, stream_key)

    @abstractmethod
    async def _raw_get_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> Any: ...

    @abstractmethod
    async def _raw_update_watermark(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None: ...

    @abstractmethod
    async def _raw_list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> Iterable[tuple[Any, Any]]: ...

    @abstractmethod
    async def _raw_delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool: ...

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        raw = await self._raw_get_watermark(app_clean, ledger_clean, stream_clean)
        if raw is None:
            return None
        return _parse_watermark_strict(raw, app_clean, ledger_clean, stream_clean)

    async def put_watermark(self, watermark: VerificationWatermark) -> None:
        validate_watermark_identity(
            watermark, watermark.app_id, watermark.ledger_id, watermark.stream_key
        )

        def _transform(existing_raw: Any) -> VerificationWatermark | None:
            existing = (
                _parse_watermark_strict(
                    existing_raw, watermark.app_id, watermark.ledger_id, watermark.stream_key
                )
                if existing_raw is not None
                else None
            )
            return watermark if validate_watermark_advance(existing, watermark) else None

        await self._raw_update_watermark(
            watermark.app_id, watermark.ledger_id, watermark.stream_key, _transform
        )

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        pairs = await self._raw_list_watermarks(app_clean, ledger_clean)
        out: dict[str, VerificationWatermark] = {}
        for key, raw in pairs:
            if raw is None:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
            try:
                wm = (
                    VerificationWatermark.model_validate_json(raw)
                    if isinstance(raw, (bytes, bytearray, str))
                    else VerificationWatermark.model_validate(raw)
                )
            except (ValidationError, ValueError, TypeError, RecursionError) as exc:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
            try:
                sk_clean = validate_identifier(wm.stream_key, field_name="stream_key")
            except ValueError as exc:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
            if (wm.app_id, wm.ledger_id) != (app_clean, ledger_clean):
                raise LedgerTamperedError(sk_clean, ["corrupted_watermark"])
            if self._watermark_storage_key(app_clean, ledger_clean, sk_clean) != key:
                raise LedgerTamperedError(sk_clean, ["corrupted_watermark"])
            out[sk_clean] = wm
        return {sk: out[sk] for sk in sorted(out)}

    async def delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        app_c = validate_identifier(app_id, field_name="app_id")
        ldg_c = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        sk_c = validate_identifier(stream_key, field_name="stream_key")
        return await self._raw_delete_watermark(app_c, ldg_c, sk_c)

    async def clear_watermarks(self, app_id: str, ledger_id: str) -> int:
        app_c = validate_identifier(app_id, field_name="app_id")
        ldg_c = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        existing = await self.list_watermarks(app_c, ldg_c)
        removed = 0
        for sk in existing:
            if await self._raw_delete_watermark(app_c, ldg_c, sk):
                removed += 1
        return removed

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()


class InMemoryWatermarkStore(_BaseWatermarkStore):
    """In-memory WatermarkStore enforcing monotonic progression (for tests)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str], VerificationWatermark] = {}

    def _watermark_storage_key(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[str, str, str]:
        return (app_id, ledger_id, stream_key)

    async def _raw_get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        return self._items.get((app_id, ledger_id, stream_key))

    async def _raw_update_watermark(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None:
        key = (app_id, ledger_id, stream_key)
        updated = transform(self._items.get(key))
        if updated is not None:
            self._items[key] = updated

    async def _raw_list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> list[tuple[tuple[str, str, str], VerificationWatermark]]:
        return [
            (key, wm) for key, wm in self._items.items() if key[0] == app_id and key[1] == ledger_id
        ]

    async def _raw_delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        return self._items.pop((app_id, ledger_id, stream_key), None) is not None


class FileWatermarkStore(_BaseWatermarkStore):
    """Atomic local JSON WatermarkStore protected by a threading lock and companion flock."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock_path = Path(f"{self.path}.lock")
        self._lock = threading.Lock()

    def _load_unlocked(self, *, label_stream: str = "_watermark") -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"]) from exc
        fv = data.get("format_version") if isinstance(data, dict) else None
        if type(fv) is not int or fv != 1:
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"])
        wms = data.get("watermarks")
        if not isinstance(wms, dict):
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"])
        return wms

    def _with_lock(self, fn: Any) -> Any:
        with self._lock, file_lock(self._lock_path):
            return fn()

    def _get_sync(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        map_key = _watermark_map_key(app_id, ledger_id, stream_key)

        def _op() -> Any:
            wms = self._load_unlocked(label_stream=stream_key)
            if map_key not in wms:
                return None
            val = wms[map_key]
            if val is None:
                raise LedgerTamperedError(stream_key, ["corrupted_watermark"])
            return val

        return self._with_lock(_op)

    def _update_sync(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None:
        map_key = _watermark_map_key(app_id, ledger_id, stream_key)

        def _op() -> None:
            wms = self._load_unlocked(label_stream=stream_key)
            if map_key in wms and wms[map_key] is None:
                raise LedgerTamperedError(stream_key, ["corrupted_watermark"])
            updated = transform(wms.get(map_key))
            if updated is None:
                return
            wms[map_key] = updated.model_dump(mode="json")
            payload = json.dumps({"format_version": 1, "watermarks": wms}, sort_keys=True)
            atomic_write_bytes(self.path, payload.encode("utf-8"))

        self._with_lock(_op)

    def _list_sync(self, app_id: str, ledger_id: str) -> list[tuple[str, Any]]:
        prefix = f"{encode_storage_segment(app_id)}:{encode_storage_segment(ledger_id)}:"

        def _op() -> list[tuple[str, Any]]:
            wms = self._load_unlocked()
            return [
                (key, raw)
                for key, raw in wms.items()
                if isinstance(key, str) and key.startswith(prefix)
            ]

        return self._with_lock(_op)

    async def _raw_get_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        try:
            return await asyncio.to_thread(self._get_sync, app_id, ledger_id, stream_key)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed reading watermark file: {exc}") from exc

    async def _raw_update_watermark(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None:
        try:
            await asyncio.to_thread(self._update_sync, app_id, ledger_id, stream_key, transform)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing watermark file: {exc}") from exc

    async def _raw_list_watermarks(self, app_id: str, ledger_id: str) -> list[tuple[str, Any]]:
        try:
            return await asyncio.to_thread(self._list_sync, app_id, ledger_id)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed listing watermark file: {exc}") from exc

    def _delete_sync(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        map_key = _watermark_map_key(app_id, ledger_id, stream_key)

        def _op() -> bool:
            wms = self._load_unlocked(label_stream=stream_key)
            if map_key not in wms:
                return False
            del wms[map_key]
            payload = json.dumps({"format_version": 1, "watermarks": wms}, sort_keys=True)
            atomic_write_bytes(self.path, payload.encode("utf-8"))
            return True

        return self._with_lock(_op)

    async def _raw_delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        try:
            return await asyncio.to_thread(self._delete_sync, app_id, ledger_id, stream_key)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed deleting watermark file: {exc}") from exc


class AzureBlobWatermarkStore(_BaseWatermarkStore):
    """Mutable Azure Blob Storage adapter storing per-stream verification watermarks."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "reconcile-state",
        blob_service_client: Any = None,
        blobs: AzureBlobClient | None = None,
        concurrency: int = DEFAULT_BLOB_CONCURRENCY,
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name is required")
        self._owns_blobs = blobs is None
        self._blobs = (
            blobs
            if blobs is not None
            else AzureBlobClient(
                connection_string=connection_string,
                account_url=account_url,
                blob_service_client=blob_service_client,
                concurrency=concurrency,
                caller_name="AzureBlobWatermarkStore",
            )
        )
        self._container_name = clean_container

    def _watermark_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return stream_blob_prefix(
            app_id, ledger_id, stream_key, namespace="watermarks", leaf=True, validate=True
        )

    async def ensure_container(self) -> None:
        await self._blobs.ensure_container(self._container_name)

    async def _raw_get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> bytes | None:
        return await self._blobs.download_blob(
            self._container_name,
            self._watermark_storage_key(app_id, ledger_id, stream_key),
            label="Azure watermark",
        )

    async def _raw_update_watermark(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None:
        blob_name = self._watermark_storage_key(app_id, ledger_id, stream_key)
        for attempt in range(_MAX_CAS_RETRIES):
            raw, etag = await self._blobs.download_blob_with_etag(
                self._container_name, blob_name, label="Azure watermark"
            )
            updated = transform(raw)
            if updated is None:
                return
            try:
                await self._blobs.upload_blob_with_etag(
                    self._container_name,
                    blob_name,
                    updated.model_dump_json().encode("utf-8"),
                    etag,
                    label="Azure watermark",
                )
                return
            except PreconditionFailedError as exc:
                if attempt == _MAX_CAS_RETRIES - 1:
                    raise StorageUnavailableError(f"Azure watermark write failed: {exc}") from exc

    async def _raw_list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> list[tuple[str, bytes | None]]:
        prefix = stream_blob_prefix(app_id, ledger_id, namespace="watermarks", validate=True)
        return await self._blobs.download_blobs_with_prefix(
            self._container_name,
            prefix,
            label="Azure watermarks",
            sort=True,
            ignore_missing_container=True,
        )

    async def _raw_delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        return await self._blobs.delete_blob(
            self._container_name,
            self._watermark_storage_key(app_id, ledger_id, stream_key),
            label="Azure watermark",
            ignore_missing=True,
        )

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()


def _parse_dapr_stream_index(raw: Any) -> set[str]:
    if raw is None:
        return set()
    if not isinstance(raw, list):
        raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
    valid_keys: set[str] = set()
    for raw_sk in raw:
        if not isinstance(raw_sk, str):
            raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
        try:
            valid_keys.add(validate_identifier(raw_sk, field_name="stream_key"))
        except ValueError as exc:
            raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
    return valid_keys


class DaprStateWatermarkStore(DaprClientMixin, _BaseWatermarkStore):
    """Mutable Dapr State Store adapter storing per-stream verification watermarks."""

    def __init__(
        self,
        store_name: str = "statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = DEFAULT_WATERMARK_KEY_PREFIX,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        self.store_name = validate_path_segment(store_name, "store_name")
        self.key_prefix = key_prefix
        self._init_dapr_client(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
            http=http,
        )

    def _wm_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        tail = _watermark_map_key(app_id, ledger_id, stream_key)
        return f"{self.key_prefix}:wm:{tail}" if self.key_prefix else f"wm:{tail}"

    def _watermark_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        return self._wm_key(app_id, ledger_id, stream_key)

    def _streams_key(self, app_id: str, ledger_id: str) -> str:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        tail = f"{encode_storage_segment(app_clean)}:{encode_storage_segment(ledger_clean)}"
        return f"{self.key_prefix}:streams:{tail}" if self.key_prefix else f"streams:{tail}"

    async def _raw_get_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> Any:
        data, _ = await self._http.state_get(
            self.store_name, self._wm_key(app_id, ledger_id, stream_key)
        )
        return data

    async def _register_stream(self, app_id: str, ledger_id: str, stream_key: str) -> None:
        idx_key = self._streams_key(app_id, ledger_id)

        def _add_stream(raw: Any) -> list[str] | None:
            current = _parse_dapr_stream_index(raw)
            if stream_key in current:
                return None
            return sorted({*current, stream_key})

        try:
            await self._http.state_update_cas(
                self.store_name, idx_key, _add_stream, max_retries=_MAX_CAS_RETRIES
            )
        except PreconditionFailedError:
            raise StorageUnavailableError(
                f"Dapr watermark index update conflict: {idx_key}"
            ) from None

    async def _raw_update_watermark(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        transform: Callable[[Any], VerificationWatermark | None],
    ) -> None:
        key = self._wm_key(app_id, ledger_id, stream_key)

        def _advance(data: Any) -> dict[str, Any] | None:
            updated = transform(data)
            return None if updated is None else updated.model_dump(mode="json")

        try:
            await self._http.state_update_cas(
                self.store_name, key, _advance, max_retries=_MAX_CAS_RETRIES
            )
        except PreconditionFailedError:
            raise StorageUnavailableError(f"Dapr watermark write conflict: {key}") from None
        await self._register_stream(app_id, ledger_id, stream_key)

    async def _raw_list_watermarks(self, app_id: str, ledger_id: str) -> list[tuple[str, Any]]:
        raw_streams, _ = await self._http.state_get(
            self.store_name, self._streams_key(app_id, ledger_id)
        )
        valid_keys = _parse_dapr_stream_index(raw_streams)
        if not valid_keys:
            return []
        keys = [self._wm_key(app_id, ledger_id, sk) for sk in sorted(valid_keys)]
        values = await self._http.state_bulk_get(self.store_name, keys)
        return [(key, values.get(key)) for key in keys]

    async def _unregister_stream(self, app_id: str, ledger_id: str, stream_key: str) -> None:
        idx_key = self._streams_key(app_id, ledger_id)

        def _rm(raw: Any) -> list[str] | None:
            current = _parse_dapr_stream_index(raw)
            return sorted(current - {stream_key}) if stream_key in current else None

        try:
            await self._http.state_update_cas(
                self.store_name, idx_key, _rm, max_retries=_MAX_CAS_RETRIES
            )
        except PreconditionFailedError:
            raise StorageUnavailableError(
                f"Dapr watermark index update conflict: {idx_key}"
            ) from None

    async def _raw_delete_watermark(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        key = self._wm_key(app_id, ledger_id, stream_key)
        raw, _ = await self._http.state_get(self.store_name, key)
        if raw is not None:
            await self._http.state_delete(self.store_name, key)
        await self._unregister_stream(app_id, ledger_id, stream_key)
        return raw is not None
