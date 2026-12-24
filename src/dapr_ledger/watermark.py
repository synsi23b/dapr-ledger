from __future__ import annotations

import asyncio
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Literal, Protocol, Self

import httpx2
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from dapr_ledger._internal import close_resources
from dapr_ledger.azure import (
    _LIST_DOWNLOAD_CONCURRENCY,
    _if_not_modified_match_condition,
    _is_azure_error,
    _open_blob_service_client,
)
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprHttpClient,
    _DaprClientMixin,
    validate_path_segment,
)
from dapr_ledger.errors import (
    LedgerTamperedError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import _flock_ex, _funlock
from dapr_ledger.jcs import MAX_SAFE_INT
from dapr_ledger.models import validate_identifier
from dapr_ledger.storage import encode_storage_segment, stream_blob_prefix

DEFAULT_WATERMARK_KEY_PREFIX = "dapr-ledger-wm"
_MAX_CAS_RETRIES = 5
_BULK_GET_CHUNK = 100


class VerificationWatermark(BaseModel):
    """Persisted per-stream high-water mark verified by the reconciliation cron job."""

    model_config = ConfigDict(extra="forbid")

    format_version: Literal[1] = 1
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
    except (ValidationError, ValueError, TypeError) as exc:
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


def _is_blob_conflict(exc: Exception) -> bool:
    return _is_azure_error(exc, "ResourceExistsError", "ResourceModifiedError") or (
        _is_azure_error(exc, "HttpResponseError")
        and getattr(exc, "status_code", None) in (409, 412)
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

    async def close(self) -> None: ...


class InMemoryWatermarkStore:
    """In-memory WatermarkStore enforcing monotonic progression (for tests)."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str, str], VerificationWatermark] = {}

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        return self._items.get((app_clean, ledger_clean, stream_clean))

    async def put_watermark(self, watermark: VerificationWatermark) -> None:
        validate_watermark_identity(
            watermark, watermark.app_id, watermark.ledger_id, watermark.stream_key
        )
        key = (watermark.app_id, watermark.ledger_id, watermark.stream_key)
        if validate_watermark_advance(self._items.get(key), watermark):
            self._items[key] = watermark

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        return {
            sk: wm
            for (aid, lid, sk), wm in sorted(self._items.items())
            if aid == app_clean and lid == ledger_clean
        }

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class FileWatermarkStore:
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
        except (ValueError, UnicodeDecodeError) as exc:
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"]) from exc
        fv = data.get("format_version") if isinstance(data, dict) else None
        if type(fv) is not int or fv != 1:
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"])
        wms = data.get("watermarks")
        if not isinstance(wms, dict):
            raise LedgerTamperedError(label_stream, ["corrupted_watermark"])
        return wms

    def _with_lock(self, fn: Any) -> Any:
        with self._lock:
            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                _flock_ex(fd)
                try:
                    return fn()
                finally:
                    _funlock(fd)
            finally:
                os.close(fd)

    def _get_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        map_key = _watermark_map_key(app_id, ledger_id, stream_key)

        def _op() -> VerificationWatermark | None:
            wms = self._load_unlocked(label_stream=stream_key)
            raw = wms.get(map_key)
            if raw is None:
                return None
            return _parse_watermark_strict(raw, app_id, ledger_id, stream_key)

        return self._with_lock(_op)

    def _put_sync(self, watermark: VerificationWatermark) -> None:
        map_key = _watermark_map_key(watermark.app_id, watermark.ledger_id, watermark.stream_key)

        def _op() -> None:
            wms = self._load_unlocked(label_stream=watermark.stream_key)
            raw_existing = wms.get(map_key)
            existing = (
                _parse_watermark_strict(
                    raw_existing, watermark.app_id, watermark.ledger_id, watermark.stream_key
                )
                if raw_existing is not None
                else None
            )
            if not validate_watermark_advance(existing, watermark):
                return
            wms[map_key] = watermark.model_dump(mode="json")
            payload = json.dumps({"format_version": 1, "watermarks": wms}, sort_keys=True)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, self.path)
            except BaseException:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

        self._with_lock(_op)

    def _list_sync(self, app_id: str, ledger_id: str) -> dict[str, VerificationWatermark]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        prefix = f"{encode_storage_segment(app_clean)}:{encode_storage_segment(ledger_clean)}:"

        def _op() -> dict[str, VerificationWatermark]:
            wms = self._load_unlocked()
            out: dict[str, VerificationWatermark] = {}
            for key, raw in sorted(wms.items()):
                if not isinstance(key, str) or not key.startswith(prefix):
                    continue
                if not isinstance(raw, dict):
                    raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
                raw_sk = raw.get("stream_key")
                if not isinstance(raw_sk, str) or not raw_sk:
                    raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
                try:
                    sk_clean = validate_identifier(raw_sk, field_name="stream_key")
                except ValueError as exc:
                    raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
                wm = _parse_watermark_strict(raw, app_clean, ledger_clean, sk_clean)
                if _watermark_map_key(app_clean, ledger_clean, wm.stream_key) != key:
                    raise LedgerTamperedError(wm.stream_key, ["corrupted_watermark"])
                out[wm.stream_key] = wm
            return out

        return self._with_lock(_op)

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        return await asyncio.to_thread(self._get_sync, app_id, ledger_id, stream_key)

    async def put_watermark(self, watermark: VerificationWatermark) -> None:
        validate_watermark_identity(
            watermark, watermark.app_id, watermark.ledger_id, watermark.stream_key
        )
        await asyncio.to_thread(self._put_sync, watermark)

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]:
        return await asyncio.to_thread(self._list_sync, app_id, ledger_id)

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class AzureBlobWatermarkStore:
    """Mutable Azure Blob Storage adapter storing per-stream verification watermarks."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "reconcile-state",
        blob_service_client: Any = None,
        concurrency: int = _LIST_DOWNLOAD_CONCURRENCY,
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name is required")
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self._service, self._credential, self._owns_service = _open_blob_service_client(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name="AzureBlobWatermarkStore",
        )
        self._container_name = clean_container
        self._concurrency = concurrency

    async def ensure_container(self) -> None:
        container = self._service.get_container_client(self._container_name)
        try:
            await container.create_container()
        except Exception as exc:
            if not _is_azure_error(exc, "ResourceExistsError"):
                raise StorageUnavailableError(f"Azure container create failed: {exc}") from exc

    async def _get_with_etag(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[VerificationWatermark | None, str | None]:
        blob_name = stream_blob_prefix(
            app_id, ledger_id, stream_key, namespace="watermarks", leaf=True, validate=True
        )
        blob = self._service.get_blob_client(self._container_name, blob_name)
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = getattr(getattr(stream, "properties", None), "etag", None)
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None, None
            raise StorageUnavailableError(f"Azure watermark read failed: {exc}") from exc
        wm = _parse_watermark_strict(raw, app_id, ledger_id, stream_key)
        return wm, str(etag) if etag is not None else None

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        wm, _ = await self._get_with_etag(app_id, ledger_id, stream_key)
        return wm

    async def put_watermark(self, watermark: VerificationWatermark) -> None:
        validate_watermark_identity(
            watermark, watermark.app_id, watermark.ledger_id, watermark.stream_key
        )
        blob_name = stream_blob_prefix(
            watermark.app_id,
            watermark.ledger_id,
            watermark.stream_key,
            namespace="watermarks",
            leaf=True,
            validate=True,
        )
        blob = self._service.get_blob_client(self._container_name, blob_name)
        payload = watermark.model_dump_json().encode("utf-8")
        for attempt in range(_MAX_CAS_RETRIES):
            existing, etag = await self._get_with_etag(
                watermark.app_id, watermark.ledger_id, watermark.stream_key
            )
            if not validate_watermark_advance(existing, watermark):
                return
            try:
                if etag is None:
                    await blob.upload_blob(payload, overwrite=False, if_none_match="*")
                else:
                    await blob.upload_blob(
                        payload,
                        overwrite=True,
                        etag=etag,
                        match_condition=_if_not_modified_match_condition(),
                    )
                return
            except Exception as exc:
                if _is_blob_conflict(exc) and attempt < _MAX_CAS_RETRIES - 1:
                    continue
                raise StorageUnavailableError(f"Azure watermark write failed: {exc}") from exc

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        prefix = stream_blob_prefix(app_clean, ledger_clean, namespace="watermarks", validate=True)
        container = self._service.get_container_client(self._container_name)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                names.append(props.name)
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return {}
            raise StorageUnavailableError(f"Azure watermark list failed: {exc}") from exc
        if not names:
            return {}
        sem = asyncio.Semaphore(self._concurrency)

        async def _fetch(name: str) -> tuple[str, bytes]:
            blob = self._service.get_blob_client(self._container_name, name)
            async with sem:
                stream = await blob.download_blob()
                return name, await stream.readall()

        try:
            pairs = await asyncio.gather(*(_fetch(n) for n in sorted(names)))
        except Exception as exc:
            raise StorageUnavailableError(f"Azure watermark download failed: {exc}") from exc

        out: dict[str, VerificationWatermark] = {}
        for name, raw in pairs:
            try:
                wm = VerificationWatermark.model_validate_json(raw)
            except (ValidationError, ValueError, TypeError) as exc:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
            try:
                validate_watermark_identity(wm, app_clean, ledger_clean, wm.stream_key)
            except ValueError as exc:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
            expected = stream_blob_prefix(
                app_clean, ledger_clean, wm.stream_key, namespace="watermarks", leaf=True
            )
            if name != expected:
                raise LedgerTamperedError(wm.stream_key, ["corrupted_watermark"])
            out[wm.stream_key] = wm
        return out

    async def close(self) -> None:
        await close_resources(self._service if self._owns_service else None, self._credential)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class DaprStateWatermarkStore(_DaprClientMixin):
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
        self._owns_http = http is None
        self._http = (
            http
            if http is not None
            else DaprHttpClient(
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                timeout_seconds=timeout_seconds,
                client=client,
                transport=transport,
            )
        )

    def _wm_key(self, app_id: str, ledger_id: str, stream_key: str) -> str:
        tail = _watermark_map_key(app_id, ledger_id, stream_key)
        return f"{self.key_prefix}:wm:{tail}" if self.key_prefix else f"wm:{tail}"

    def _streams_key(self, app_id: str, ledger_id: str) -> str:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        tail = f"{encode_storage_segment(app_clean)}:{encode_storage_segment(ledger_clean)}"
        return f"{self.key_prefix}:streams:{tail}" if self.key_prefix else f"streams:{tail}"

    async def get_watermark(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> VerificationWatermark | None:
        key = self._wm_key(app_id, ledger_id, stream_key)
        data, _ = await self._http.state_get(self.store_name, key)
        if data is None:
            return None
        return _parse_watermark_strict(data, app_id, ledger_id, stream_key)

    async def _register_stream(self, app_id: str, ledger_id: str, stream_key: str) -> None:
        idx_key = self._streams_key(app_id, ledger_id)
        for attempt in range(_MAX_CAS_RETRIES):
            raw, etag = await self._http.state_get(self.store_name, idx_key)
            current = [x for x in raw if isinstance(x, str)] if isinstance(raw, list) else []
            if stream_key in current:
                return
            updated = sorted({*current, stream_key})
            item: dict[str, Any] = {"key": idx_key, "value": updated}
            if etag is not None:
                item["etag"] = etag
            item["options"] = {
                "concurrency": "first-write",
                "consistency": "strong",
            }
            try:
                await self._http.state_save(self.store_name, [item])
                return
            except PreconditionFailedError:
                if attempt == _MAX_CAS_RETRIES - 1:
                    raise StorageUnavailableError(
                        f"Dapr watermark index update conflict: {idx_key}"
                    ) from None

    async def put_watermark(self, watermark: VerificationWatermark) -> None:
        validate_watermark_identity(
            watermark, watermark.app_id, watermark.ledger_id, watermark.stream_key
        )
        key = self._wm_key(watermark.app_id, watermark.ledger_id, watermark.stream_key)
        for attempt in range(_MAX_CAS_RETRIES):
            data, etag = await self._http.state_get(self.store_name, key)
            existing = (
                _parse_watermark_strict(
                    data, watermark.app_id, watermark.ledger_id, watermark.stream_key
                )
                if data is not None
                else None
            )
            if not validate_watermark_advance(existing, watermark):
                await self._register_stream(
                    watermark.app_id, watermark.ledger_id, watermark.stream_key
                )
                return
            item: dict[str, Any] = {
                "key": key,
                "value": watermark.model_dump(mode="json"),
                "options": {"concurrency": "first-write", "consistency": "strong"},
            }
            if etag is not None:
                item["etag"] = etag
            try:
                await self._http.state_save(self.store_name, [item])
                await self._register_stream(
                    watermark.app_id, watermark.ledger_id, watermark.stream_key
                )
                return
            except PreconditionFailedError:
                if attempt == _MAX_CAS_RETRIES - 1:
                    raise StorageUnavailableError(f"Dapr watermark write conflict: {key}") from None

    async def list_watermarks(
        self, app_id: str, ledger_id: str
    ) -> dict[str, VerificationWatermark]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        raw_streams, _ = await self._http.state_get(
            self.store_name, self._streams_key(app_clean, ledger_clean)
        )
        if raw_streams is None:
            return {}
        if not isinstance(raw_streams, list):
            raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
        if not raw_streams:
            return {}
        valid_keys: set[str] = set()
        for raw_sk in raw_streams:
            if not isinstance(raw_sk, str):
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"])
            try:
                valid_keys.add(validate_identifier(raw_sk, field_name="stream_key"))
            except ValueError as exc:
                raise LedgerTamperedError("_watermark", ["corrupted_watermark"]) from exc
        stream_keys = sorted(valid_keys)
        out: dict[str, VerificationWatermark] = {}
        for start in range(0, len(stream_keys), _BULK_GET_CHUNK):
            chunk = stream_keys[start : start + _BULK_GET_CHUNK]
            keys = [self._wm_key(app_clean, ledger_clean, sk) for sk in chunk]
            values = await self._http.state_bulk_get(self.store_name, keys)
            for sk, key in zip(chunk, keys, strict=True):
                raw = values.get(key)
                if raw is not None:
                    out[sk] = _parse_watermark_strict(raw, app_clean, ledger_clean, sk)
        return out
