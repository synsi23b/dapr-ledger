from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Generic, TypeVar

from pydantic import ValidationError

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
    cursor_blob_name,
    halt_stream_id,
    parse_cursor_payload,
    parse_cursor_records,
    parse_incident_records,
    validate_incident_limit,
)

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_TRecord = TypeVar("_TRecord")


@contextmanager
def file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory flock on a companion lock file."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:  # pragma: no cover
        yield
        return
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically write bytes via fsynced temp file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            _write_all(tfd, data)
        finally:
            os.close(tfd)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _flock_ex(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)


def _funlock(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _open_append_fd(path: Path) -> int:
    """Open an existing append-only log first so chattr +a / non-writable dirs work."""
    try:
        return os.open(path, os.O_WRONLY | os.O_APPEND)
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        return os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)


def _needs_leading_newline(path: Path, size: int) -> bool:
    """Return True if an incomplete torn write left the file without a trailing newline."""
    if size <= 0:
        return False
    rfd = os.open(path, os.O_RDONLY)
    try:
        os.lseek(rfd, size - 1, os.SEEK_SET)
        last_byte = os.read(rfd, 1)
    finally:
        os.close(rfd)
    return last_byte != b"\n"


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("Short write to WORM log")
        written += n
    os.fsync(fd)


def _read_slice(path: Path, offset: int, length: int) -> bytes:
    rfd = os.open(path, os.O_RDONLY)
    try:
        os.lseek(rfd, offset, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            chunk = os.read(rfd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(rfd)
    raw = b"".join(chunks)
    if len(raw) != length:
        raise StorageUnavailableError(
            f"Unexpected EOF reading {path} at offset {offset} (expected {length}, got {len(raw)})"
        )
    return raw


class IndexedJsonlLog(Generic[_TRecord]):
    """Append-only JSONL log with incremental offset indexing, truncation checks, and flock."""

    def __init__(
        self,
        path: Path,
        *,
        label: str,
        parse: Callable[[bytes], _TRecord],
        on_record: Callable[[_TRecord, int, int], None],
        on_reset: Callable[[], None],
        strict: bool = False,
    ) -> None:
        self.path = path
        self._label = label
        self._parse = parse
        self._on_record = on_record
        self._on_reset = on_reset
        self._strict = strict
        self._indexed_size = 0
        self._inode: int | None = None

    def ensure_exists(self) -> None:
        """Ensure the log file exists on disk and sync its index."""
        fd = _open_append_fd(self.path)
        os.close(fd)
        self.sync()

    def sync(self) -> None:
        """Incrementally index complete JSONL lines from `self.path`."""
        if not self.path.exists():
            if self._inode is not None:
                raise StorageUnavailableError(f"{self._label} WORM log disappeared: {self.path}")
            self._indexed_size = 0
            self._on_reset()
            return

        st = self.path.stat()
        if self._inode is not None and (
            st.st_ino != self._inode or st.st_size < self._indexed_size
        ):
            raise StorageUnavailableError(
                f"{self._label} WORM log was truncated or replaced: {self.path}"
            )
        self._inode = st.st_ino
        if st.st_size == self._indexed_size:
            return

        pos = self._indexed_size
        with self.path.open("rb") as f:
            f.seek(pos)
            while True:
                line = f.readline()
                if not line or not line.endswith(b"\n"):
                    break
                stripped = line.strip()
                if stripped:
                    lead = len(line) - len(line.lstrip())
                    try:
                        rec = self._parse(stripped)
                    except (ValidationError, ValueError) as exc:
                        if self._strict:
                            raise StorageUnavailableError(
                                f"Corrupted line at offset {pos} in {self.path}: {exc}"
                            ) from exc
                        logger.warning(
                            "Skipping corrupted/torn line at offset %d in %s", pos, self.path
                        )
                    else:
                        self._on_record(rec, pos + lead, len(stripped))
                pos += len(line)
        self._indexed_size = pos

    def append(self, body: bytes, *, precheck: Callable[[], None] | None = None) -> tuple[int, int]:
        """Append one JSONL record under flock after syncing and optional precheck."""
        fd = _open_append_fd(self.path)
        try:
            _flock_ex(fd)
            try:
                self.sync()
                if precheck is not None:
                    precheck()
                st = os.fstat(fd)
                size = st.st_size
                prefix = b"\n" if _needs_leading_newline(self.path, size) else b""
                payload = prefix + body + b"\n"
                _write_all(fd, payload)
                new_st = os.fstat(fd)
                self._indexed_size = size + len(payload)
                self._inode = new_st.st_ino
                return size + len(prefix), len(body)
            finally:
                _funlock(fd)
        finally:
            os.close(fd)

    def read_slice(self, offset: int, length: int) -> bytes:
        """Read an exact byte slice previously indexed from this log."""
        return _read_slice(self.path, offset, length)


class FileCheckpointStorage:
    """Local filesystem CheckpointStorage using append-only JSONL WORM logs and atomic cursors."""

    def __init__(
        self,
        root_dir: Path | str,
        *,
        checkpoints_path: Path | str | None = None,
        incidents_path: Path | str | None = None,
        policies_path: Path | str | None = None,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.checkpoints_path = (
            Path(checkpoints_path)
            if checkpoints_path is not None
            else self.root_dir / "checkpoints.jsonl"
        )
        self.incidents_path = (
            Path(incidents_path)
            if incidents_path is not None
            else self.root_dir / "incidents.jsonl"
        )
        self.policies_path = (
            Path(policies_path) if policies_path is not None else self.root_dir / "policies.jsonl"
        )
        self.cursors_dir = self.root_dir / "cursors"
        self._lock = threading.Lock()

        self._cp_offsets: dict[tuple[str, str, str, int], tuple[int, int]] = {}
        self._inc_offsets: dict[str, tuple[str, int, int]] = {}
        self._halt_offsets: dict[tuple[str, str, str], tuple[int, int]] = {}
        self._policy_markers: dict[tuple[str, str], set[LedgerPolicyMarker]] = {}

        self._cp_log = IndexedJsonlLog(
            self.checkpoints_path,
            label="Checkpoint",
            parse=CheckpointRecord.model_validate_json,
            on_record=self._on_cp_record,
            on_reset=self._cp_offsets.clear,
        )
        self._inc_log = IndexedJsonlLog(
            self.incidents_path,
            label="Incident",
            parse=SecurityIncident.model_validate_json,
            on_record=self._on_inc_record,
            on_reset=self._reset_inc_offsets,
        )
        self._policy_log = IndexedJsonlLog(
            self.policies_path,
            label="Policy",
            parse=LedgerPolicyRecord.model_validate_json,
            on_record=self._on_policy_record,
            on_reset=self._policy_markers.clear,
            strict=True,
        )

    def _on_cp_record(self, rec: CheckpointRecord, pos: int, length: int) -> None:
        key = (
            rec.entry.app_id,
            rec.entry.ledger_id,
            rec.entry.stream_key,
            rec.entry.version,
        )
        self._cp_offsets.setdefault(key, (pos, length))

    def _on_inc_record(self, rec: SecurityIncident, pos: int, length: int) -> None:
        sort_key = f"{rec.detected_at}_{rec.incident_id}"
        self._inc_offsets.setdefault(rec.incident_id, (sort_key, pos, length))
        if sid := halt_stream_id(rec):
            self._halt_offsets.setdefault(sid, (pos, length))

    def _reset_inc_offsets(self) -> None:
        self._inc_offsets.clear()
        self._halt_offsets.clear()

    def _on_policy_record(self, rec: LedgerPolicyRecord, _pos: int, _length: int) -> None:
        self._policy_markers.setdefault((rec.app_id, rec.ledger_id), set()).add(rec.marker)

    def _cursor_path(self, app_id: str, ledger_id: str, stream_key: str) -> Path:
        return self.root_dir / cursor_blob_name(app_id, ledger_id, stream_key)

    def _ensure_containers_sync(self) -> None:
        with self._lock:
            self.cursors_dir.mkdir(parents=True, exist_ok=True)
            self._cp_log.ensure_exists()
            self._inc_log.ensure_exists()
            self._policy_log.ensure_exists()

    async def ensure_containers(self) -> None:
        try:
            await asyncio.to_thread(self._ensure_containers_sync)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed initializing file storage: {exc}") from exc

    def _get_checkpoint_sync(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        with self._lock:
            self._cp_log.sync()
            loc = self._cp_offsets.get((app_id, ledger_id, stream_key, version))
            if loc is None:
                return None
            raw = self._cp_log.read_slice(loc[0], loc[1])
        return CheckpointRecord.model_validate_json(raw)

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        try:
            return await asyncio.to_thread(
                self._get_checkpoint_sync, app_id, ledger_id, stream_key, version
            )
        except StorageUnavailableError:
            raise
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed reading checkpoint: {exc}") from exc

    def _get_latest_checkpoint_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        with self._lock:
            self._cp_log.sync()
            best_ver = max(
                (
                    v
                    for a, ldg, s, v in self._cp_offsets
                    if a == app_id and ldg == ledger_id and s == stream_key
                ),
                default=0,
            )
            if best_ver < 1:
                return None
            loc = self._cp_offsets[(app_id, ledger_id, stream_key, best_ver)]
            raw = self._cp_log.read_slice(loc[0], loc[1])
        return CheckpointRecord.model_validate_json(raw)

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        try:
            return await asyncio.to_thread(
                self._get_latest_checkpoint_sync, app_id, ledger_id, stream_key
            )
        except StorageUnavailableError:
            raise
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed reading latest checkpoint: {exc}") from exc

    def _put_checkpoint_if_absent_sync(self, record: CheckpointRecord) -> None:
        key = (
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        body = record.model_dump_json().encode("utf-8")

        def _check_absent() -> None:
            if key in self._cp_offsets:
                raise BlobAlreadyExistsError(
                    f"Checkpoint already exists: {key[0]}/{key[1]}/{key[2]} v{key[3]}"
                )

        with self._lock:
            offset, length = self._cp_log.append(body, precheck=_check_absent)
            self._cp_offsets[key] = (offset, length)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        try:
            await asyncio.to_thread(self._put_checkpoint_if_absent_sync, record)
        except (BlobAlreadyExistsError, StorageUnavailableError):
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing checkpoint: {exc}") from exc

    def _get_cursor_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        path = self._cursor_path(app_id, ledger_id, stream_key)
        with self._lock:
            try:
                raw = path.read_bytes()
            except FileNotFoundError:
                return None, None
        etag = hashlib.sha256(raw).hexdigest()
        cursor = parse_cursor_payload(
            raw, app_id, ledger_id, stream_key, log=logger, label=path.name
        )
        return cursor, etag

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        try:
            return await asyncio.to_thread(self._get_cursor_sync, app_id, ledger_id, stream_key)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed reading cursor: {exc}") from exc

    def _put_cursor_sync(self, cursor: StreamCursor, etag: str | None) -> None:
        path = self._cursor_path(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        data = cursor.model_dump_json().encode("utf-8")
        with self._lock:
            with file_lock(self.cursors_dir / ".cursors.lock"):
                try:
                    existing_etag: str | None = hashlib.sha256(path.read_bytes()).hexdigest()
                except FileNotFoundError:
                    existing_etag = None
                if etag is None:
                    if existing_etag is not None:
                        raise PreconditionFailedError(f"Cursor already exists: {path.name}")
                elif existing_etag != etag:
                    raise PreconditionFailedError(f"Cursor ETag conflict for {path.name}")
                atomic_write_bytes(path, data)

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        try:
            await asyncio.to_thread(self._put_cursor_sync, cursor, etag)
        except PreconditionFailedError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing cursor: {exc}") from exc

    def _list_cursors_sync(self) -> list[StreamCursor]:
        with self._lock:
            if not self.cursors_dir.exists():
                return []
            items: list[tuple[Path, bytes]] = []
            for p in self.cursors_dir.rglob("*.json"):
                if not p.is_file():
                    continue
                try:
                    items.append((p, p.read_bytes()))
                except FileNotFoundError:
                    continue
        return parse_cursor_records(items, expected_key=self._cursor_path, log=logger)

    async def list_cursors(self) -> list[StreamCursor]:
        try:
            return await asyncio.to_thread(self._list_cursors_sync)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed listing cursors: {exc}") from exc

    def _put_incident_sync(self, incident: SecurityIncident) -> None:
        body = incident.model_dump_json().encode("utf-8")
        sort_key = f"{incident.detected_at}_{incident.incident_id}"
        with self._lock:
            offset, length = self._inc_log.append(body)
            self._inc_offsets.setdefault(incident.incident_id, (sort_key, offset, length))
            if sid := halt_stream_id(incident):
                self._halt_offsets.setdefault(sid, (offset, length))

    async def put_incident(self, incident: SecurityIncident) -> None:
        try:
            await asyncio.to_thread(self._put_incident_sync, incident)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing incident: {exc}") from exc

    def _list_incidents_sync(self, limit: int) -> list[SecurityIncident]:
        with self._lock:
            self._inc_log.sync()
            targets = sorted(
                self._inc_offsets.values(),
                key=lambda item: item[0],
                reverse=True,
            )[:limit]
            items = [
                (sort_key, self._inc_log.read_slice(off, length))
                for sort_key, off, length in targets
            ]
        return parse_incident_records(items, log=logger)

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if validate_incident_limit(limit) == 0:
            return []
        try:
            return await asyncio.to_thread(self._list_incidents_sync, limit)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed listing incidents: {exc}") from exc

    def _get_halt_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        with self._lock:
            self._inc_log.sync()
            loc = self._halt_offsets.get((app_id, ledger_id, stream_key))
            if loc is None:
                return None
            raw = self._inc_log.read_slice(loc[0], loc[1])
        return SecurityIncident.model_validate_json(raw)

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        try:
            return await asyncio.to_thread(self._get_halt_sync, app_id, ledger_id, stream_key)
        except StorageUnavailableError:
            raise
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed reading halt marker: {exc}") from exc

    def _list_halts_sync(self) -> list[SecurityIncident]:
        with self._lock:
            self._inc_log.sync()
            items = [
                (k, self._inc_log.read_slice(*self._halt_offsets[k]))
                for k in sorted(self._halt_offsets)
            ]
        return parse_incident_records(items, label="halt", log=logger)

    async def list_halts(self) -> list[SecurityIncident]:
        try:
            return await asyncio.to_thread(self._list_halts_sync)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed listing halt markers: {exc}") from exc

    def _put_ledger_policy_sync(self, record: LedgerPolicyRecord) -> None:
        key = (record.app_id, record.ledger_id)

        def _precheck() -> None:
            if record.marker in self._policy_markers.get(key, ()):
                raise BlobAlreadyExistsError("Policy marker already present")

        with self._lock:
            try:
                self._policy_log.append(
                    record.model_dump_json().encode("utf-8"), precheck=_precheck
                )
            except BlobAlreadyExistsError:
                return
            self._policy_markers.setdefault(key, set()).add(record.marker)

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        try:
            await asyncio.to_thread(self._put_ledger_policy_sync, record)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing ledger policy: {exc}") from exc

    def _get_ledger_policy_sync(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        with self._lock:
            self._policy_log.sync()
            return frozenset(self._policy_markers.get((app_id, ledger_id), ()))

    async def get_ledger_policy(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        try:
            return await asyncio.to_thread(self._get_ledger_policy_sync, app_id, ledger_id)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed reading ledger policy: {exc}") from exc

    async def close(self) -> None:
        return None
