from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import threading
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Generic, TypeVar

from pydantic import ValidationError

from dapr_ledger._internal import IncidentIndexEntry, incident_index_entry, incident_sort_key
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
    cursor_blob_name,
    halt_blob_name,
    halt_stream_id,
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
                    except (ValidationError, ValueError, RecursionError) as exc:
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
                st = os.fstat(fd)
                size = st.st_size
                if size > self._indexed_size and self._strict:
                    raise StorageUnavailableError(f"Unterminated trailing line in {self.path}")
                if precheck is not None:
                    precheck()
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


class FileCheckpointStorage(BaseCheckpointStorage):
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
        self._inc_offsets: dict[str, tuple[IncidentIndexEntry, int, int]] = {}
        self._halt_offsets: dict[tuple[str, str, str], tuple[int, int]] = {}
        self._policy_offsets: dict[tuple[str, str, LedgerPolicyMarker], tuple[int, int]] = {}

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
            on_reset=self._policy_offsets.clear,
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
        self._inc_offsets.setdefault(
            rec.incident_id, (incident_index_entry(rec.incident_id, rec), pos, length)
        )
        if sid := halt_stream_id(rec):
            self._halt_offsets.setdefault(sid, (pos, length))

    def _reset_inc_offsets(self) -> None:
        self._inc_offsets.clear()
        self._halt_offsets.clear()

    def _on_policy_record(self, rec: LedgerPolicyRecord, pos: int, length: int) -> None:
        self._policy_offsets.setdefault((rec.app_id, rec.ledger_id, rec.marker), (pos, length))

    def _cursor_path(self, app_id: str, ledger_id: str, stream_key: str) -> Path:
        return self.root_dir / cursor_blob_name(app_id, ledger_id, stream_key)

    def _cursor_storage_key(self, app_id: str, ledger_id: str, stream_key: str) -> Path:
        return self._cursor_path(app_id, ledger_id, stream_key)

    async def _run_io(self, action: str, fn: Callable[..., Any], *args: Any) -> Any:
        try:
            return await asyncio.to_thread(fn, *args)
        except (BlobAlreadyExistsError, PreconditionFailedError, StorageUnavailableError):
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed {action}: {exc}") from exc

    def _ensure_containers_sync(self) -> None:
        with self._lock:
            self.cursors_dir.mkdir(parents=True, exist_ok=True)
            self._cp_log.ensure_exists()
            self._inc_log.ensure_exists()
            self._policy_log.ensure_exists()

    async def ensure_containers(self) -> None:
        await self._run_io("initializing file storage", self._ensure_containers_sync)

    def _get_checkpoint_sync(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> bytes | None:
        with self._lock:
            self._cp_log.sync()
            loc = self._cp_offsets.get((app_id, ledger_id, stream_key, version))
            if loc is None:
                return None
            return self._cp_log.read_slice(loc[0], loc[1])

    async def _raw_get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> bytes | None:
        return await self._run_io(
            "reading checkpoint",
            self._get_checkpoint_sync,
            app_id,
            ledger_id,
            stream_key,
            version,
        )

    def _has_ledger_checkpoints_sync(self, app_id: str, ledger_id: str) -> bool:
        with self._lock:
            self._cp_log.sync()
            return any(a == app_id and ldg == ledger_id for a, ldg, _, _ in self._cp_offsets)

    async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool:
        return await self._run_io(
            "checking ledger checkpoints", self._has_ledger_checkpoints_sync, app_id, ledger_id
        )

    def _get_latest_checkpoint_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, bytes] | None:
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
            return best_ver, self._cp_log.read_slice(loc[0], loc[1])

    async def _raw_get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[int, bytes] | None:
        return await self._run_io(
            "reading latest checkpoint",
            self._get_latest_checkpoint_sync,
            app_id,
            ledger_id,
            stream_key,
        )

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
        await self._run_io("writing checkpoint", self._put_checkpoint_if_absent_sync, record)

    def _get_cursor_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[bytes | None, str | None]:
        path = self._cursor_path(app_id, ledger_id, stream_key)
        with self._lock:
            try:
                raw = path.read_bytes()
            except FileNotFoundError:
                return None, None
        return raw, hashlib.sha256(raw).hexdigest()

    async def _raw_get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[bytes | None, str | None]:
        return await self._run_io(
            "reading cursor", self._get_cursor_sync, app_id, ledger_id, stream_key
        )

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
        await self._run_io("writing cursor", self._put_cursor_sync, cursor, etag)

    def _list_cursors_sync(self) -> list[tuple[Path, bytes]]:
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
        return items

    async def _raw_list_cursors(self) -> list[tuple[Path, bytes]]:
        return await self._run_io("listing cursors", self._list_cursors_sync)

    def _put_incident_sync(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None:
        body = incident.model_dump_json().encode("utf-8")
        with self._lock:
            offset, length = self._inc_log.append(body)
            self._inc_offsets.setdefault(
                incident.incident_id,
                (incident_index_entry(incident.incident_id, incident), offset, length),
            )
            if halt_stream is not None:
                self._halt_offsets.setdefault(halt_stream, (offset, length))

    async def _raw_put_incident(
        self, incident: SecurityIncident, halt_stream: tuple[str, str, str] | None
    ) -> None:
        await self._run_io("writing incident", self._put_incident_sync, incident, halt_stream)

    def _list_incidents_sync(self, limit: int | None) -> list[tuple[str, bytes]]:
        with self._lock:
            self._inc_log.sync()
            targets = sorted(
                self._inc_offsets.values(),
                key=lambda item: incident_sort_key(item[0].detected_at, item[0].incident_id),
                reverse=True,
            )
            if limit is not None:
                targets = targets[:limit]
            return [
                (entry.incident_id, self._inc_log.read_slice(off, length))
                for entry, off, length in targets
            ]

    async def _raw_list_incidents(self, limit: int | None) -> list[tuple[str, bytes]]:
        return await self._run_io("listing incidents", self._list_incidents_sync, limit)

    def _list_incident_index_sync(self) -> list[IncidentIndexEntry]:
        with self._lock:
            self._inc_log.sync()
            return [entry for entry, _, _ in self._inc_offsets.values()]

    async def _raw_list_incident_index(self) -> list[IncidentIndexEntry]:
        return await self._run_io("listing incident index", self._list_incident_index_sync)

    def _evict_incident_sync(self, key: str) -> None:
        with self._lock:
            self._inc_offsets.pop(key, None)

    async def _cache_hydrated_incident(self, key: Any, entry: IncidentIndexEntry | None) -> None:
        if entry is None:
            await self._run_io("evicting corrupt incident", self._evict_incident_sync, str(key))

    def _fetch_incidents_sync(self, keys: Sequence[Any]) -> list[tuple[str, bytes]]:
        with self._lock:
            self._inc_log.sync()
            out: list[tuple[str, bytes]] = []
            for key in keys:
                loc = self._inc_offsets.get(str(key))
                if loc is not None:
                    out.append((str(key), self._inc_log.read_slice(loc[1], loc[2])))
            return out

    async def _raw_fetch_incidents(self, keys: Sequence[Any]) -> list[tuple[str, bytes]]:
        return await self._run_io("fetching incidents", self._fetch_incidents_sync, keys)

    def _get_halt_sync(self, app_id: str, ledger_id: str, stream_key: str) -> bytes | None:
        with self._lock:
            self._inc_log.sync()
            loc = self._halt_offsets.get((app_id, ledger_id, stream_key))
            if loc is None:
                return None
            return self._inc_log.read_slice(loc[0], loc[1])

    async def _raw_get_halt(self, app_id: str, ledger_id: str, stream_key: str) -> bytes | None:
        return await self._run_io(
            "reading halt marker", self._get_halt_sync, app_id, ledger_id, stream_key
        )

    def _list_halts_sync(self) -> list[tuple[str, bytes]]:
        with self._lock:
            self._inc_log.sync()
            return [
                (halt_blob_name(*k), self._inc_log.read_slice(*loc))
                for k, loc in self._halt_offsets.items()
            ]

    async def _raw_list_halts(self) -> list[tuple[str, bytes]]:
        return await self._run_io("listing halt markers", self._list_halts_sync)

    def _put_ledger_policy_sync(self, record: LedgerPolicyRecord) -> None:
        key = (record.app_id, record.ledger_id, record.marker)

        def _precheck() -> None:
            if key in self._policy_offsets:
                raise BlobAlreadyExistsError("Policy marker already present")

        with self._lock:
            try:
                offset, length = self._policy_log.append(
                    record.model_dump_json().encode("utf-8"), precheck=_precheck
                )
            except BlobAlreadyExistsError:
                return
            self._policy_offsets.setdefault(key, (offset, length))

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        await self._run_io("writing ledger policy", self._put_ledger_policy_sync, record)

    def _get_ledger_policy_sync(
        self, app_id: str, ledger_id: str
    ) -> dict[LedgerPolicyMarker, bytes | None]:
        with self._lock:
            self._policy_log.sync()
            return {
                m: (
                    self._policy_log.read_slice(*loc)
                    if (loc := self._policy_offsets.get((app_id, ledger_id, m))) is not None
                    else None
                )
                for m in LEDGER_POLICY_MARKERS
            }

    async def _raw_get_ledger_policy(
        self, app_id: str, ledger_id: str
    ) -> dict[LedgerPolicyMarker, bytes | None]:
        return await self._run_io(
            "reading ledger policy", self._get_ledger_policy_sync, app_id, ledger_id
        )

    async def close(self) -> None:
        return None
