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
from typing import TypeVar

from pydantic import BaseModel, ValidationError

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
from dapr_ledger.storage import _encode_seg, parse_cursor_payload

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_TModel = TypeVar("_TModel", bound=BaseModel)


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
        self._cp_indexed_size: int = 0
        self._cp_inode: int | None = None

        self._inc_offsets: dict[str, tuple[str, int, int]] = {}
        self._halt_offsets: dict[tuple[str, str, str], tuple[int, int]] = {}
        self._inc_indexed_size: int = 0
        self._inc_inode: int | None = None

        self._policy_markers: dict[tuple[str, str], set[LedgerPolicyMarker]] = {}
        self._policy_indexed_size: int = 0
        self._policy_inode: int | None = None

    def _sync_log(
        self,
        path: Path,
        indexed_size: int,
        known_inode: int | None,
        model_cls: type[_TModel],
        on_record: Callable[[_TModel, int, int], None],
        label: str,
    ) -> tuple[int, int | None, bool]:
        """Incrementally index complete JSONL lines from `path`."""
        if not path.exists():
            if known_inode is not None:
                raise StorageUnavailableError(f"{label} WORM log disappeared: {path}")
            return 0, None, True

        st = path.stat()
        if known_inode is not None and (st.st_ino != known_inode or st.st_size < indexed_size):
            raise StorageUnavailableError(f"{label} WORM log was truncated or replaced: {path}")
        inode = st.st_ino
        if st.st_size == indexed_size:
            return indexed_size, inode, False

        pos = indexed_size
        with path.open("rb") as f:
            f.seek(indexed_size)
            while True:
                line = f.readline()
                if not line or not line.endswith(b"\n"):
                    break
                stripped = line.strip()
                if stripped:
                    lead = len(line) - len(line.lstrip())
                    try:
                        rec = model_cls.model_validate_json(stripped)
                    except ValidationError:
                        logger.warning("Skipping corrupted/torn line at offset %d in %s", pos, path)
                    else:
                        on_record(rec, pos + lead, len(stripped))
                pos += len(line)
        return pos, inode, False

    def _sync_checkpoints_locked(self) -> None:
        def _on_cp(rec: CheckpointRecord, pos: int, length: int) -> None:
            key = (
                rec.entry.app_id,
                rec.entry.ledger_id,
                rec.entry.stream_key,
                rec.entry.version,
            )
            self._cp_offsets.setdefault(key, (pos, length))

        new_size, new_inode, reset = self._sync_log(
            self.checkpoints_path,
            self._cp_indexed_size,
            self._cp_inode,
            CheckpointRecord,
            _on_cp,
            "Checkpoint",
        )
        if reset:
            self._cp_offsets.clear()
        self._cp_indexed_size = new_size
        self._cp_inode = new_inode

    def _sync_incidents_locked(self) -> None:
        def _on_inc(rec: SecurityIncident, pos: int, length: int) -> None:
            sort_key = f"{rec.detected_at}_{rec.incident_id}"
            self._inc_offsets.setdefault(rec.incident_id, (sort_key, pos, length))
            if rec.halted and rec.app_id and rec.ledger_id and rec.stream_key:
                self._halt_offsets.setdefault(
                    (rec.app_id, rec.ledger_id, rec.stream_key), (pos, length)
                )

        new_size, new_inode, reset = self._sync_log(
            self.incidents_path,
            self._inc_indexed_size,
            self._inc_inode,
            SecurityIncident,
            _on_inc,
            "Incident",
        )
        if reset:
            self._inc_offsets.clear()
            self._halt_offsets.clear()
        self._inc_indexed_size = new_size
        self._inc_inode = new_inode

    def _sync_policies_locked(self) -> None:
        def _on_policy(rec: LedgerPolicyRecord, _pos: int, _length: int) -> None:
            self._policy_markers.setdefault((rec.app_id, rec.ledger_id), set()).add(rec.marker)

        new_size, new_inode, reset = self._sync_log(
            self.policies_path,
            self._policy_indexed_size,
            self._policy_inode,
            LedgerPolicyRecord,
            _on_policy,
            "Policy",
        )
        if reset:
            self._policy_markers.clear()
        self._policy_indexed_size = new_size
        self._policy_inode = new_inode

    def _append_jsonl_locked(
        self,
        path: Path,
        body: bytes,
        *,
        sync_fn: Callable[[], None],
        precheck_fn: Callable[[], None] | None = None,
    ) -> tuple[int, int, int, int]:
        fd = _open_append_fd(path)
        try:
            _flock_ex(fd)
            try:
                sync_fn()
                if precheck_fn is not None:
                    precheck_fn()
                st = os.fstat(fd)
                size = st.st_size
                prefix = b"\n" if _needs_leading_newline(path, size) else b""
                payload = prefix + body + b"\n"
                _write_all(fd, payload)
                new_st = os.fstat(fd)
                return size + len(prefix), len(body), size + len(payload), new_st.st_ino
            finally:
                _funlock(fd)
        finally:
            os.close(fd)

    def _cursor_path(self, app_id: str, ledger_id: str, stream_key: str) -> Path:
        return (
            self.cursors_dir
            / _encode_seg(app_id)
            / _encode_seg(ledger_id)
            / f"{_encode_seg(stream_key)}.json"
        )

    @contextmanager
    def _cursor_flock(self) -> Iterator[None]:
        self.cursors_dir.mkdir(parents=True, exist_ok=True)
        if fcntl is None:  # pragma: no cover
            yield
            return
        lock_path = self.cursors_dir / ".cursors.lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            _flock_ex(fd)
            try:
                yield
            finally:
                _funlock(fd)
        finally:
            os.close(fd)

    def _ensure_containers_sync(self) -> None:
        with self._lock:
            self.cursors_dir.mkdir(parents=True, exist_ok=True)
            for path in (self.checkpoints_path, self.incidents_path, self.policies_path):
                fd = _open_append_fd(path)
                os.close(fd)
            self._sync_checkpoints_locked()
            self._sync_incidents_locked()
            self._sync_policies_locked()

    async def ensure_containers(self) -> None:
        try:
            await asyncio.to_thread(self._ensure_containers_sync)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed initializing file storage: {exc}") from exc

    def _get_checkpoint_sync(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        with self._lock:
            self._sync_checkpoints_locked()
            loc = self._cp_offsets.get((app_id, ledger_id, stream_key, version))
            if loc is None:
                return None
            raw = _read_slice(self.checkpoints_path, loc[0], loc[1])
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
            self._sync_checkpoints_locked()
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
            raw = _read_slice(self.checkpoints_path, loc[0], loc[1])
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
            offset, length, new_size, inode = self._append_jsonl_locked(
                self.checkpoints_path,
                body,
                sync_fn=self._sync_checkpoints_locked,
                precheck_fn=_check_absent,
            )
            self._cp_offsets[key] = (offset, length)
            self._cp_indexed_size = new_size
            self._cp_inode = inode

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
            with self._cursor_flock():
                try:
                    existing_etag: str | None = hashlib.sha256(path.read_bytes()).hexdigest()
                except FileNotFoundError:
                    existing_etag = None
                if etag is None:
                    if existing_etag is not None:
                        raise PreconditionFailedError(f"Cursor already exists: {path.name}")
                elif existing_etag != etag:
                    raise PreconditionFailedError(f"Cursor ETag conflict for {path.name}")

                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
                tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    try:
                        _write_all(tfd, data)
                    finally:
                        os.close(tfd)
                    os.replace(tmp, path)
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise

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
        cursors: list[StreamCursor] = []
        for p, raw in items:
            try:
                c = StreamCursor.model_validate_json(raw)
                if self._cursor_path(c.app_id, c.ledger_id, c.stream_key) != p:
                    logger.warning("Ignoring mismatched cursor file %s", p)
                    continue
                cursors.append(c)
            except ValidationError as exc:
                logger.warning("Skipping corrupted cursor file %s: %s", p, exc)
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    async def list_cursors(self) -> list[StreamCursor]:
        try:
            return await asyncio.to_thread(self._list_cursors_sync)
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed listing cursors: {exc}") from exc

    def _put_incident_sync(self, incident: SecurityIncident) -> None:
        body = incident.model_dump_json().encode("utf-8")
        sort_key = f"{incident.detected_at}_{incident.incident_id}"
        with self._lock:
            offset, length, new_size, inode = self._append_jsonl_locked(
                self.incidents_path,
                body,
                sync_fn=self._sync_incidents_locked,
            )
            self._inc_offsets.setdefault(incident.incident_id, (sort_key, offset, length))
            if incident.halted and incident.app_id and incident.ledger_id and incident.stream_key:
                self._halt_offsets.setdefault(
                    (incident.app_id, incident.ledger_id, incident.stream_key), (offset, length)
                )
            self._inc_indexed_size = new_size
            self._inc_inode = inode

    async def put_incident(self, incident: SecurityIncident) -> None:
        try:
            await asyncio.to_thread(self._put_incident_sync, incident)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing incident: {exc}") from exc

    def _list_incidents_sync(self, limit: int) -> list[SecurityIncident]:
        with self._lock:
            self._sync_incidents_locked()
            targets = sorted(
                self._inc_offsets.values(),
                key=lambda item: item[0],
                reverse=True,
            )[:limit]
            raws = [_read_slice(self.incidents_path, off, length) for _, off, length in targets]
        out: list[SecurityIncident] = []
        for raw in raws:
            try:
                out.append(SecurityIncident.model_validate_json(raw))
            except ValidationError as exc:
                logger.warning("Skipping corrupted incident record: %s", exc)
        return out

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        try:
            return await asyncio.to_thread(self._list_incidents_sync, limit)
        except StorageUnavailableError:
            raise
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed listing incidents: {exc}") from exc

    def _get_halt_sync(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        with self._lock:
            self._sync_incidents_locked()
            loc = self._halt_offsets.get((app_id, ledger_id, stream_key))
            if loc is None:
                return None
            raw = _read_slice(self.incidents_path, loc[0], loc[1])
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
            self._sync_incidents_locked()
            targets = [self._halt_offsets[k] for k in sorted(self._halt_offsets)]
            raws = [_read_slice(self.incidents_path, off, length) for off, length in targets]
        out: list[SecurityIncident] = []
        for raw in raws:
            try:
                out.append(SecurityIncident.model_validate_json(raw))
            except ValidationError as exc:
                logger.warning("Skipping corrupted halt record: %s", exc)
        return out

    async def list_halts(self) -> list[SecurityIncident]:
        try:
            return await asyncio.to_thread(self._list_halts_sync)
        except StorageUnavailableError:
            raise
        except (OSError, ValidationError) as exc:
            raise StorageUnavailableError(f"Failed listing halt markers: {exc}") from exc

    def _put_ledger_policy_sync(self, record: LedgerPolicyRecord) -> None:
        key = (record.app_id, record.ledger_id)
        with self._lock:
            self._sync_policies_locked()
            if record.marker in self._policy_markers.get(key, ()):
                return
            _, _, new_size, inode = self._append_jsonl_locked(
                self.policies_path,
                record.model_dump_json().encode("utf-8"),
                sync_fn=self._sync_policies_locked,
            )
            self._policy_markers.setdefault(key, set()).add(record.marker)
            self._policy_indexed_size = new_size
            self._policy_inode = inode

    async def put_ledger_policy_if_absent(self, record: LedgerPolicyRecord) -> None:
        try:
            await asyncio.to_thread(self._put_ledger_policy_sync, record)
        except StorageUnavailableError:
            raise
        except OSError as exc:
            raise StorageUnavailableError(f"Failed writing ledger policy: {exc}") from exc

    def _get_ledger_policy_sync(self, app_id: str, ledger_id: str) -> frozenset[LedgerPolicyMarker]:
        with self._lock:
            self._sync_policies_locked()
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
