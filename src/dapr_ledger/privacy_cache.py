from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Collection
from types import TracebackType
from typing import Self, TypeVar, cast

from dapr_ledger._internal import BoundedLRUMap, validate_pos_float, validate_pos_int
from dapr_ledger.privacy import SubjectRecord, SubjectStore

logger = logging.getLogger(__name__)
_T = TypeVar("_T")
_MakeRec = Callable[[], Awaitable[SubjectRecord]]

__all__ = ["CachingSubjectStore"]


class CachingSubjectStore:
    """Opt-in SubjectStore wrapper caching SubjectRecord objects with load-time TTL and LRU."""

    def __init__(
        self,
        inner: SubjectStore,
        *,
        ttl_seconds: float = 300.0,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
        epoch_poll_interval_seconds: float | None = None,
        epoch_reader: Callable[[], Awaitable[int]] | None = None,
    ) -> None:
        if inner is None:
            raise ValueError("inner store is required")
        self.ttl_seconds = cast(float, validate_pos_float("ttl_seconds", ttl_seconds))
        self.max_entries = cast(int, validate_pos_int("max_entries", max_entries))
        self.epoch_poll_interval_seconds = validate_pos_float(
            "epoch_poll_interval_seconds", epoch_poll_interval_seconds, allow_none=True
        )
        if self.epoch_poll_interval_seconds is not None:
            if epoch_reader is None:
                candidate = getattr(inner, "get_cache_epoch", None)
                if not callable(candidate):
                    raise ValueError(
                        "epoch_reader is required when inner store does not define get_cache_epoch"
                    )
                self._epoch_reader: Callable[[], Awaitable[int]] | None = candidate
            else:
                self._epoch_reader = epoch_reader
        else:
            self._epoch_reader = None
        self._inner = inner
        self._clock = clock
        self._by_sid: BoundedLRUMap[str, tuple[SubjectRecord, float]] = BoundedLRUMap(
            max_entries=self.max_entries
        )
        self._ext_to_sid: dict[str, str] = {}
        self._generation = 0
        self._epoch_lock = asyncio.Lock()
        self._known_epoch: int | None = None
        self._last_epoch_check: float | None = None

    @property
    def inner(self) -> SubjectStore:
        """Return the wrapped SubjectStore."""
        return self._inner

    @property
    def known_cache_epoch(self) -> int | None:
        """Return the highest observed remote cache epoch, or None if not yet polled."""
        return self._known_epoch

    async def get_cache_epoch(self) -> int:
        """Read the remote cache epoch from epoch_reader or the wrapped store."""
        reader = self._epoch_reader or getattr(self._inner, "get_cache_epoch", None)
        if not callable(reader):
            raise NotImplementedError("Inner SubjectStore does not support cache epochs")
        return int(await reader())

    async def bump_cache_epoch(self) -> int:
        """Bump the wrapped store's cache epoch and invalidate this local cache."""
        bumper = getattr(self._inner, "bump_cache_epoch", None)
        if not callable(bumper):
            raise NotImplementedError("Inner SubjectStore does not support cache epochs")
        new_epoch = int(await bumper())
        self.clear_cache()
        self._known_epoch = max(self._known_epoch or 0, new_epoch)
        self._last_epoch_check = self._clock()
        return new_epoch

    async def _maybe_sync_epoch(self) -> None:
        interval = self.epoch_poll_interval_seconds
        reader = self._epoch_reader
        if reader is None or interval is None:
            return
        if (
            self._last_epoch_check is not None
            and (self._clock() - self._last_epoch_check) < interval
        ):
            return
        async with self._epoch_lock:
            if (
                self._last_epoch_check is not None
                and (self._clock() - self._last_epoch_check) < interval
            ):
                return
            try:
                remote = int(await reader())
            except Exception as exc:
                logger.warning("Failed polling subject cache epoch; keeping TTL fallback: %s", exc)
                self._last_epoch_check = self._clock()
                return
            if self._known_epoch is not None and remote > self._known_epoch:
                self.clear_cache()
            self._known_epoch = max(self._known_epoch or 0, remote)
            self._last_epoch_check = self._clock()

    def _evict_sid(self, subject_id: str) -> None:
        if (old := self._by_sid.pop(subject_id, None)) is not None:
            self._ext_to_sid.pop(old[0].external_id, None)

    def _evict_ext(self, *external_ids: str) -> None:
        for external_id in external_ids:
            if (sid := self._ext_to_sid.pop(external_id, None)) is not None:
                self._by_sid.pop(sid, None)

    def _store_record(self, rec: SubjectRecord) -> None:
        if (old := self._by_sid.get(rec.subject_id)) is not None:
            self._ext_to_sid.pop(old[0].external_id, None)
        if (old_sid := self._ext_to_sid.get(rec.external_id)) is not None:
            self._by_sid.pop(old_sid, None)
        evicted = self._by_sid.put(rec.subject_id, (rec, self._clock() + self.ttl_seconds))
        self._ext_to_sid[rec.external_id] = rec.subject_id
        for _, (ev_rec, _) in evicted:
            self._ext_to_sid.pop(ev_rec.external_id, None)

    def _fresh_sid(self, subject_id: str, now: float) -> SubjectRecord | None:
        if (entry := self._by_sid.get(subject_id)) is None:
            return None
        if now >= entry[1]:
            self._evict_sid(subject_id)
            return None
        self._by_sid.touch(subject_id)
        return entry[0]

    def _fresh_ext(self, external_id: str, now: float) -> SubjectRecord | None:
        sid = self._ext_to_sid.get(external_id)
        return None if sid is None else self._fresh_sid(sid, now)

    def clear_cache(self) -> None:
        """Clear cached entries and stop in-flight reads from repopulating the cache."""
        self._generation += 1
        self._by_sid.clear()
        self._ext_to_sid.clear()

    async def _mutate(
        self, op: Awaitable[_T], evict: Callable[[], None], *, store: bool = False
    ) -> _T:
        self._generation += 1
        gen = self._generation
        try:
            res = await op
        finally:
            ok = self._generation == gen
            self._generation += 1
            evict()
        if store and ok and isinstance(res, SubjectRecord):
            self._store_record(res)
        return res

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def close(self) -> None:
        """Clear cached records and close the wrapped SubjectStore."""
        self.clear_cache()
        await self._inner.close()

    async def ensure_indexes(self) -> None:
        await self._inner.ensure_indexes()

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        await self._maybe_sync_epoch()
        if (cached := self._fresh_ext(external_id, self._clock())) is not None:
            return cached
        gen = self._generation
        rec = await self._inner.get_or_create(external_id, make_record)
        if self._generation == gen:
            self._store_record(rec)
        return rec

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        await self._maybe_sync_epoch()
        if (cached := self._fresh_ext(external_id, self._clock())) is not None:
            return cached
        gen = self._generation
        rec = await self._inner.get_by_external_id(external_id)
        if rec is not None and self._generation == gen:
            self._store_record(rec)
        return rec

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        await self._maybe_sync_epoch()
        if (cached := self._fresh_sid(subject_id, self._clock())) is not None:
            return cached
        gen = self._generation
        rec = await self._inner.get_by_subject_id(subject_id)
        if rec is not None and self._generation == gen:
            self._store_record(rec)
        return rec

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        await self._maybe_sync_epoch()
        if not subject_ids:
            return {}
        now = self._clock()
        out: dict[str, SubjectRecord] = {}
        missing: list[str] = []
        for sid in dict.fromkeys(subject_ids):
            if (cached := self._fresh_sid(sid, now)) is not None:
                out[sid] = cached
            else:
                missing.append(sid)
        if missing:
            gen = self._generation
            fetched = await self._inner.get_many_by_subject_ids(missing)
            for sid, rec in fetched.items():
                out[sid] = rec
                if self._generation == gen:
                    self._store_record(rec)
        return out

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        op = self._inner.set_stream_epoch(
            subject_id, ledger_id, stream_key, expected_stream_key=expected_stream_key
        )
        return await self._mutate(op, lambda: self._evict_sid(subject_id), store=True)

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        op = self._inner.rename_external_id(old_external_id, new_external_id)
        return await self._mutate(
            op, lambda: self._evict_ext(old_external_id, new_external_id), store=True
        )

    async def delete_by_external_id(self, external_id: str) -> str | None:
        op = self._inner.delete_by_external_id(external_id)
        sid = await self._mutate(op, lambda: self._evict_ext(external_id))
        if sid is not None:
            self._evict_sid(sid)
        return sid

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        return await self._mutate(
            self._inner.delete_by_subject_id(subject_id), lambda: self._evict_sid(subject_id)
        )
