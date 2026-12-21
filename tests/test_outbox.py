from __future__ import annotations

import asyncio
import tempfile
import unittest
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import Any

from dapr_ledger.ledger import Ledger
from dapr_ledger.models import StoredLedgerEntry
from dapr_ledger.outbox import Outbox, stored_entry_to_event
from dapr_ledger.signing import LocalSigner
from dapr_ledger.storage import (
    PublishCursor,
    StoredEntry,
    normalize_published_versions,
    resolve_unpublished_filter,
    select_unpublished_versions,
    validate_lease_request,
)
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _ControllablePublisher(InMemoryEventPublisher):
    def __init__(self) -> None:
        super().__init__()
        self.fail_predicate: Any = None

    async def publish(self, topic: str, event: Any) -> None:
        if self.fail_predicate is not None and self.fail_predicate(event):
            raise RuntimeError(
                f"publish blocked for {event.entry.stream_key} v{event.entry.version}"
            )
        await super().publish(topic, event)


class _FaultyOutboxStorage(InMemoryLedgerStorage):
    def __init__(self, *, clock: Any = None) -> None:
        super().__init__(clock=clock) if clock is not None else super().__init__()
        self.lease_calls: list[tuple[str, str, str, float]] = []
        self.mark_calls: list[tuple[str, str, int | Sequence[int]]] = []
        self.fail_mark_on: Any = None
        self.fail_lease_exc: Exception | None = None
        self.inject_list_docs: list[StoredEntry] | None = None

    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]:
        if self.inject_list_docs is not None:
            return list(self.inject_list_docs)
        return await super().list_unpublished(
            ledger_id,
            limit=limit,
            stream_keys=stream_keys,
            exclude_streams=exclude_streams,
        )

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        self.mark_calls.append((ledger_id, stream_key, versions))
        if self.fail_mark_on is not None and self.fail_mark_on(ledger_id, stream_key, versions):
            raise RuntimeError("mark boom")
        await super().mark_published(ledger_id, stream_key, versions)

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        self.lease_calls.append((ledger_id, stream_key, owner, ttl_seconds))
        if self.fail_lease_exc is not None:
            raise self.fail_lease_exc
        return await super().try_acquire_stream_lease(
            ledger_id, stream_key, owner, ttl_seconds=ttl_seconds
        )


class TestStorageOutboxHelpers(unittest.IsolatedAsyncioTestCase):
    def test_publish_cursor_and_version_normalization(self) -> None:
        self.assertEqual(normalize_published_versions(True), ())
        self.assertEqual(normalize_published_versions(0), ())
        self.assertEqual(normalize_published_versions(3), (3,))
        self.assertEqual(normalize_published_versions([3, 1, True, 0, -2, 3, 2]), (1, 2, 3))
        for bad in ("123", b"123", bytearray(b"1")):
            with self.assertRaises(TypeError):
                normalize_published_versions(bad)  # type: ignore[arg-type]

        empty = PublishCursor.from_raw(None)
        self.assertEqual(empty, PublishCursor(0, frozenset()))
        self.assertEqual(empty.to_dict(omit_empty_extra=True), {"published_through": 0})
        self.assertEqual(empty.to_dict(), {"published_through": 0, "extra": []})

        parsed_json = PublishCursor.from_fields(2, "[1, 2, 4, 5, true]")
        self.assertEqual(parsed_json, PublishCursor(2, frozenset({4, 5})))
        self.assertEqual(
            parsed_json.to_dict(omit_empty_extra=True), {"published_through": 2, "extra": [4, 5]}
        )

        parsed_bad = (
            PublishCursor.from_fields(-1, "not-json")
            if False
            else PublishCursor.from_fields(-1, 99)
        )
        self.assertEqual(parsed_bad, PublishCursor(0, frozenset()))

        step1 = empty.advance([2, 4])
        assert step1 is not None
        self.assertEqual(step1, PublishCursor(0, frozenset({2, 4})))
        self.assertIsNone(step1.advance([2, 4]))

        step2 = step1.advance([1, 3])
        assert step2 is not None
        self.assertEqual(step2, PublishCursor(4, frozenset()))
        self.assertIsNone(step2.advance(1))

    def test_unpublished_filter_selection_and_lease_validation(self) -> None:
        self.assertEqual(
            resolve_unpublished_filter(
                limit=None, stream_keys=["b", "a", "a"], exclude_streams={"a"}
            ),
            (["b"], frozenset({"a"})),
        )
        self.assertEqual(
            resolve_unpublished_filter(limit=5, stream_keys=None, exclude_streams=None),
            (None, frozenset()),
        )
        for bad_limit in (0, -1, True):
            with self.assertRaisesRegex(ValueError, "limit"):
                resolve_unpublished_filter(limit=bad_limit, stream_keys=None, exclude_streams=None)

        for bad_ttl in (0, -1.0, float("nan"), float("inf"), True):
            with self.assertRaisesRegex(ValueError, "ttl_seconds"):
                validate_lease_request("w1", bad_ttl)
        for bad_owner in ("", "   ", 123):
            with self.assertRaisesRegex(ValueError, "owner"):
                validate_lease_request(bad_owner, 5.0)  # type: ignore[arg-type]

        behind = [
            ("a", 3, PublishCursor(0, frozenset({2}))),
            ("b", 2, PublishCursor(0, frozenset())),
        ]
        self.assertEqual(
            select_unpublished_versions(behind, limit=None),
            [("a", 1), ("a", 3), ("b", 1), ("b", 2)],
        )
        self.assertEqual(
            select_unpublished_versions(behind, limit=3),
            [("a", 1), ("b", 1), ("a", 3)],
        )
        self.assertEqual(
            select_unpublished_versions([("c", 2, PublishCursor(0, frozenset({1, 2})))], limit=2),
            [],
        )

    async def test_in_memory_ledger_storage_two_head_and_lease_contract(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            clock = _FakeClock(500.0)
            storage = InMemoryLedgerStorage(clock=clock)
            signer = LocalSigner(Path(tmp) / "k.pem")
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=InMemoryEventPublisher(),
            )
            for sk in ("b", "a"):
                await ledger.append({"n": 1}, actor="u", notes="v1", stream_key=sk)
                await ledger.append({"n": 2}, actor="u", notes="v2", stream_key=sk)

            # Entries are immutable without inline "published" flag
            self.assertTrue(all("published" not in doc for doc in storage.docs["orders"]))

            # Filtering & round-robin selection
            self.assertEqual(
                [
                    (e.stream_key, e.version)
                    for e in await storage.list_unpublished("orders", limit=3)
                ],  # type: ignore[union-attr]
                [("a", 1), ("b", 1), ("a", 2)],
            )
            self.assertEqual(
                await storage.list_unpublished("orders", stream_keys=["a"], exclude_streams={"a"}),
                [],
            )
            self.assertEqual(
                [
                    (e.stream_key, e.version)
                    for e in await storage.list_unpublished("orders", exclude_streams={"a"})
                ],  # type: ignore[union-attr]
                [("b", 1), ("b", 2)],
            )

            # Single + batch + out-of-order + idempotent mark_published
            await storage.mark_published("orders", "a", [])
            await storage.mark_published("orders", "a", 2)
            self.assertEqual(
                [e.version for e in await storage.list_unpublished("orders", stream_keys=["a"])],  # type: ignore[union-attr]
                [1],
            )
            await storage.mark_published("orders", "a", [1, 2])
            await storage.mark_published("orders", "a", 1)
            self.assertEqual(await storage.list_unpublished("orders", stream_keys=["a"]), [])

            # Stateless Stream Lease acquisition, contention, renewal, and clock expiry
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "b", "w1", ttl_seconds=10.0)
            )
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "b", "w1", ttl_seconds=10.0)
            )
            self.assertFalse(
                await storage.try_acquire_stream_lease("orders", "b", "w2", ttl_seconds=10.0)
            )
            clock.advance(10.0)
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "b", "w2", ttl_seconds=10.0)
            )


class TestOutbox(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _seed(
        self, storage: InMemoryLedgerStorage, ledger_id: str, stream_key: str, count: int
    ) -> Ledger[Any]:
        ledger = Ledger(
            app_id="app1",
            ledger_id=ledger_id,
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
        )
        for n in range(1, count + 1):
            await ledger.append({"n": n}, actor="u", notes=f"v{n}", stream_key=stream_key)
        return ledger

    async def test_validation_and_stored_entry_to_event(self) -> None:
        storage = _FaultyOutboxStorage()
        pub = _ControllablePublisher()
        with self.assertRaisesRegex(ValueError, "lease_ttl"):
            Outbox(storage, pub, lease_ttl=0)
        with self.assertRaisesRegex(ValueError, "lease_ttl"):
            Outbox(storage, pub, lease_ttl=True)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "worker_id"):
            Outbox(storage, pub, worker_id="   ")

        ob = Outbox(storage, pub, worker_id="w-test")
        self.assertEqual(ob.worker_id, "w-test")
        for kw, val in (
            ("batch_size", 0),
            ("batch_size", True),
            ("stream_batch_size", 0),
            ("publish_concurrency", 0),
            ("lease_ttl", -1.0),
        ):
            with self.assertRaises(ValueError):
                await ob.drain("orders", **{kw: val})  # type: ignore[arg-type]

        await self._seed(storage, "orders", "s1", 1)
        stored = await storage.get_latest("orders", "s1")
        assert isinstance(stored, StoredLedgerEntry)
        ev_typed = stored_entry_to_event(stored)
        self.assertEqual(ev_typed.entry.app_id, "app1")
        raw_dict = stored.model_dump(mode="json")
        del raw_dict["app_id"]
        del raw_dict["ledger_id"]
        del raw_dict["ledger_module_version"]
        ev_defaulted = stored_entry_to_event(
            raw_dict,
            default_app_id="def-app",
            default_ledger_id="def-ldg",
            default_module_version="9.9.9",
        )
        self.assertEqual(ev_defaulted.entry.app_id, "def-app")
        self.assertEqual(ev_defaulted.entry.ledger_id, "def-ldg")
        self.assertEqual(ev_defaulted.entry.ledger_module_version, "9.9.9")

    async def test_mid_batch_mark_failure_stops_stream_fifo(self) -> None:
        storage = _FaultyOutboxStorage()
        pub = _ControllablePublisher()
        await self._seed(storage, "orders", "s1", 4)
        await self._seed(storage, "orders", "s2", 2)

        # Fail marking s1 on the first mid-batch flush; s1 v3..v4 must NOT publish
        storage.fail_mark_on = lambda _lid, sk, _vers: sk == "s1"
        ob = Outbox(storage, pub)
        ok = await ob.drain("orders", stream_batch_size=2, batch_size=20)
        self.assertFalse(ok)
        s1_published = [e.entry.version for e in pub.events if e.entry.stream_key == "s1"]
        s2_published = [e.entry.version for e in pub.events if e.entry.stream_key == "s2"]
        self.assertEqual(s1_published, [1, 2])
        self.assertEqual(s2_published, [1, 2])
        self.assertEqual(await storage.list_unpublished("orders", stream_keys=["s2"]), [])

        # Clear fault; remaining s1 drains cleanly
        storage.fail_mark_on = None
        self.assertTrue(await ob.drain("orders", stream_keys=["s1"]))
        self.assertEqual(await storage.list_unpublished("orders"), [])

    async def test_publish_failure_flushes_prior_marks_and_isolates_corrupt_entries(self) -> None:
        storage = _FaultyOutboxStorage()
        pub = _ControllablePublisher()
        await self._seed(storage, "orders", "s1", 3)
        await self._seed(storage, "orders", "s2", 1)

        pub.fail_predicate = lambda ev: ev.entry.stream_key == "s1" and ev.entry.version == 2
        ob = Outbox(storage, pub)
        self.assertFalse(await ob.drain("orders", stream_batch_size=10))
        # s1 v1 was marked before halting on v2; s2 v1 drained cleanly
        self.assertEqual(
            [e.version for e in await storage.list_unpublished("orders", stream_keys=["s1"])],  # type: ignore[union-attr]
            [2, 3],
        )
        self.assertEqual(await storage.list_unpublished("orders", stream_keys=["s2"]), [])

        # Corrupt version + stuck storage guard terminates cleanly
        corrupt = {
            "app_id": "app1",
            "ledger_id": "orders",
            "ledger_module_version": "0.3.0",
            "stream_key": "bad",
            "version": None,
            "actor": "a",
            "notes": "n",
            "timestamp": "2026-01-01T00:00:00Z",
            "prev_hash": None,
            "payload": {},
            "entry_hash": "0" * 64,
            "key_id": self.signer.key_id,
            "algorithm": "ES256",
            "signature": "A" * 86 + "==",
        }
        storage.inject_list_docs = [corrupt]
        self.assertFalse(await ob.drain("orders", batch_size=1))

        # Stuck valid stream where mark fails on every fetch breaks cleanly
        storage.inject_list_docs = None
        storage.fail_mark_on = lambda _lid, _sk, _vers: True
        pub.fail_predicate = None
        self.assertFalse(await ob.drain("orders", batch_size=1, stream_keys=["s1"]))

    async def test_lease_cache_hit_renewal_contention_and_error_eviction(self) -> None:
        clock = _FakeClock(100.0)
        storage = _FaultyOutboxStorage(clock=clock)
        pub = _ControllablePublisher()
        await self._seed(storage, "orders", "s1", 3)

        ob1 = Outbox(storage, pub, worker_id="w1", lease_ttl=15.0, clock=clock)
        ob2 = Outbox(storage, pub, worker_id="w2", lease_ttl=15.0, clock=clock)

        # First drain acquires lease once; second drain inside 2/3 TTL hits cache (0 extra calls)
        self.assertTrue(await ob1.drain("orders", batch_size=1, use_lease=True))
        self.assertEqual(len(storage.lease_calls), 1)

        await self._seed(storage, "orders", "s1", 0)  # no-op helper clarity
        storage.docs["orders"].append(
            (await storage.get_latest("orders", "s1"))
            .model_copy(update={"version": 4})
            .model_dump(mode="json")  # type: ignore[union-attr]
        )
        # Re-drain within 2/3 TTL (10s) hits cache
        clock.advance(5.0)
        self.assertTrue(await ob1.drain("orders", use_lease=True))
        self.assertEqual(len(storage.lease_calls), 1)

        # Past 2/3 TTL -> refreshes lease
        clock.advance(6.0)
        storage.docs["orders"].append(
            (await storage.get_latest("orders", "s1"))
            .model_copy(update={"version": 5})
            .model_dump(mode="json")  # type: ignore[union-attr]
        )
        self.assertTrue(await ob1.drain("orders", use_lease=True))
        self.assertEqual(len(storage.lease_calls), 2)

        # Competing worker sees active lease -> skips cleanly (returns True, publishes nothing)
        storage.docs["orders"].append(
            (await storage.get_latest("orders", "s1"))
            .model_copy(update={"version": 6})
            .model_dump(mode="json")  # type: ignore[union-attr]
        )
        before_events = len(pub.events)
        self.assertTrue(await ob2.drain("orders", use_lease=True))
        self.assertEqual(len(pub.events), before_events)

        # After lease expiry (15s), ob2 takes over and drains v6
        clock.advance(16.0)
        self.assertTrue(await ob2.drain("orders", use_lease=True))
        self.assertEqual(len(pub.events), before_events + 1)

        # Lease acquisition exception evicts cache and propagates
        storage.docs["orders"].append(
            (await storage.get_latest("orders", "s1"))
            .model_copy(update={"version": 7})
            .model_dump(mode="json")  # type: ignore[union-attr]
        )
        storage.fail_lease_exc = RuntimeError("db down")
        with self.assertRaisesRegex(RuntimeError, "db down"):
            await ob1.drain("orders", use_lease=True)
        storage.fail_lease_exc = None
        self.assertTrue(await ob1.drain("orders", use_lease=True))

    async def test_notify_pending_only_overflow_and_wait_for_work(self) -> None:
        storage = _FaultyOutboxStorage()
        pub = _ControllablePublisher()
        await self._seed(storage, "orders", "s1", 1)
        await self._seed(storage, "orders", "s2", 1)
        notified = 0

        def _on_notify() -> None:
            nonlocal notified
            notified += 1

        ob = Outbox(storage, pub, on_notify=_on_notify)
        # No pending streams -> pending_only returns immediately without publishing
        self.assertTrue(await ob.drain("orders", pending_only=True))
        self.assertEqual(pub.events, [])

        # notify s1 -> pending_only drains only s1; empty intersection with stream_keys returns True
        ob.notify("orders", "s1")
        self.assertEqual(notified, 1)
        self.assertTrue(await ob.drain("orders", pending_only=True, stream_keys=["other"]))
        self.assertEqual(pub.events, [])

        ob.notify("orders", "s1")
        self.assertTrue(await ob.drain("orders", pending_only=True))
        self.assertEqual([e.entry.stream_key for e in pub.events], ["s1"])

        # Overflow collapses pending set to full-scan sentinel
        import dapr_ledger.outbox as outbox_mod

        orig_cap = outbox_mod._MAX_PENDING_STREAMS
        try:
            outbox_mod._MAX_PENDING_STREAMS = 1
            ob.notify("orders", "s1")
            ob.notify("orders", "s2")
            ob.notify("orders", "s3")
        finally:
            outbox_mod._MAX_PENDING_STREAMS = orig_cap
        self.assertTrue(await ob.drain("orders", pending_only=True))
        self.assertEqual(sorted(e.entry.stream_key for e in pub.events), ["s1", "s2"])

        # wait_for_work: timeout, wake+coalesce, stop during coalesce, allow_wake=False
        stop = asyncio.Event()
        self.assertEqual(await ob.wait_for_work(stop, 0.01, allow_wake=False), "timeout")
        ob.notify("orders", "s1")
        self.assertEqual(await ob.wait_for_work(stop, 1.0, allow_wake=True, coalesce=0.01), "wake")
        self.assertEqual(await ob.wait_for_work(stop, 0.01, allow_wake=True), "timeout")

        ob.notify("orders", "s1")
        stop_during_coalesce = asyncio.Event()

        async def _set_stop() -> None:
            await asyncio.sleep(0.01)
            stop_during_coalesce.set()

        t = asyncio.create_task(_set_stop())
        self.assertEqual(
            await ob.wait_for_work(stop_during_coalesce, 1.0, allow_wake=True, coalesce=0.5),
            "stop",
        )
        await t

        stop.set()
        self.assertEqual(await ob.wait_for_work(stop, 1.0, allow_wake=False), "stop")
        self.assertEqual(await ob.wait_for_work(stop, 1.0, allow_wake=True), "stop")


if __name__ == "__main__":
    unittest.main()
