from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402
from _fake_mongo import FakeAsyncDatabase  # noqa: E402

from dapr_ledger.dapr_state import DaprStateLedgerStorage  # noqa: E402
from dapr_ledger.errors import ConcurrentWriteError  # noqa: E402
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402
from dapr_ledger.signing import LocalSigner  # noqa: E402
from dapr_ledger.storage import LedgerStorage, inspect_stored_entry  # noqa: E402
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402
from dapr_ledger.verification import sign_stream_snapshot  # noqa: E402

_HAS_PYMONGO = importlib.util.find_spec("pymongo") is not None
_HAS_PSYCOPG = importlib.util.find_spec("psycopg") is not None


class _MutableClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class _LedgerStorageContractMixin:
    storage: LedgerStorage
    clock: _MutableClock
    signer: LocalSigner

    async def _make_entry(
        self,
        ledger_id: str,
        stream_key: str,
        version: int,
        *,
        prev_hash: str | None = None,
        allow_chain_reset: bool = False,
    ) -> StoredLedgerEntry:
        eh = f"{stream_key}-v{version}-hash".ljust(64, "0")[:64]
        return StoredLedgerEntry(
            app_id="app1",
            ledger_id=ledger_id,
            ledger_module_version="0.4.1",
            stream_key=stream_key,
            version=version,
            schema_version=0,
            allow_chain_reset=allow_chain_reset,
            actor="alice",
            notes=f"entry {version}",
            timestamp="2026-01-01T00:00:00Z",
            prev_hash=prev_hash,
            payload={"n": version},
            entry_hash=eh,
            key_id=self.signer.key_id,
            algorithm=self.signer.algorithm,
            signature="AAAA",
        )

    async def test_append_history_and_stream_keys(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_indexes("orders")
        tc.assertEqual(await st.list_stream_keys("orders"), [])
        tc.assertIsNone(await st.get_latest("orders", "s1"))
        tc.assertEqual(await st.get_history("orders", "s1"), [])

        e1 = await self._make_entry("orders", "s1", 1)
        e2 = await self._make_entry("orders", "s1", 2, prev_hash=e1.entry_hash)
        e3 = await self._make_entry("orders", "s1", 3, prev_hash=None, allow_chain_reset=True)
        await st.append_entry("orders", e1)
        await st.append_entry("orders", e2)
        with tc.assertRaises(ConcurrentWriteError):
            await st.append_entry("orders", e2)
        await st.append_entry("orders", e3)

        latest = await st.get_latest("orders", "s1")
        tc.assertIsNotNone(latest)
        tc.assertEqual(inspect_stored_entry(latest).version, 3)

        hist = await st.get_history("orders", "s1", min_version=2, max_version=3, limit=1)
        tc.assertEqual([inspect_stored_entry(d).version for d in hist], [2])
        tc.assertEqual(await st.get_history("orders", "s1", min_version=3, max_version=2), [])
        for bad_limit in (0, -1, True):
            with tc.assertRaises(ValueError):
                await st.get_history("orders", "s1", limit=bad_limit)

        tail = await st.read_tail_for_append("orders", "s1", min_version=2, limit=10)
        tc.assertEqual([inspect_stored_entry(d).version for d in tail.entries], [2, 3])
        tc.assertFalse(tail.has_more)
        capped = await st.read_tail_for_append("orders", "s1", min_version=1, limit=2)
        tc.assertEqual([inspect_stored_entry(d).version for d in capped.entries], [1, 2])
        tc.assertTrue(capped.has_more)
        after_head = await st.read_tail_for_append("orders", "s1", min_version=4)
        tc.assertEqual(after_head.entries, [])
        tc.assertFalse(after_head.has_more)
        missing = await st.read_tail_for_append("orders", "missing", min_version=1)
        tc.assertEqual(missing.entries, [])
        tc.assertFalse(missing.has_more)

        tc.assertEqual(await st.list_stream_keys("orders"), ["s1"])

    async def test_unpublished_round_robin_batches_and_mark_published(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_indexes("orders")
        for sk in ("a", "b"):
            e1 = await self._make_entry("orders", sk, 1)
            e2 = await self._make_entry("orders", sk, 2, prev_hash=e1.entry_hash)
            e3 = await self._make_entry("orders", sk, 3, prev_hash=e2.entry_hash)
            await st.append_entry("orders", e1)
            await st.append_entry("orders", e2)
            await st.append_entry("orders", e3)

        # Out-of-order mark_published folds extra cleanly and empty is a no-op
        await st.mark_published("orders", "a", [])
        await st.mark_published("orders", "a", [2])
        unpub_a = await st.list_unpublished("orders", stream_keys=["a"])
        tc.assertEqual([inspect_stored_entry(d).version for d in unpub_a], [1, 3])
        await st.mark_published("orders", "a", [1])
        await st.mark_published("orders", "a", [1, 2])
        unpub_a2 = await st.list_unpublished("orders", stream_keys=["a"])
        tc.assertEqual([inspect_stored_entry(d).version for d in unpub_a2], [3])

        # Round-robin limit=2 across remaining streams a([3]), b([1,2,3])
        rr = await st.list_unpublished("orders", limit=2)
        tc.assertEqual(
            [(inspect_stored_entry(d).stream_key, inspect_stored_entry(d).version) for d in rr],
            [("a", 3), ("b", 1)],
        )

        # iter_unpublished_batches observes live exclude_streams mutation
        excluded: set[str] = set()
        seen: list[tuple[str | None, int | None]] = []
        async for batch in st.iter_unpublished_batches(
            "orders", limit=2, stream_keys=None, exclude_streams=excluded
        ):
            for doc in batch:
                meta = inspect_stored_entry(doc)
                seen.append((meta.stream_key, meta.version))
            excluded.add("b")
        tc.assertIn(("a", 3), seen)

    async def test_stream_lease_and_snapshots(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_indexes("orders")
        tc.assertTrue(await st.try_acquire_stream_lease("orders", "s1", "w1", ttl_seconds=10.0))
        tc.assertTrue(await st.try_acquire_stream_lease("orders", "s1", "w1", ttl_seconds=10.0))
        tc.assertFalse(await st.try_acquire_stream_lease("orders", "s1", "w2", ttl_seconds=10.0))
        self.clock.now += 11.0
        tc.assertTrue(await st.try_acquire_stream_lease("orders", "s1", "w2", ttl_seconds=10.0))
        with tc.assertRaises(ValueError):
            await st.try_acquire_stream_lease("orders", "s1", "   ", ttl_seconds=5.0)
        with tc.assertRaises(ValueError):
            await st.try_acquire_stream_lease("orders", "s1", "w1", ttl_seconds=True)

        tc.assertIsNone(await st.get_latest_snapshot("orders", "s1"))
        snap1 = await sign_stream_snapshot(
            self.signer,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            version=1,
            entry_hash="a" * 64,
        )
        snap2 = await sign_stream_snapshot(
            self.signer,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            version=2,
            entry_hash="b" * 64,
        )
        await st.put_snapshot("orders", snap1)
        await st.put_snapshot("orders", snap2)
        await st.put_snapshot("orders", snap1)
        got = await st.get_latest_snapshot("orders", "s1")
        tc.assertIsInstance(got, StreamSnapshot)
        tc.assertEqual(got.snapshot.version, 2)
        with tc.assertRaises(ValueError):
            await st.put_snapshot("other", snap1)

    async def test_list_stream_heads(self) -> None:
        tc: Any = self
        st = self.storage
        await st.ensure_indexes("orders")
        tc.assertEqual(await st.list_stream_heads("orders"), {})

        z1 = await self._make_entry("orders", "z-stream", 1)
        a1 = await self._make_entry("orders", "a-stream", 1)
        a2 = await self._make_entry("orders", "a-stream", 2, prev_hash=a1.entry_hash)
        m1 = await self._make_entry("orders", "m-stream", 1)
        await st.append_entry("orders", z1)
        await st.append_entry("orders", a1)
        await st.append_entry("orders", a2)
        await st.append_entry("orders", m1)

        heads = await st.list_stream_heads("orders")
        tc.assertEqual(list(heads), ["a-stream", "m-stream", "z-stream"])
        tc.assertEqual(inspect_stored_entry(heads["a-stream"]).version, 2)
        tc.assertEqual(inspect_stored_entry(heads["m-stream"]).version, 1)
        tc.assertEqual(inspect_stored_entry(heads["z-stream"]).version, 1)

        m2 = await self._make_entry("orders", "m-stream", 2, prev_hash=None, allow_chain_reset=True)
        await st.append_entry("orders", m2)
        updated = await st.list_stream_heads("orders")
        tc.assertEqual(list(updated), ["a-stream", "m-stream", "z-stream"])
        tc.assertEqual(inspect_stored_entry(updated["m-stream"]).version, 2)
        tc.assertEqual(inspect_stored_entry(updated["m-stream"]).entry_hash, m2.entry_hash)


class TestInMemoryLedgerStorageContract(
    _LedgerStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.clock = _MutableClock()
        self.storage = InMemoryLedgerStorage(clock=self.clock)

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()


class TestDaprStateLedgerStorageContract(
    _LedgerStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.clock = _MutableClock()
        self._sidecar = FakeDaprSidecar()
        self.storage = DaprStateLedgerStorage(
            "statestore", transport=self._sidecar.transport(), clock=self.clock
        )

    async def asyncTearDown(self) -> None:
        await self.storage.close()
        self._tmp.cleanup()


@unittest.skipUnless(_HAS_PYMONGO, "pymongo extra not installed")
class TestMongoLedgerStorageContract(_LedgerStorageContractMixin, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.clock = _MutableClock()
        self._db = FakeAsyncDatabase()
        self.storage = MongoLedgerStorage(self._db, clock=self.clock)

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()


@unittest.skipUnless(_HAS_PSYCOPG, "psycopg extra not installed")
class TestPostgresLedgerStorageContract(
    _LedgerStorageContractMixin, unittest.IsolatedAsyncioTestCase
):
    async def asyncSetUp(self) -> None:
        from test_postgres import _FakePool

        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.clock = _MutableClock()
        self._pool = _FakePool()
        self.storage = PostgresLedgerStorage(pool=self._pool, clock=self.clock)

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
