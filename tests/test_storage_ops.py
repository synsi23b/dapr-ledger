from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402
from _fake_mongo import FakeAsyncDatabase  # noqa: E402

from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.dapr_state import DaprStateLedgerStorage  # noqa: E402
from dapr_ledger.ledger import Ledger  # noqa: E402
from dapr_ledger.models import StreamSnapshot, StreamSnapshotData  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402
from dapr_ledger.signing import NoopKeyResolver, NoopSigner  # noqa: E402
from dapr_ledger.storage_ops import check_producer_quiescence, list_outbox_status  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402


class _PgCursor:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _PgConn:
    def __init__(self, pool: _OpsPgPool) -> None:
        self._pool = pool

    async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _PgCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        lid = params[0]
        if "head_version" in sql_text:
            return _PgCursor(self._pool.heads.get(lid, []))
        if "published_through" in sql_text:
            return _PgCursor(self._pool.cursors.get(lid, []))
        if "MAX(version)" in sql_text:
            return _PgCursor(self._pool.snaps.get(lid, []))
        raise AssertionError(f"Unexpected SQL: {sql_text}")


class _PgConnCtx:
    def __init__(self, pool: _OpsPgPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _PgConn:
        return _PgConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _OpsPgPool:
    def __init__(self) -> None:
        self.heads: dict[str, list[tuple[Any, ...]]] = {}
        self.cursors: dict[str, list[tuple[Any, ...]]] = {}
        self.snaps: dict[str, list[tuple[Any, ...]]] = {}

    def connection(self) -> _PgConnCtx:
        return _PgConnCtx(self)


def _snap(ledger_id: str, stream_key: str, version: int) -> StreamSnapshot:
    return StreamSnapshot(
        snapshot=StreamSnapshotData(
            app_id="app1",
            ledger_id=ledger_id,
            ledger_module_version="0.8.0",
            stream_key=stream_key,
            version=version,
            entry_hash="h" * 64,
            created_at="2027-01-01T00:00:00Z",
        ),
        snapshot_hash="s" * 64,
        key_id="k1",
        algorithm="none",
        signature="",
    )


async def _append_entries(storage: Any, ledger_id: str, stream_key: str, count: int) -> None:
    ledger = Ledger(
        app_id="app1",
        ledger_id=ledger_id,
        stream_key="id",
        storage=storage,
        signer=NoopSigner(),
        key_resolver=NoopKeyResolver(),
        publisher=InMemoryEventPublisher(),
    )
    for i in range(count):
        await ledger.append({"id": stream_key, "seq": i}, actor="alice", notes="ok")


class TestStorageOps(unittest.IsolatedAsyncioTestCase):
    async def test_outbox_status_all_backends_and_extra_published(self) -> None:
        now = 1_000.0
        mem = InMemoryLedgerStorage(clock=lambda: now)
        mongo = MongoLedgerStorage(FakeAsyncDatabase(), clock=lambda: now)
        sidecar = FakeDaprSidecar("statestore")
        dapr = DaprStateLedgerStorage(
            store_name="statestore",
            http=DaprHttpClient(client=sidecar.client()),
            clock=lambda: now,
        )

        for name, storage in (("memory", mem), ("mongo", mongo), ("dapr", dapr)):
            with self.subTest(backend=name):
                self.assertEqual(await list_outbox_status(storage, "empty", now=now), [])
                await _append_entries(storage, "orders", "s1", 5)
                await _append_entries(storage, "orders", "s2", 2)
                await storage.mark_published("orders", "s1", [1, 3, 5])
                await storage.mark_published("orders", "s2", [1, 2])
                self.assertTrue(
                    await storage.try_acquire_stream_lease("orders", "s1", "w1", ttl_seconds=30.0)
                )
                self.assertTrue(
                    await storage.try_acquire_stream_lease("orders", "s2", "w2", ttl_seconds=5.0)
                )
                await storage.put_snapshot("orders", _snap("orders", "s1", 2))
                await storage.put_snapshot("orders", _snap("orders", "s1", 4))

                statuses = await list_outbox_status(storage, "orders", now=now + 10.0)
                self.assertEqual([s.stream_key for s in statuses], ["s1", "s2"])
                s1, s2 = statuses
                self.assertEqual(s1.head_version, 5)
                self.assertIsNotNone(s1.head_hash)
                self.assertEqual(s1.published_through, 1)
                self.assertEqual(s1.extra_published, (3, 5))
                self.assertEqual(s1.unpublished_count, 2)  # v2 and v4
                self.assertEqual(s1.lease_owner, "w1")
                self.assertTrue(s1.lease_active)
                self.assertEqual(s1.latest_snapshot_version, 4)

                self.assertEqual(s2.unpublished_count, 0)
                self.assertFalse(s2.lease_active)
                self.assertIsNone(s2.latest_snapshot_version)

        # PostgreSQL adapter status (including cursor-only and head-only streams).
        pool = _OpsPgPool()
        pool.heads["orders"] = [("s1", 5, "h5"), ("s_nocursor", 2, "h2")]
        pool.cursors["orders"] = [
            ("s1", 1, [3, 5], "w1", now + 20.0),
            ("s3", 0, [], None, None),
        ]
        pool.snaps["orders"] = [("s1", 4)]
        pg = PostgresLedgerStorage(pool=pool)
        pg_status = await list_outbox_status(pg, "orders", now=now)
        self.assertEqual([s.stream_key for s in pg_status], ["s1", "s3", "s_nocursor"])
        self.assertEqual(pg_status[0].unpublished_count, 2)
        self.assertTrue(pg_status[0].lease_active)
        self.assertEqual(pg_status[0].latest_snapshot_version, 4)
        self.assertEqual(pg_status[1].head_version, 0)
        self.assertFalse(pg_status[1].lease_active)
        self.assertEqual(pg_status[2].unpublished_count, 2)

        # Malformed Mongo snapshot entry is skipped gracefully.
        await mongo.database["orders__snapshots"].insert_one({"snapshot": {"stream_key": "bad"}})
        mongo_after = await list_outbox_status(mongo, "orders", now=now + 10.0)
        self.assertEqual([s.stream_key for s in mongo_after], ["s1", "s2"])

        # Unsupported storage.
        with self.assertRaises(TypeError):
            await list_outbox_status(object(), "orders")  # type: ignore[arg-type]

    async def test_check_producer_quiescence(self) -> None:
        now = 500.0
        mem = InMemoryLedgerStorage(clock=lambda: now)
        await _append_entries(mem, "orders", "s1", 2)

        with self.assertRaises(ValueError):
            await check_producer_quiescence(mem, ["orders"], probe_seconds=-1.0)
        with self.assertRaises(ValueError):
            await check_producer_quiescence(mem, ["orders"], probe_seconds=True)  # type: ignore[arg-type]

        # Quiescent when no active leases and no drift.
        q_ok = await check_producer_quiescence(mem, ["orders"], now=lambda: now)
        self.assertTrue(q_ok.quiescent)
        self.assertEqual(q_ok.active_leases, ())
        self.assertEqual(q_ok.drifted_streams, ())
        self.assertEqual(q_ok.head_snapshot, {"orders": {"s1": 2}})

        # Active lease marks not quiescent.
        await mem.try_acquire_stream_lease("orders", "s1", "worker-a", ttl_seconds=30.0)
        q_lease = await check_producer_quiescence(mem, ["orders"], now=lambda: now)
        self.assertFalse(q_lease.quiescent)
        self.assertEqual(q_lease.active_leases[0]["owner"], "worker-a")

        # Expired lease + head drift during probe window.
        now = 600.0
        calls = 0

        async def _fake_sleep(_delay: float) -> None:
            await _append_entries(mem, "orders", "s2", 1)

        orig_sleep = __import__("asyncio").sleep

        def _clock() -> float:
            nonlocal calls
            calls += 1
            return now

        from unittest.mock import patch

        with patch("dapr_ledger.storage_ops.asyncio.sleep", side_effect=_fake_sleep):
            q_drift = await check_producer_quiescence(
                mem, ["orders"], probe_seconds=0.01, now=_clock
            )
        self.assertIsNotNone(orig_sleep)
        self.assertFalse(q_drift.quiescent)
        self.assertEqual(q_drift.drifted_streams, ("orders:s2",))
        self.assertEqual(q_drift.head_snapshot, {"orders": {"s1": 2, "s2": 1}})


if __name__ == "__main__":
    unittest.main()
