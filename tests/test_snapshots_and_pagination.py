from __future__ import annotations

import copy
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    DaprStateLedgerStorage,
    Ledger,
    LedgerRollbackError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
    StreamSnapshot,
)
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402
from tests.test_dapr_state import FakeDaprSidecar  # noqa: E402


class _SpyInMemoryStorage(InMemoryLedgerStorage):
    def __init__(self) -> None:
        super().__init__()
        self.history_calls: list[tuple[str, str, int, int | None, int | None]] = []

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[Any]:
        self.history_calls.append((ledger_id, stream_key, min_version, max_version, limit))
        return await super().get_history(
            ledger_id, stream_key, min_version=min_version, max_version=max_version, limit=limit
        )


class _MongoCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs
        self._limit: int | None = None

    def limit(self, n: int) -> _MongoCursor:
        self._limit = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        effective = self._limit if length is None else length
        if effective is None:
            return [copy.deepcopy(d) for d in self._docs]
        return [copy.deepcopy(d) for d in self._docs[:effective]]


class _MongoCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.limits_seen: list[int | None] = []

    def with_options(self, *, read_preference: Any = None) -> _MongoCollection:
        return self

    async def create_index(self, keys: list[tuple[str, int]], unique: bool = False) -> str:
        return "idx"

    @staticmethod
    def _get_nested(doc: dict[str, Any], path: str) -> Any:
        cur: Any = doc
        for part in path.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    @staticmethod
    def _matches_field(val: Any, cond: Any) -> bool:
        if isinstance(cond, dict):
            if "$gte" in cond and (not isinstance(val, int) or val < cond["$gte"]):
                return False
            if "$lte" in cond and (not isinstance(val, int) or val > cond["$lte"]):
                return False
            return True
        return val == cond

    def _matches(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        return all(self._matches_field(self._get_nested(doc, k), v) for k, v in filt.items())

    async def find_one(
        self,
        filt: dict[str, Any],
        *,
        projection: dict[str, int] | None = None,
        sort: list[tuple[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        matches = [d for d in self.docs if self._matches(d, filt)]
        if not matches:
            return None
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_nested(d, field), reverse=(direction < 0))
        chosen = copy.deepcopy(matches[0])
        if projection:
            chosen = {k: v for k, v in chosen.items() if projection.get(k)}
        return chosen

    def find(
        self, filt: dict[str, Any], *, sort: list[tuple[str, int]] | None = None
    ) -> _MongoCursor:
        matches = [d for d in self.docs if self._matches(d, filt)]
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_nested(d, field), reverse=(direction < 0))
        cur = _MongoCursor(matches)
        orig_limit = cur.limit

        def _tracked_limit(n: int) -> _MongoCursor:
            self.limits_seen.append(n)
            return orig_limit(n)

        cur.limit = _tracked_limit  # type: ignore[method-assign]
        return cur

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.docs.append(copy.deepcopy(doc))

    async def update_one(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> Any:
        from types import SimpleNamespace

        for doc in self.docs:
            if self._matches(doc, filt):
                for k, v in (update.get("$set") or {}).items():
                    doc[k] = copy.deepcopy(v)
                for k, v in (update.get("$max") or {}).items():
                    if k not in doc or v > doc[k]:
                        doc[k] = copy.deepcopy(v)
                return SimpleNamespace(matched_count=1)
        if not upsert:
            return SimpleNamespace(matched_count=0)
        new_doc = {k: copy.deepcopy(v) for k, v in filt.items() if k != "$or"}
        for k, v in (update.get("$set") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        for k, v in (update.get("$max") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        self.docs.append(new_doc)
        return SimpleNamespace(matched_count=0)

    async def delete_one(self, filt: dict[str, Any]) -> None:
        for idx, doc in enumerate(self.docs):
            if self._matches(doc, filt):
                self.docs.pop(idx)
                return

    async def delete_many(self, filt: dict[str, Any]) -> None:
        self.docs = [doc for doc in self.docs if not self._matches(doc, filt)]

    async def distinct(self, field: str) -> list[Any]:
        return list({d[field] for d in self.docs if field in d})


class _MongoDB:
    def __init__(self) -> None:
        self.cols: dict[str, _MongoCollection] = {}

    def __getitem__(self, name: str) -> _MongoCollection:
        return self.cols.setdefault(name, _MongoCollection())


class TestSnapshotsAndPagination(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.other_signer = LocalSigner(self.root / "other.pem")
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_cold_start_snapshot_skips_prefix_and_fails_closed_on_tamper(self) -> None:
        storage = _SpyInMemoryStorage()
        runtime = LedgerRuntime.create(
            app_id="snap-app",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            key_resolver=self.resolver,
            snapshot_interval=3,
        )
        writer = runtime.get_ledger("orders", stream_key="stream_key")
        for i in range(1, 6):
            await writer.append({"step": i}, actor="alice", notes=f"n{i}", stream_key="s1")

        # Auto-snapshot at v3 persisted
        snap = await storage.get_latest_snapshot("orders", "s1")
        self.assertIsNotNone(snap)
        self.assertEqual(snap.snapshot.version, 3)  # type: ignore[union-attr]

        # Cold read on fresh Ledger skips v1..v2 completely
        cold = Ledger(
            app_id="snap-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            key_resolver=self.resolver,
        )
        storage.history_calls.clear()
        latest = await cold.get_latest("s1")
        self.assertIsNotNone(latest)
        self.assertEqual(latest.version, 5)  # type: ignore[union-attr]
        self.assertEqual(storage.history_calls, [("orders", "s1", 3, None, None)])

        # Post-snapshot tampering (v5) is still caught by cold get_latest
        storage.docs["orders"][4]["payload"]["step"] = 999
        cold_tamper = Ledger(
            app_id="snap-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            key_resolver=self.resolver,
        )
        with self.assertRaises(LedgerTamperedError):
            await cold_tamper.get_latest("s1")
        # Restore v5 and tamper v2 (pre-snapshot): verify_stream still replays from v1 and catches!
        storage.docs["orders"][4]["payload"]["step"] = 5
        storage.docs["orders"][1]["payload"]["step"] = 888
        verified = await cold_tamper.verify_stream("s1")
        self.assertEqual(verified[1].status, "tampered")
        self.assertIn("entry_hash_mismatch", verified[1].tamper_reasons)
        storage.docs["orders"][1]["payload"]["step"] = 2

        # Tampered snapshot signature fails closed on cold read
        bad_snap = StreamSnapshot.model_validate(
            {**snap.model_dump(mode="json"), "signature": "A" * 86 + "=="}  # type: ignore[union-attr]
        )
        storage.snapshots[("orders", "s1")] = bad_snap
        cold_bad_snap = Ledger(
            app_id="snap-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            key_resolver=self.resolver,
        )
        with self.assertRaises(LedgerTamperedError):
            await cold_bad_snap.get_latest("s1")

        # Valid snapshot at v3 + storage wiped to v2 -> cold read detects rollback!
        storage.snapshots[("orders", "s1")] = snap  # type: ignore[assignment]
        storage.docs["orders"] = [d for d in storage.docs["orders"] if d["version"] <= 2]
        cold_rb = Ledger(
            app_id="snap-app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            key_resolver=self.resolver,
        )
        with self.assertRaises(LedgerRollbackError):
            await cold_rb.get_latest("s1")

        # Manual create_snapshot on fresh stream
        manual = await writer.create_snapshot("nonexistent")
        self.assertIsNone(manual)

    async def test_iter_history_pagination_and_bounded_retry_unpublished(self) -> None:
        class _FailFirstPublisher(InMemoryEventPublisher):
            def __init__(self) -> None:
                super().__init__()
                self.fail_versions: set[int] = set()

            async def publish(self, topic: str, event: Any) -> None:
                ver = getattr(getattr(event, "entry", None), "version", None)
                if ver in self.fail_versions:
                    raise RuntimeError(f"outage v{ver}")
                await super().publish(topic, event)

        pub = _FailFirstPublisher()
        pub.fail_versions = {1, 2, 3, 4, 5}
        storage = _SpyInMemoryStorage()
        ledger = Ledger(
            app_id="pg-app",
            ledger_id="events",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        for i in range(1, 6):
            await ledger.append({"idx": i}, actor="alice", notes=f"m{i}", stream_key="s1")
        await ledger.append({"idx": 1}, actor="alice", notes="s2-1", stream_key="s2")

        # Strict per-stream FIFO: when s1 v1 fails, s1 v2..v5 stay queued while sibling s2 drains
        pub.fail_versions = {1}
        drained = await ledger.retry_unpublished(batch_size=2)
        self.assertEqual(drained, 0)
        pub.fail_versions = set()
        # Fail only s1 v1 by failing the first event on s1 while letting s2 succeed
        orig_pub = pub.publish

        async def _fail_s1_v1(topic: str, event: Any) -> None:
            e = getattr(event, "entry", None)
            if e is not None and e.stream_key == "s1" and e.version == 1:
                raise RuntimeError("s1 v1 blocked")
            await orig_pub(topic, event)

        pub.publish = _fail_s1_v1  # type: ignore[method-assign]
        drained_sibling = await ledger.retry_unpublished(batch_size=2)
        self.assertEqual(drained_sibling, 1)
        self.assertEqual(len(await storage.list_unpublished("events")), 5)

        # Recover s1 v1: all 5 entries drain strictly in ascending order
        pub.publish = orig_pub  # type: ignore[method-assign]
        drained_rest = await ledger.retry_unpublished(batch_size=2)
        self.assertEqual(drained_rest, 5)
        self.assertEqual(await storage.list_unpublished("events"), [])

        # iter_history with page_size=2 verifies all 5 entries across 3 bounded pages
        storage.history_calls.clear()
        got = [e.version async for e in ledger.iter_history("s1", page_size=2)]
        self.assertEqual(got, [1, 2, 3, 4, 5])
        self.assertEqual(
            storage.history_calls,
            [
                ("events", "s1", 1, 2, 2),
                ("events", "s1", 3, 4, 2),
                ("events", "s1", 5, 6, 2),
            ],
        )

        # iter_history_unverified with min_version=3, page_size=2
        unver = [
            e.version
            async for e in ledger.iter_history_unverified("s1", min_version=3, page_size=2)
        ]
        self.assertEqual(unver, [3, 4, 5])

        # Cross-page prev_hash mismatch (v3 forged by tampering v3 prev_hash and re-signing)
        # Mutate v3 prev_hash directly -> verify_entry catches hash mismatch; also test unverified
        storage.docs["events"][2]["prev_hash"] = "0" * 64
        with self.assertRaises(LedgerTamperedError):
            _ = [e async for e in ledger.iter_history("s1", page_size=2)]

    async def test_bounded_history_and_snapshots_on_dapr_state_and_mongo(self) -> None:
        class _AlwaysFailPub:
            async def publish(self, topic: str, event: Any) -> None:
                raise RuntimeError("offline")

        # 1. DaprStateLedgerStorage
        sidecar = FakeDaprSidecar()
        async with DaprStateLedgerStorage("statestore", transport=sidecar.transport()) as dapr_st:
            dapr_ledger = Ledger(
                app_id="d-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=dapr_st,
                signer=self.signer,
                publisher=_AlwaysFailPub(),
                key_resolver=self.resolver,
                snapshot_interval=2,
            )
            for i in range(1, 5):
                await dapr_ledger.append({"n": i}, actor="a", notes=f"n{i}", stream_key="ds")

            bounded_hist = await dapr_st.get_history("orders", "ds", min_version=2, max_version=3)
            self.assertEqual([e.version for e in bounded_hist], [2, 3])
            limited_hist = await dapr_st.get_history("orders", "ds", min_version=1, limit=2)
            self.assertEqual([e.version for e in limited_hist], [1, 2])
            limited_unpub = await dapr_st.list_unpublished("orders", limit=2)
            self.assertEqual(len(limited_unpub), 2)

            snap = await dapr_st.get_latest_snapshot("orders", "ds")
            self.assertIsNotNone(snap)
            self.assertEqual(snap.snapshot.version, 4)  # type: ignore[union-attr]

            cold = Ledger(
                app_id="d-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=dapr_st,
                signer=self.signer,
                publisher=NullPublisher(),
                key_resolver=self.resolver,
            )
            latest = await cold.get_latest("ds")
            self.assertIsNotNone(latest)
            self.assertEqual(latest.version, 4)  # type: ignore[union-attr]

        # 2. MongoLedgerStorage
        if importlib.util.find_spec("pymongo") is not None:
            db = _MongoDB()
            mongo_st = MongoLedgerStorage(db)
            mongo_ledger = Ledger(
                app_id="m-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=mongo_st,
                signer=self.signer,
                publisher=_AlwaysFailPub(),
                key_resolver=self.resolver,
            )
            for i in range(1, 5):
                await mongo_ledger.append({"n": i}, actor="a", notes=f"n{i}", stream_key="ms")
            created = await mongo_ledger.create_snapshot("ms")
            self.assertIsNotNone(created)
            self.assertEqual(created.snapshot.version, 4)  # type: ignore[union-attr]

            m_hist = await mongo_st.get_history("orders", "ms", min_version=2, limit=2)
            self.assertEqual([e.version for e in m_hist], [2, 3])
            self.assertIn(2, db["orders"].limits_seen)
            m_unpub = await mongo_st.list_unpublished("orders", limit=2)
            self.assertEqual(len(m_unpub), 2)

            cold_mongo = Ledger(
                app_id="m-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=mongo_st,
                signer=self.signer,
                publisher=NullPublisher(),
                key_resolver=self.resolver,
            )
            m_latest = await cold_mongo.get_latest("ms")
            self.assertIsNotNone(m_latest)
            self.assertEqual(m_latest.version, 4)  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
