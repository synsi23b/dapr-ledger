from __future__ import annotations

import asyncio
import base64
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx2
from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
    Ledger,
    LedgerNotConfiguredError,
    LedgerRollbackError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger._internal import KeyedAsyncLock  # noqa: E402
from dapr_ledger.errors import KeyResolutionTransientError, StorageUnavailableError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    MAX_NOTES_LENGTH,
    LedgerEntryAppendedEvent,
    StoredLedgerEntry,
)
from dapr_ledger.storage import (  # noqa: E402
    AppendTail,
    LedgerStorage,
    deserialize_stream_snapshot,
)
from dapr_ledger.stream_verifier import StreamVerifier  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import canonical_entry_digest  # noqa: E402


class _TamperableInMemoryLedgerStorage(InMemoryLedgerStorage):
    """Test-only subclass to simulate out-of-band storage corruption."""

    def tamper(self, ledger_id: str, index: int, **updates: object) -> None:
        self.docs[ledger_id][index].update(updates)


class SampleConfig(BaseModel):
    key: str = "rate-limits"
    enabled: bool = True
    rate_limit_rps: float = 100.0


class _FailingPublisher(InMemoryEventPublisher):
    def __init__(self) -> None:
        super().__init__()
        self.fail_next: Exception | None = None

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        if self.fail_next is not None:
            err = self.fail_next
            self.fail_next = None
            raise err
        await super().publish(topic, event)


class TestLoggingStyleLedger(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_requires_configure_before_get_ledger(self) -> None:
        dapr_ledger.reset()
        with self.assertRaises(LedgerNotConfiguredError):
            dapr_ledger.get_ledger("app_config_ledger", stream_key="key")

    async def test_typed_and_untyped_ledgers_and_safe_vs_unverified_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = _TamperableInMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            dapr_ledger.configure(
                app_id="config-ledger",
                storage=storage,
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            cfg_ledger = dapr_ledger.get_ledger(
                "app_config_ledger", schema=SampleConfig, stream_key="key"
            )
            audit_ledger = dapr_ledger.get_ledger("audit_events", stream_key="user_id")

            v1 = await cfg_ledger.append(
                SampleConfig(key="rate-limits", rate_limit_rps=100.0),
                actor="alice@example.com",
                notes="init",
            )
            v2 = await cfg_ledger.append(
                SampleConfig(key="rate-limits", rate_limit_rps=250.0),
                actor="bob@example.com",
                notes="raise limit",
            )
            self.assertEqual((v1.version, v2.version), (1, 2))
            self.assertTrue(await cfg_ledger.flush())
            self.assertEqual(await storage.list_unpublished("app_config_ledger"), [])
            self.assertEqual(len(pub.events), 2)
            self.assertEqual(pub.records[1][0], "ledger-entries")
            self.assertEqual(pub.records[1][1].entry.ledger_module_version, dapr_ledger.__version__)

            # Untyped dict ledger extracts stream_key from payload automatically
            a1 = await audit_ledger.append(
                {"user_id": "user-1", "action": "login", "ip": "10.0.0.1"},
                actor="auth-service",
                notes="user login",
            )
            self.assertEqual((a1.stream_key, a1.payload["action"]), ("user-1", "login"))

            # Safe read verifies full chain and returns latest
            latest = await cfg_ledger.get_latest("rate-limits")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            self.assertEqual(latest.payload.rate_limit_rps, 250.0)
            self.assertEqual(len(await cfg_ledger.get_history("rate-limits")), 2)

            # Tampering at v1 is caught by full replay and cold get_latest()
            storage.tamper("app_config_ledger", 0, notes="TAMPERED")

            with self.assertRaises(LedgerTamperedError) as ctx:
                await cfg_ledger.get_history("rate-limits")
            self.assertIn("v1:entry_hash_mismatch", ctx.exception.reasons)

            cold_ledger = LedgerRuntime.create(
                app_id="config-ledger",
                storage=storage,
                signer=signer,
                publisher=pub,
            ).get_ledger("app_config_ledger", schema=SampleConfig, stream_key="key")
            with self.assertRaises(LedgerTamperedError) as cold_ctx:
                await cold_ledger.get_latest("rate-limits")
            self.assertIn("v1:entry_hash_mismatch", cold_ctx.exception.reasons)

            # Corrupt field type at v1 falls back to dict and still surfaces LedgerTamperedError
            storage.tamper("app_config_ledger", 0, payload="not-a-dict")
            with self.assertRaises(LedgerTamperedError) as ctx2:
                await cfg_ledger.get_history("rate-limits")
            self.assertIn("v1:schema_violation", ctx2.exception.reasons)

            # Corrupting head v2 is immediately caught on warm get_latest()
            storage.tamper("app_config_ledger", 1, notes="TAMPERED_V2")
            with self.assertRaises(LedgerTamperedError) as ctx3:
                await cfg_ledger.get_latest("rate-limits")
            self.assertIn("v2:entry_hash_mismatch", ctx3.exception.reasons)

            # Stale StoredLedgerEntry append raises ConcurrentWriteError
            latest_stored = await storage.get_latest("app_config_ledger", "rate-limits")
            assert isinstance(latest_stored, StoredLedgerEntry)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("app_config_ledger", latest_stored)

            # Unverified reads still return raw stored records without chain replay
            fast = await cfg_ledger.get_latest_unverified("rate-limits")
            assert fast is not None
            self.assertEqual(fast.version, 2)
            self.assertEqual(len(await cfg_ledger.get_history_unverified("rate-limits")), 2)

    async def test_retry_unpublished_after_publish_outage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = _TamperableInMemoryLedgerStorage()
            pub = _FailingPublisher()
            dapr_ledger.configure(
                app_id="orders",
                storage=storage,
                signer=signer,
                publisher=pub,
            )
            ledger = dapr_ledger.get_ledger("order_events", stream_key="order_id")

            pub.fail_next = RuntimeError("dapr unavailable")
            entry = await ledger.append(
                {"order_id": "ord-1", "status": "paid"}, actor="checkout", notes="paid"
            )
            self.assertEqual(entry.version, 1)
            self.assertEqual(len(await storage.list_unpublished("order_events")), 1)
            self.assertFalse(await ledger.flush())
            self.assertEqual(len(await storage.list_unpublished("order_events")), 1)

            self.assertTrue(await ledger.flush())
            self.assertEqual(await storage.list_unpublished("order_events"), [])
            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 1)

    async def test_ledger_reads_support_key_rotation_and_surface_transient_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "k1.pub.pem"
            p2 = Path(tmp) / "k2.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=p1)
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=p2)
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            dapr_ledger.configure(app_id="orders", storage=storage, signer=s1, publisher=pub)
            await dapr_ledger.get_ledger("orders_ledger", stream_key="order_id").append(
                {"order_id": "ord-1", "total": 10}, actor="svc", notes="v1"
            )

            # Rotate active signing key without key_resolver -> append & read fail closed on v1
            dapr_ledger.configure(app_id="orders", storage=storage, signer=s2, publisher=pub)
            with self.assertRaises(LedgerTamperedError) as append_ctx:
                await dapr_ledger.get_ledger("orders_ledger", stream_key="order_id").append(
                    {"order_id": "ord-1", "total": 20}, actor="svc", notes="v2"
                )
            self.assertIn("v1:unknown_signing_key", append_ctx.exception.reasons)
            with self.assertRaises(LedgerTamperedError) as ctx:
                await dapr_ledger.get_ledger("orders_ledger").get_latest("ord-1")
            self.assertIn("v1:unknown_signing_key", ctx.exception.reasons)

            # Configure with KeyResolver holding both keys -> append and Chain Verification succeed
            resolver = LocalPemKeyResolver(keys_by_id={s1.key_id: p1, s2.key_id: p2})
            dapr_ledger.configure(
                app_id="orders",
                storage=storage,
                signer=s2,
                publisher=pub,
                key_resolver=resolver,
            )
            ledger = dapr_ledger.get_ledger("orders_ledger", stream_key="order_id")
            await ledger.append({"order_id": "ord-1", "total": 20}, actor="svc", notes="v2")
            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            self.assertEqual(len(await ledger.get_history("ord-1")), 2)

            # Transient key backend outage propagates KeyResolutionTransientError
            class _OutageResolver:
                async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
                    raise KeyResolutionTransientError("kv unreachable")

            dapr_ledger.configure(
                app_id="orders",
                storage=storage,
                signer=s2,
                publisher=pub,
                key_resolver=_OutageResolver(),
            )
            with self.assertRaises(KeyResolutionTransientError):
                await dapr_ledger.get_ledger("orders_ledger", stream_key="order_id").get_latest(
                    "ord-1"
                )

    async def test_isolated_ledger_runtime_and_ownership_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s_a = LocalSigner(Path(tmp) / "a.pem")
            s_b = LocalSigner(Path(tmp) / "b.pem")

            class _TrackedStorage(InMemoryLedgerStorage):
                def __init__(self) -> None:
                    super().__init__()
                    self.closed = False

                async def close(self) -> None:
                    self.closed = True

            class _TrackedPublisher(InMemoryEventPublisher):
                def __init__(self) -> None:
                    super().__init__()
                    self.closed = False

                async def close(self) -> None:
                    self.closed = True

            st_a = _TrackedStorage()
            pub_a = _TrackedPublisher()
            st_b = InMemoryLedgerStorage()
            pub_b = _TrackedPublisher()

            async with LedgerRuntime.create(
                app_id="svc-a", storage=st_a, signer=s_a, publisher=pub_a
            ) as rt_a:
                rt_b = LedgerRuntime.create(
                    app_id="svc-b", storage=st_b, signer=s_b, publisher=pub_b
                )
                l_a = rt_a.get_ledger("cfg", schema=SampleConfig, stream_key="key")
                l_b = rt_b.get_ledger("cfg", stream_key="stream_key")

                e_a = await l_a.append(
                    SampleConfig(key="k1", rate_limit_rps=50.0), actor="alice", notes="a"
                )
                e_b = await l_b.append({"stream_key": "k1", "other": True}, actor="bob", notes="b")
                self.assertEqual(e_a.app_id, "svc-a")
                self.assertEqual(e_b.app_id, "svc-b")
                await rt_b.close()

            # Caller-injected storage and publisher are NOT closed by runtime.close()
            self.assertFalse(st_a.closed)
            self.assertFalse(pub_a.closed)
            self.assertFalse(pub_b.closed)
            with self.assertRaises(LedgerNotConfiguredError):
                rt_a.get_ledger("cfg")

    async def test_stream_key_registration_extraction_validation_and_override(self) -> None:
        class WorkType(BaseModel):
            type: str
            label: str
            color: str

        class VerifiedDay(BaseModel):
            user: str
            entries: list[tuple[str, int, int, int]]

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            dapr_ledger.configure(
                app_id="time-tracker", storage=storage, signer=signer, publisher=pub
            )

            # First registration requires stream_key
            with self.assertRaises(ValueError):
                dapr_ledger.get_ledger("work_types", schema=WorkType)

            # Schema mismatch (missing stream_key field) rejected on get_ledger & Ledger
            with self.assertRaises(ValueError):
                dapr_ledger.get_ledger("work_types", schema=WorkType, stream_key="missing")
            with self.assertRaises(ValueError):
                Ledger(
                    app_id="time-tracker",
                    ledger_id="work_types",
                    stream_key="missing",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                    schema=WorkType,
                )

            # Valid typed registrations and reuse without repeating stream_key
            work_types = dapr_ledger.get_ledger("work_types", schema=WorkType, stream_key="type")
            verified_days = dapr_ledger.get_ledger(
                "verified_days", schema=VerifiedDay, stream_key="user"
            )
            self.assertIs(dapr_ledger.get_ledger("work_types"), work_types)
            self.assertIs(dapr_ledger.get_ledger("work_types", stream_key="type"), work_types)
            self.assertEqual(work_types.stream_key, "type")

            # Conflicting stream_key on subsequent lookup fails
            with self.assertRaises(ValueError):
                dapr_ledger.get_ledger("work_types", stream_key="label")

            # Reject attaching schema later when existing stream_key is not a schema field
            _ = dapr_ledger.get_ledger("untyped_then_bad_schema", stream_key="nonexistent_field")
            with self.assertRaises(ValueError):
                dapr_ledger.get_ledger("untyped_then_bad_schema", schema=WorkType)

            # Pydantic model append omits stream_key argument
            dev = WorkType(type="dev", label="Development", color="#3b82f6")
            wt_entry = await work_types.append(dev, actor="admin@example.com", notes="add dev")
            self.assertEqual((wt_entry.stream_key, wt_entry.version), ("dev", 1))

            dev_entry = await work_types.get_latest("dev")
            assert dev_entry is not None
            day = VerifiedDay(
                user="alice",
                entries=[
                    (dev_entry.stream_key, dev_entry.version, 8, 12),
                    (dev_entry.stream_key, dev_entry.version, 13, 17),
                ],
            )
            day_entry = await verified_days.append(day, actor="alice@example.com", notes="monday")
            self.assertEqual((day_entry.stream_key, day_entry.version), ("alice", 1))

            # Old 2-positional-arg call raises TypeError
            with self.assertRaises(TypeError):
                await work_types.append("dev", dev, actor="admin@example.com", notes="old")  # type: ignore[misc]

            # Untyped dict missing configured stream_key or invalid value raises ValueError
            events = dapr_ledger.get_ledger("raw_events", stream_key="event_stream")
            with self.assertRaises(ValueError):
                await events.append({"other": 1}, actor="a", notes="missing")
            with self.assertRaises(ValueError):
                await events.append({"event_stream": "bad/key"}, actor="a", notes="bad")

            # Optional keyword override works cleanly
            overridden = await events.append(
                {"other": 1}, actor="a", notes="override", stream_key="custom-stream"
            )
            self.assertEqual(overridden.stream_key, "custom-stream")


class TestLedgerEdgeCasesAndFallbacks(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "key.pem")
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_constructor_payload_validation_and_snapshot_failure(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        with self.assertRaisesRegex(ValueError, "snapshot_interval"):
            Ledger(
                app_id="app",
                ledger_id="cfg",
                stream_key="key",
                storage=storage,
                signer=self.signer,
                publisher=pub,
                snapshot_interval=0,
            )
        for bad_field in ("   ", 123):
            with self.assertRaisesRegex(ValueError, "stream_key field name"):
                Ledger(
                    app_id="app",
                    ledger_id="cfg",
                    stream_key=bad_field,  # type: ignore[arg-type]
                    storage=storage,
                    signer=self.signer,
                    publisher=pub,
                )

        untyped = Ledger(
            app_id="app",
            ledger_id="cfg",
            stream_key="key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            snapshot_interval=1,
        )
        await untyped.ensure_indexes()

        with self.assertRaisesRegex(ValueError, "actor must be a string"):
            await untyped.append(
                {"key": "s1"},
                actor=123,  # type: ignore[arg-type]
                notes="ok",
            )
        with self.assertRaisesRegex(TypeError, "Untyped ledger payload"):
            await untyped.append(
                ["not", "a", "dict"],  # type: ignore[arg-type]
                actor="alice",
                notes="ok",
            )

        # Untyped ledger accepts a BaseModel instance
        e1 = await untyped.append(SampleConfig(key="s1"), actor="alice", notes="model payload")
        self.assertEqual(e1.version, 1)

        # Snapshot write error is logged as a warning and does not fail append
        class _FailingSnapshotStorage(_TamperableInMemoryLedgerStorage):
            async def put_snapshot(self, ledger_id: str, snapshot: object) -> None:
                raise RuntimeError("snapshot disk full")

        snap_fail_store = _FailingSnapshotStorage()
        snap_ledger = Ledger(
            app_id="app",
            ledger_id="snap-fail",
            stream_key="key",
            storage=snap_fail_store,
            signer=self.signer,
            publisher=pub,
            snapshot_interval=1,
        )
        with self.assertLogs("dapr_ledger.ledger", level="WARNING"):
            e_snap = await snap_ledger.append({"key": "s1"}, actor="alice", notes="v1")
        self.assertEqual(e_snap.version, 1)

    async def test_iter_history_wrappers_validation_and_error_paths(self) -> None:
        base = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        writer = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=base,
            signer=self.signer,
            publisher=pub,
        )
        for i in range(1, 5):
            await writer.append({"n": i}, actor="alice", notes=f"v{i}", stream_key="s1")

        # Parameter validation
        with self.assertRaisesRegex(ValueError, "min_version"):
            async for _ in writer.iter_history("s1", min_version=0):
                pass
        with self.assertRaisesRegex(ValueError, "page_size"):
            async for _ in writer.iter_history("s1", page_size=0):
                pass
        with self.assertRaisesRegex(ValueError, "min_version"):
            async for _ in writer.iter_history_unverified("s1", min_version=0):
                pass
        with self.assertRaisesRegex(ValueError, "page_size"):
            async for _ in writer.iter_history_unverified("s1", page_size=0):
                pass

        rdr = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=base,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        got = [e.version async for e in rdr.iter_history("s1", min_version=2, page_size=2)]
        self.assertEqual(got, [2, 3, 4])
        # Empty stream exercises _guard_head when seen_any is False
        empty_got = [e async for e in rdr.iter_history("missing")]
        self.assertEqual(empty_got, [])

        # min_version > known[0] path, plus rollback & fork on tail_anchor
        latest = await writer.get_latest("s1")
        assert latest is not None and latest.version == 4
        tail = [e.version async for e in writer.iter_history("s1", min_version=5)]
        self.assertEqual(tail, [])

        # Missing prev_hash on signed v2 when min_version > 1 -> LedgerTamperedError
        tamper_store = _TamperableInMemoryLedgerStorage()
        tamper_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=tamper_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await tamper_ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        v2_entry = await tamper_ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s1")
        forged_digest = canonical_entry_digest(
            {
                "app_id": "app",
                "ledger_id": "orders",
                "ledger_module_version": v2_entry.ledger_module_version,
                "stream_key": "s1",
                "version": 2,
                "actor": "a",
                "notes": "v2",
                "timestamp": v2_entry.timestamp,
                "prev_hash": None,
                "payload": {"n": 2},
            }
        )
        forged_sig = base64.b64encode(await self.signer.sign(forged_digest)).decode("ascii")
        tamper_store.tamper(
            "orders",
            1,
            prev_hash=None,
            entry_hash=forged_digest.hex(),
            signature=forged_sig,
        )
        with self.assertRaisesRegex(LedgerTamperedError, "prev_hash_mismatch"):
            async for _ in tamper_ledger.iter_history("s1", min_version=2):
                pass

        # Corrupted head on get_latest when len(page_docs) < page_size -> LedgerTamperedError
        class _CorruptLatestStorage(InMemoryLedgerStorage):
            async def get_latest(self, ledger_id: str, stream_key: str):
                return {"version": "not-an-int", "entry_hash": "x"}

        corrupt_latest = _CorruptLatestStorage()
        corrupt_latest.docs["orders"] = [dict(d) for d in base.docs["orders"]]
        corrupt_latest_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=corrupt_latest,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        with self.assertRaisesRegex(LedgerTamperedError, "corrupted_head"):
            async for _ in corrupt_latest_ledger.iter_history("s1", page_size=10):
                pass

        # iter_history_unverified yields raw dict fallback for corrupted documents
        bad_unver_store = _TamperableInMemoryLedgerStorage()
        bad_unver_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=bad_unver_store,
            signer=self.signer,
            publisher=pub,
        )
        await bad_unver_ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        bad_unver_store.docs["orders"].append({"stream_key": "s1", "version": 2, "corrupt": True})
        items = [x async for x in bad_unver_ledger.iter_history_unverified("s1", page_size=5)]
        self.assertEqual(len(items), 2)
        self.assertIsInstance(items[1], dict)
        self.assertTrue(items[1]["corrupt"])  # type: ignore[index]

    async def test_verify_append_base_and_fetch_from_known_paths(self) -> None:
        base = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        writer_a = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=base,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        writer_b = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=base,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        # writer_a sees v1; writer_b advances to v2; writer_a catches up on append (v3)
        await writer_a.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        await writer_b.append({"n": 2}, actor="b", notes="v2", stream_key="s1")
        v3 = await writer_a.append({"n": 3}, actor="a", notes="v3", stream_key="s1")
        self.assertEqual(v3.version, 3)

        # Fork at known_ver when latest matches known_ver with altered hash
        base.tamper("orders", 2, entry_hash="f" * 64)
        with self.assertRaisesRegex(LedgerRollbackError, "fork:known_v3_hash_changed"):
            await writer_a.append({"n": 4}, actor="a", notes="v4", stream_key="s1")

        # Overflow continuation when peer advances past _APPEND_TAIL_LIMIT
        ov_store = _TamperableInMemoryLedgerStorage()
        ov_a = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=ov_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        ov_b = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=ov_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await ov_a.append({"n": 1}, actor="a", notes="v1", stream_key="ov")
        for n in range(2, 6):
            await ov_b.append({"n": n}, actor="b", notes=f"v{n}", stream_key="ov")
        with patch("dapr_ledger.stream_verifier._APPEND_TAIL_LIMIT", 3):
            ov6 = await ov_a.append({"n": 6}, actor="a", notes="v6", stream_key="ov")
        self.assertEqual(ov6.version, 6)

        # Overflow with corrupted last entry falls back to full tail read from known[0]
        corrupt_tail_docs = [dict(d) for d in ov_store.docs["orders"][-3:]]
        corrupt_tail_docs[-1]["version"] = "bad"
        with (
            patch("dapr_ledger.stream_verifier._APPEND_TAIL_LIMIT", 3),
            patch.object(
                ov_store,
                "read_tail_for_append",
                return_value=AppendTail(corrupt_tail_docs, has_more=True),
            ),
            patch.object(
                ov_store,
                "get_history",
                return_value=corrupt_tail_docs,
            ),
            self.assertRaises(LedgerTamperedError),
        ):
            await ov_a.append({"n": 7}, actor="a", notes="v7", stream_key="ov")

        # require_empty=True with warm known_heads raises ValueError if present, rollback if wiped
        with self.assertRaisesRegex(ValueError, "already exists"):
            await ov_a.append({"n": 7}, actor="a", notes="dup", stream_key="ov", require_empty=True)
        ov_store.docs["orders"].clear()
        with self.assertRaisesRegex(LedgerRollbackError, "rollback:known_v6_got_empty"):
            await ov_a.append(
                {"n": 1}, actor="a", notes="wiped", stream_key="ov", require_empty=True
            )

        # Warm single-doc chain reset at v > known_ver
        rst_store = _TamperableInMemoryLedgerStorage()
        rst_a = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rst_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        rst_b = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rst_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await rst_a.append({"n": 1}, actor="a", notes="v1", stream_key="rs")
        rst_store.tamper("orders", 0, entry_hash="0" * 64)
        await rst_b.append({"n": 2}, actor="b", notes="reset-v2", stream_key="rs")
        reset_only = [rst_store.docs["orders"][-1]]
        with patch.object(rst_store, "read_tail_for_append", return_value=AppendTail(reset_only)):
            rst_v3 = await rst_a.append({"n": 3}, actor="a", notes="v3", stream_key="rs")
        self.assertEqual(rst_v3.version, 3)

    async def test_ledger_remaining_validation_snapshot_and_verify_edges(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=1,
        )
        # Blank actor/notes, batch_size=0, max_streams_per_event=0, snapshot unsupported
        with self.assertRaisesRegex(ValueError, "actor is required"):
            await ledger.append({"n": 1}, actor="   ", notes="ok", stream_key="s1")
        with self.assertRaisesRegex(ValueError, "batch_size"):
            await ledger.flush(batch_size=0)
        with self.assertRaisesRegex(ValueError, "max_streams_per_event"):
            await ledger.publish_head_attestation(max_streams_per_event=0)

        # Empty stream: get_history=[] and iter_history_unverified empty
        self.assertEqual(await ledger.get_history("empty"), [])
        self.assertEqual([x async for x in ledger.iter_history_unverified("empty")], [])

        # Build v1, v2 and warm _known_heads to v2
        e1 = await ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        e2 = await ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s1")
        self.assertEqual(e2.version, 2)

        # verify_stream detects fork at known_ver and rollback when truncated
        storage.tamper("orders", 1, entry_hash="0" * 64)
        vs_fork = await ledger.verify_stream("s1")
        self.assertEqual(vs_fork[1].status, "tampered")
        self.assertIn("fork:known_v2_hash_changed", vs_fork[1].tamper_reasons)

        # verify_all detects fork at known_ver when storage advanced past known_ver
        storage.tamper("orders", 1, entry_hash=e2.entry_hash)
        writer2 = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await writer2.append({"n": 3}, actor="a", notes="v3", stream_key="s1")
        storage.tamper("orders", 1, entry_hash="f" * 64)
        va_res = await ledger.verify_all()
        self.assertEqual(va_res[0].status, "tampered")
        self.assertIn("fork:known_v2_hash_changed", va_res[0].tamper_reasons)

        # summarize_unverified fallback for invalid timestamp & invalid entry envelope
        verifier = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
        )
        sum_bad = verifier.summarize_unverified(
            "s-bad",
            {
                "version": 1,
                "payload": {"k": 1},
                "timestamp": "not-an-iso-ts",
                "actor": "alice",
                "key_id": "k1",
                "algorithm": "ES256",
            },
        )
        self.assertEqual(sum_bad.status, "unverified")
        self.assertEqual(sum_bad.timestamp, "not-an-iso-ts")

        sum_dt = verifier.summarize_unverified(
            "s-dt",
            {
                "version": 1,
                "payload": {"k": 1},
                "timestamp": e1.timestamp,
                "actor": "alice",
            },
        )
        self.assertEqual(sum_dt.timestamp, e1.timestamp)

        # verify_all marks invalid entry envelope as tampered even if crypto fields match
        bad_env_store = _TamperableInMemoryLedgerStorage()
        bad_env_store.docs["orders"] = [
            {
                **storage.docs["orders"][0],
                "notes": "n" * (MAX_NOTES_LENGTH + 1),
            }
        ]
        bad_env_verifier = StreamVerifier(
            bad_env_store,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
        )
        va_bad = await bad_env_verifier.verify_all()
        self.assertEqual(va_bad[0].status, "tampered")
        self.assertIn("v1:notes_missing_or_invalid", va_bad[0].tamper_reasons)

        # list_streams skips stream where get_latest returns None
        class _GhostStreamStorage(InMemoryLedgerStorage):
            async def list_stream_keys(self, ledger_id: str):
                return ["ghost"]

        ghost_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=_GhostStreamStorage(),
            signer=self.signer,
            publisher=pub,
        )
        self.assertEqual(await ghost_ledger.list_streams(), [])

        # Snapshot vs known_head fork check inside get_latest (known_v2 != snap_v2)
        snap_fork_store = _TamperableInMemoryLedgerStorage()
        snap_fork_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=snap_fork_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=2,
        )
        await snap_fork_ledger.append({"n": 1}, actor="a", notes="v1", stream_key="sf")
        sf2 = await snap_fork_ledger.append({"n": 2}, actor="a", notes="v2", stream_key="sf")
        alt_snap_store = _TamperableInMemoryLedgerStorage()
        alt_snap_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=alt_snap_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=2,
        )
        await alt_snap_ledger.append({"n": 1}, actor="a", notes="alt-v1", stream_key="sf")
        await alt_snap_ledger.append({"n": 2}, actor="a", notes="alt-v2", stream_key="sf")
        snap_fork_store.snapshots[("orders", "sf")] = alt_snap_store.snapshots[("orders", "sf")]
        snap_fork_verifier = StreamVerifier(
            snap_fork_store,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"sf": (2, sf2.entry_hash)},
        )
        with self.assertRaisesRegex(LedgerRollbackError, "fork:known_v2_hash_changed"):
            await snap_fork_verifier.get_latest("sf")
        self.assertEqual(sf2.version, 2)

    async def test_ledger_stream_lock_and_guard_edges(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )

        # Concurrent KeyedAsyncLock.acquire keeps lock alive while waiter is queued
        stream_locks: KeyedAsyncLock[str] = KeyedAsyncLock()
        entered_first = asyncio.Event()
        allow_first_exit = asyncio.Event()

        async def _hold_first() -> None:
            async with stream_locks.acquire("s-lock"):
                entered_first.set()
                await allow_first_exit.wait()

        async def _wait_second() -> None:
            await entered_first.wait()
            async with stream_locks.acquire("s-lock"):
                pass

        t1 = asyncio.create_task(_hold_first())
        t2 = asyncio.create_task(_wait_second())
        await entered_first.wait()
        await asyncio.sleep(0)
        self.assertIn("s-lock", stream_locks)
        self.assertGreaterEqual(stream_locks.active_users("s-lock"), 1)
        allow_first_exit.set()
        await asyncio.gather(t1, t2)
        self.assertNotIn("s-lock", stream_locks)
        self.assertEqual(stream_locks.active_users("s-lock"), 0)
        self.assertEqual(len(stream_locks), 0)

        # StreamVerifier constructor validation & read-only HWM views
        with self.assertRaises(ValueError):
            StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=self.resolver,
                max_read_attempts=0,
            )
        with self.assertRaises(ValueError):
            StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=self.resolver,
                allowed_key_ids=[],
            )
        with self.assertRaises(ValueError):
            StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=self.resolver,
                known_heads={"s1": (1, "h1")},
                verified_heads={"s1": (2, "h2")},
            )
        auto_promoted = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            verified_heads={"s1": (1, "h1")},
        )
        self.assertEqual(auto_promoted.known_heads["s1"], (1, "h1"))

        # guard_heads error paths: corrupted get_latest, regression in fresh_docs, fork
        v_guard = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (2, "h2")},
        )
        with (
            patch.object(storage, "get_history", return_value=[]),
            patch.object(storage, "get_latest", return_value={"version": "bad"}),
        ):
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_head"):
                await v_guard.guard_heads({"s1": (1, "h1")})

        with patch.object(
            storage, "get_history", return_value=[{"version": 1, "entry_hash": "h1"}]
        ):
            with self.assertRaisesRegex(LedgerRollbackError, "s1:rollback:known_v2_got_v1"):
                await v_guard.guard_heads({"s1": (1, "h1")})

        with patch.object(
            storage,
            "get_history",
            return_value=[
                {"version": 2, "entry_hash": "wrong"},
                {"version": 3, "entry_hash": "h3"},
            ],
        ):
            with self.assertRaisesRegex(LedgerRollbackError, "s1:fork:known_v2_hash_changed"):
                await v_guard.guard_heads({"s1": (1, "h1")})

        # get_history / get_latest retry & exhaustion against known_heads
        e1 = await ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        e2 = await ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s1")
        docs_s1 = [dict(d) for d in storage.docs["orders"]]

        v_empty = StreamVerifier(
            storage, app_id="app", ledger_id="orders", key_resolver=self.resolver
        )
        self.assertEqual(await v_empty.get_history("unseen"), [])

        v_empty_rb = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (2, e2.entry_hash)},
        )
        with patch.object(storage, "get_history", return_value=[]):
            with self.assertRaisesRegex(LedgerRollbackError, "rollback:known_v2_got_empty"):
                await v_empty_rb.get_history("s1")

        v_fork_h = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (2, "other-hash")},
        )
        with self.assertRaisesRegex(LedgerRollbackError, "fork:known_v2_hash_changed"):
            await v_fork_h.get_history("s1")

        v_lag_exhaust = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (2, e2.entry_hash)},
            max_read_attempts=2,
        )
        orig_get_history = storage.get_history

        async def _always_lag_v1(
            ledger_id: str,
            stream_key: str,
            *,
            min_version: int = 1,
            max_version: int | None = None,
            limit: int | None = None,
        ):
            if min_version >= 2:
                return [dict(docs_s1[1])]
            return [dict(docs_s1[0])]

        with patch.object(storage, "get_history", side_effect=_always_lag_v1):
            with self.assertRaisesRegex(LedgerRollbackError, "rollback:known_v2_got_v1"):
                await v_lag_exhaust.get_history("s1")
        _ = (e1, orig_get_history)

    async def test_ledger_resolve_append_head_and_collect_edges(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        e1 = await ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        e2 = await ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s1")
        v2_doc = dict(storage.docs["orders"][1])

        async def _noop_write(
            version: int, prev_hash: str | None, _token: object = None
        ) -> StoredLedgerEntry:
            return StoredLedgerEntry.model_validate(
                {**v2_doc, "version": version, "prev_hash": prev_hash}
            )

        # anchor_ok False (known_heads points to v1 without verified_heads)
        v_unverified = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (1, e1.entry_hash)},
        )
        commit_unv = await v_unverified.commit_append("s1", _noop_write)
        self.assertEqual(commit_unv.entry.version, 3)
        self.assertEqual(commit_unv.entry.prev_hash, e2.entry_hash)
        self.assertFalse(commit_unv.verified)

        # Hash mismatch at known_ver inside commit_append
        v_fork_append = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (1, "wrong-hash")},
        )
        with self.assertRaisesRegex(LedgerRollbackError, "fork:known_v1_hash_changed"):
            await v_fork_append.commit_append("s1", _noop_write)

        # Missing prev_hash on ver > 1 when known_heads is empty -> prev_hash_mismatch
        bad_store = _TamperableInMemoryLedgerStorage()
        v2_no_prev = dict(v2_doc)
        v2_no_prev["prev_hash"] = ""
        bad_store.docs["orders"] = [v2_no_prev]
        v_bad_prev = StreamVerifier(
            bad_store,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
        )
        with self.assertRaisesRegex(LedgerTamperedError, "v2:prev_hash_mismatch"):
            await v_bad_prev.commit_append("s1", _noop_write)

        # publish_head_attestation skips streams where get_latest returns None
        class _GhostHeadStorage(InMemoryLedgerStorage):
            async def list_stream_keys(self, ledger_id: str) -> list[str]:
                return ["ghost"]

            async def get_latest(self, ledger_id: str, stream_key: str):
                return None

        ghost_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=_GhostHeadStorage(),
            signer=self.signer,
            publisher=pub,
        )
        self.assertEqual(await ghost_ledger.publish_head_attestation(), 1)

        # Late-bound LedgerSchema upgrade via reconcile_registration invalidates verified_heads
        class _LateSchema(BaseModel):
            stream_key: str
            n: int

        late_store = InMemoryLedgerStorage()
        late_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=late_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        le1 = await late_ledger.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
        late_ledger.reconcile_registration(schema=_LateSchema)
        got_typed = await late_ledger.get_latest("s1")
        assert got_typed is not None
        self.assertIsInstance(got_typed.payload, _LateSchema)
        self.assertEqual(got_typed.version, le1.version)

    async def test_ledger_get_latest_snapshot_and_retry_edges(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=2,
        )
        e1 = await ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s")
        e2 = await ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s")
        e3 = await ledger.append({"n": 3}, actor="a", notes="v3", stream_key="s")

        # snap_anchor < known_before uses snapshot anchor directly (v2 < v3)
        v_snap_lt = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (e3.version, e3.entry_hash)},
        )
        got_v3 = await v_snap_lt.get_latest("s")
        self.assertIsNotNone(got_v3)
        assert got_v3 is not None
        self.assertEqual(got_v3.version, 3)

        # snap_target rollback when snapshot is at v3 while storage only has v1..v2
        rb_store = _TamperableInMemoryLedgerStorage()
        ahead_store = _TamperableInMemoryLedgerStorage()
        ahead_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=ahead_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=1,
        )
        for v in (1, 2, 3):
            await ahead_ledger.append({"n": v}, actor="a", notes=f"v{v}", stream_key="s")
        rb_store.docs["orders"] = [dict(d) for d in ahead_store.docs["orders"][:2]]
        rb_store.snapshots[("orders", "s")] = ahead_store.snapshots[("orders", "s")]
        rb_verifier = StreamVerifier(
            rb_store,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (1, ahead_store.docs["orders"][0]["entry_hash"])},
        )
        with self.assertRaisesRegex(LedgerRollbackError, "rollback:known_v3_got_v2"):
            await rb_verifier.get_latest("s")

        # snap_target fork when snapshot at v2 (> known v1) has mismatched entry_hash
        fork_store = _TamperableInMemoryLedgerStorage()
        fork_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=fork_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            snapshot_interval=1,
        )
        await fork_ledger.append({"n": 1}, actor="a", notes="fork-v1", stream_key="s")
        await fork_ledger.append({"n": 2}, actor="a", notes="fork-v2", stream_key="s")
        rb_store.snapshots[("orders", "s")] = fork_store.snapshots[("orders", "s")]
        with self.assertRaisesRegex(LedgerRollbackError, "fork:known_v2_hash_changed"):
            await rb_verifier.get_latest("s")

        # min_version tail empty on retries -> full stream fallback
        docs_s = [dict(d) for d in storage.docs["orders"]]
        orig_get_history = storage.get_history
        tail_calls = 0

        async def _flaky_min_ver(
            ledger_id: str,
            stream_key: str,
            *,
            min_version: int = 1,
            max_version: int | None = None,
            limit: int | None = None,
        ):
            nonlocal tail_calls
            if min_version > 1:
                tail_calls += 1
                if tail_calls % 2 == 1:
                    return []
                return [dict(d) for d in docs_s if d["version"] >= min_version]
            return await orig_get_history(
                ledger_id,
                stream_key,
                min_version=min_version,
                max_version=max_version,
                limit=limit,
            )

        v_fallback = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (e3.version, e3.entry_hash)},
            verified_heads={"s": (e2.version, e2.entry_hash)},
        )
        with patch.object(storage, "get_history", side_effect=_flaky_min_ver):
            fallback_res = await v_fallback.get_latest("s")
        self.assertIsNotNone(fallback_res)
        assert fallback_res is not None
        self.assertEqual(fallback_res.version, 3)

        # Full-read empty retry in get_latest and get_history
        storage.snapshots.clear()
        v_empty_latest = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (1, e1.entry_hash)},
        )
        full_empty_seq = [[], [docs_s[0]], [docs_s[0]]]
        with patch.object(
            storage, "get_history", side_effect=lambda *a, **kw: full_empty_seq.pop(0)
        ):
            r_latest = await v_empty_latest.get_latest("s")
            self.assertIsNotNone(r_latest)

        v_empty_hist = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (1, e1.entry_hash)},
        )
        full_empty_seq_h = [[], [docs_s[0]], [docs_s[0]]]
        with patch.object(
            storage, "get_history", side_effect=lambda *a, **kw: full_empty_seq_h.pop(0)
        ):
            r_hist = await v_empty_hist.get_history("s")
            self.assertEqual(len(r_hist), 1)

        # Retry loop in get_latest when replica lags briefly behind known_v2
        v_lag = StreamVerifier(
            storage,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s": (2, e2.entry_hash)},
        )
        lag_seq = [[docs_s[0]], [docs_s[1]], docs_s[:2]]
        with patch.object(storage, "get_history", side_effect=lambda *a, **kw: lag_seq.pop(0)):
            r_lag = await v_lag.get_latest("s")
            self.assertIsNotNone(r_lag)
            assert r_lag is not None
            self.assertEqual(r_lag.version, 2)

        # get_latest_unverified fallback on corrupted dict & invalid typed StoredLedgerEntry
        storage.tamper("orders", 0, timestamp="not-a-ts")
        storage.docs["orders"] = [storage.docs["orders"][0]]
        raw_unv = await ledger.get_latest_unverified("s")
        self.assertIsInstance(raw_unv, dict)

        class _TypedOnlyStorage(InMemoryLedgerStorage):
            async def get_latest(self, ledger_id: str, stream_key: str):
                return StoredLedgerEntry.model_validate(
                    {**docs_s[0], "payload": {"wrong_field": 1}}
                )

        class _ReqSchema(BaseModel):
            key: str
            required_count: int

        typed_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="key",
            schema=_ReqSchema,
            storage=_TypedOnlyStorage(),
            signer=self.signer,
            publisher=pub,
        )
        raw_typed = await typed_ledger.get_latest_unverified("rate-limits")
        self.assertIsInstance(raw_typed, dict)
        self.assertEqual(raw_typed["payload"], {"wrong_field": 1})

    async def test_ledger_iter_history_and_verify_remaining_edges(self) -> None:
        storage = _TamperableInMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        e1 = await ledger.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
        await ledger.append({"n": 2}, actor="a", notes="v2", stream_key="s1")

        # iter_history with empty tail_anchor when min_version > known[0]
        with patch.object(storage, "get_history", return_value=[]):
            with self.assertRaisesRegex(LedgerRollbackError, "rollback:known_v2_got_empty"):
                async for _ in ledger.iter_history("s1", min_version=3):
                    pass

        # iter_history with corrupted tail_anchor entry
        v2_doc = dict(storage.docs["orders"][1])
        with patch.object(storage, "get_history", return_value=[v2_doc, {"version": "bad"}]):
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_head"):
                async for _ in ledger.iter_history("s1", min_version=3):
                    pass

        # iter_history cross-page prev_hash_mismatch
        alt_store = _TamperableInMemoryLedgerStorage()
        alt_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=alt_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await alt_ledger.append({"n": 999}, actor="a", notes="alt1", stream_key="s1")
        await alt_ledger.append({"n": 2}, actor="a", notes="alt2", stream_key="s1")
        alt_v2 = dict(alt_store.docs["orders"][1])
        orig_v1 = dict(storage.docs["orders"][0])

        # iter_history argument validation directly on StreamVerifier
        v_xpage = StreamVerifier(
            storage, app_id="app", ledger_id="orders", key_resolver=self.resolver
        )
        with self.assertRaises(ValueError):
            async for _ in v_xpage.iter_history("s1", min_version=0):
                pass
        with self.assertRaises(ValueError):
            async for _ in v_xpage.iter_history("s1", page_size=0):
                pass
        pages = [[orig_v1], [alt_v2]]
        with patch.object(storage, "get_history", side_effect=lambda *a, **kw: pages.pop(0)):
            with self.assertRaisesRegex(LedgerTamperedError, "v2:prev_hash_mismatch"):
                async for _ in v_xpage.iter_history("s1", page_size=1):
                    pass

        # iter_history_unverified handles non-int version in corrupted dict
        corrupt_store = InMemoryLedgerStorage()
        corrupt_store.docs["orders"] = [
            {"ledger_id": "orders", "stream_key": "s-bad", "version": "bad", "payload": {}}
        ]
        corrupt_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=corrupt_store,
            signer=self.signer,
            publisher=pub,
        )
        unv = [x async for x in corrupt_ledger.iter_history_unverified("s-bad")]
        self.assertEqual(len(unv), 1)
        self.assertIsInstance(unv[0], dict)

        # verify_stream returns [] when stream absent and valid list when not in known_heads
        self.assertEqual(await ledger.verify_stream("never-written"), [])
        fresh_ledger = Ledger(
            app_id="app",
            ledger_id="orders",
            stream_key="stream_key",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        vs = await fresh_ledger.verify_stream("s1")
        self.assertEqual([item.status for item in vs], ["valid", "valid"])

        # verify_all skips ghost stream key absent from known_heads and updates valid advancement
        class _GhostAndRealStorage(InMemoryLedgerStorage):
            async def list_stream_keys(self, ledger_id: str) -> list[str]:
                return sorted([*(await super().list_stream_keys(ledger_id)), "ghost"])

        gr_store = _GhostAndRealStorage()
        gr_store.docs["orders"] = [dict(d) for d in storage.docs["orders"]]
        gr_verifier = StreamVerifier(
            gr_store,
            app_id="app",
            ledger_id="orders",
            key_resolver=self.resolver,
            known_heads={"s1": (1, e1.entry_hash)},
        )
        va = await gr_verifier.verify_all()
        self.assertEqual(len(va), 1)
        self.assertEqual(va[0].status, "valid")
        self.assertEqual(va[0].latest_version, 2)

        # Cover storage.deserialize_stream_snapshot non-mapping path and InMemory doubles edges
        with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
            deserialize_stream_snapshot(123, ledger_id="orders", stream_key="s1")

        pub.clear()
        self.assertEqual(pub.events, [])
        with self.assertRaisesRegex(ValueError, "limit must be >= 1"):
            await storage.list_unpublished("orders", limit=0)

        storage.docs["orders"].append({"stream_key": "bad-head", "version": "bad"})
        bad_rec = StoredLedgerEntry(
            app_id="app",
            ledger_id="orders",
            ledger_module_version="0.1.0",
            stream_key="bad-head",
            version=1,
            payload={"n": 1},
            notes="n",
            actor="a",
            timestamp="2026-12-12T12:00:00Z",
            prev_hash=None,
            entry_hash="a" * 64,
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature="b" * 88,
        )
        with self.assertRaisesRegex(LedgerTamperedError, "corrupted_head"):
            await storage.append_entry("orders", bad_rec)


class TestBestEffortAppend(unittest.IsolatedAsyncioTestCase):
    async def test_best_effort_append_happy_paths_and_input_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = _TamperableInMemoryLedgerStorage()
            pub = _FailingPublisher()

            typed_ledger = Ledger[SampleConfig](
                app_id="app",
                ledger_id="cfg",
                stream_key="key",
                storage=storage,
                signer=signer,
                publisher=pub,
                schema=SampleConfig,
            )
            untyped_ledger = Ledger(
                app_id="app",
                ledger_id="events",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=pub,
            )

            # 1. Typed and untyped happy paths, plus explicit stream_key and deferred publish
            e1 = await typed_ledger.best_effort_append(
                SampleConfig(key="rate-limits", rate_limit_rps=50.0),
                actor="ops@example.com",
                notes="init",
            )
            assert e1 is not None
            self.assertEqual(e1.version, 1)
            self.assertEqual(e1.payload.rate_limit_rps, 50.0)

            pub.fail_next = StorageUnavailableError("pubsub down")
            e2 = await untyped_ledger.best_effort_append(
                {"stream_key": "ignored", "x": 1},
                actor="ops@example.com",
                notes="explicit key",
                stream_key="custom-stream",
            )
            assert e2 is not None
            self.assertEqual(e2.stream_key, "custom-stream")
            self.assertEqual(e2.version, 1)

            # 2. Invalid caller inputs still raise without invoking on_error
            cb_calls: list[Exception] = []

            def _record_cb(exc: Exception) -> None:
                cb_calls.append(exc)

            with self.assertRaisesRegex(TypeError, "on_error must be callable"):
                await typed_ledger.best_effort_append(
                    SampleConfig(),
                    actor="ops",
                    notes="n",
                    on_error="not-callable",  # type: ignore[arg-type]
                )
            with self.assertRaisesRegex(TypeError, "require_empty must be a bool"):
                await typed_ledger.best_effort_append(
                    SampleConfig(),
                    actor="ops",
                    notes="n",
                    require_empty="yes",  # type: ignore[arg-type]
                    on_error=_record_cb,
                )
            with self.assertRaisesRegex(ValueError, "actor is required"):
                await typed_ledger.best_effort_append(
                    SampleConfig(), actor="   ", notes="n", on_error=_record_cb
                )
            with self.assertRaisesRegex(ValueError, "notes is required"):
                await typed_ledger.best_effort_append(
                    SampleConfig(), actor="ops", notes="", on_error=_record_cb
                )
            with self.assertRaisesRegex(TypeError, "Untyped ledger payload"):
                await untyped_ledger.best_effort_append(
                    ["not", "a", "dict"],  # type: ignore[arg-type]
                    actor="ops",
                    notes="n",
                    on_error=_record_cb,
                )
            with self.assertRaises(ValidationError):
                await typed_ledger.best_effort_append(
                    {"key": "rate-limits", "rate_limit_rps": "bad-float"},  # type: ignore[arg-type]
                    actor="ops",
                    notes="n",
                    on_error=_record_cb,
                )
            with self.assertRaises(ValueError):
                await untyped_ledger.best_effort_append(
                    {"stream_key": "s1", "bad": float("nan")},
                    actor="ops",
                    notes="n",
                    on_error=_record_cb,
                )
            with self.assertRaisesRegex(ValueError, "missing stream_key"):
                await untyped_ledger.best_effort_append(
                    {"x": 1}, actor="ops", notes="n", on_error=_record_cb
                )
            with self.assertRaisesRegex(ValueError, "already exists"):
                await typed_ledger.best_effort_append(
                    SampleConfig(key="rate-limits"),
                    actor="ops",
                    notes="n",
                    require_empty=True,
                    on_error=_record_cb,
                )
            self.assertEqual(cb_calls, [])

    async def test_best_effort_append_catches_integrity_and_io_and_re_raises_bugs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = _TamperableInMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=pub,
            )

            e1 = await ledger.best_effort_append(
                {"stream_key": "s1", "amount": 10}, actor="a", notes="v1"
            )
            assert e1 is not None

            # 1. Tampering raises internally -> caught, logged at ERROR, no entry appended
            storage.tamper("orders", 0, notes="hacked")
            seen_sync: list[Exception] = []
            with self.assertLogs("dapr_ledger.ledger", level="ERROR") as log_ctx:
                res_tamper = await ledger.best_effort_append(
                    {"stream_key": "s1", "amount": 20},
                    actor="a",
                    notes="v2",
                    on_error=seen_sync.append,
                )
            self.assertIsNone(res_tamper)
            self.assertIsInstance(seen_sync[0], LedgerTamperedError)
            self.assertTrue(any("integrity failure" in m for m in log_ctx.output))
            self.assertEqual(len(storage.docs["orders"]), 1)

            # 2. Rollback caught & async on_error awaited
            storage.docs["orders"].clear()
            seen_async: list[Exception] = []

            async def _async_cb(exc: Exception) -> None:
                seen_async.append(exc)

            res_rb = await ledger.best_effort_append(
                {"stream_key": "s1", "amount": 30},
                actor="a",
                notes="v2",
                on_error=_async_cb,
            )
            self.assertIsNone(res_rb)
            self.assertIsInstance(seen_async[0], LedgerRollbackError)

            # 3. Operational, I/O, and driver exceptions caught; on_error=None and broken on_error
            class _FakePsycopgOpError(Exception):
                __module__ = "psycopg"

            class _FakeAzureDeserError(ValueError):
                __module__ = "azure.core.exceptions"

            class _ScriptedStorage(InMemoryLedgerStorage):
                def __init__(self) -> None:
                    super().__init__()
                    self.next_exc: BaseException | None = None

                async def get_latest(self, ledger_id: str, stream_key: str):
                    if self.next_exc is not None:
                        exc = self.next_exc
                        self.next_exc = None
                        raise exc
                    return await super().get_latest(ledger_id, stream_key)

            scripted = _ScriptedStorage()
            scripted_ledger = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=scripted,
                signer=signer,
                publisher=pub,
            )

            for err in (
                ConcurrentWriteError("race"),
                StorageUnavailableError("timeout"),
                KeyResolutionTransientError("kv 503"),
                OSError("disk full"),
                TimeoutError("timed out"),
                ssl.SSLCertVerificationError("bad cert"),
                httpx2.ConnectError("unreachable"),
                _FakePsycopgOpError("connection lost"),
                _FakeAzureDeserError("bad wire xml"),
            ):
                scripted.next_exc = err
                with self.assertLogs("dapr_ledger.ledger", level="WARNING"):
                    out = await scripted_ledger.best_effort_append(
                        {"stream_key": "s2", "n": 1}, actor="a", notes="n"
                    )
                self.assertIsNone(out)

            # Callback raising an exception is logged and still returns None
            scripted.next_exc = StorageUnavailableError("down")

            def _bad_cb(_exc: Exception) -> None:
                raise RuntimeError("hook failed")

            with self.assertLogs("dapr_ledger.ledger", level="ERROR") as cb_logs:
                out_bad_cb = await scripted_ledger.best_effort_append(
                    {"stream_key": "s2", "n": 1},
                    actor="a",
                    notes="n",
                    on_error=_bad_cb,
                )
            self.assertIsNone(out_bad_cb)
            self.assertTrue(any("on_error callback raised" in m for m in cb_logs.output))

            # Internal programming bug (AttributeError) is re-raised, not swallowed
            scripted.next_exc = AttributeError("missing internal attr")
            with self.assertRaises(AttributeError):
                await scripted_ledger.best_effort_append(
                    {"stream_key": "s2", "n": 1}, actor="a", notes="n"
                )

            # Cancellation propagates
            scripted.next_exc = asyncio.CancelledError()
            with self.assertRaises(asyncio.CancelledError):
                await scripted_ledger.best_effort_append(
                    {"stream_key": "s2", "n": 1}, actor="a", notes="n"
                )

    async def test_bounded_lru_map_and_parse_optional_timestamp(self) -> None:
        from datetime import UTC, datetime

        from dapr_ledger._internal import BoundedLRUMap, parse_optional_timestamp

        for bad in (0, -1, True):
            with self.assertRaisesRegex(ValueError, "max_entries"):
                BoundedLRUMap(max_entries=bad)  # type: ignore[arg-type]

        unbounded: BoundedLRUMap[str, int] = BoundedLRUMap()
        self.assertIsNone(unbounded.max_entries)
        self.assertEqual(unbounded.put("a", 1), [])
        self.assertEqual(unbounded.put("b", 2), [])
        self.assertIsNone(unbounded.touch("missing"))
        self.assertEqual(unbounded.touch("a"), 1)
        self.assertEqual(list(unbounded.keys()), ["a", "b"])

        bounded: BoundedLRUMap[str, int] = BoundedLRUMap({"a": 1, "b": 2, "c": 3}, max_entries=2)
        self.assertEqual(bounded.max_entries, 2)
        self.assertEqual(list(bounded.items()), [("b", 2), ("c", 3)])
        self.assertIsNone(bounded.touch("a"))
        self.assertEqual(bounded.touch("b"), 2)
        self.assertEqual(list(bounded.keys()), ["c", "b"])
        self.assertEqual(bounded.put("c", 30), [])
        self.assertEqual(list(bounded.items()), [("b", 2), ("c", 30)])
        self.assertEqual(bounded.put("d", 4), [("b", 2)])
        self.assertEqual(list(bounded.items()), [("c", 30), ("d", 4)])

        now = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        self.assertIs(parse_optional_timestamp(now), now)
        self.assertEqual(parse_optional_timestamp("2026-01-02T03:04:05Z"), now)
        self.assertEqual(parse_optional_timestamp("not-a-timestamp"), "not-a-timestamp")
        self.assertIsNone(parse_optional_timestamp(None))
        self.assertIsNone(parse_optional_timestamp(123))

    async def test_max_tracked_streams_validation_lru_and_eviction_tradeoffs(self) -> None:
        from dapr_ledger.registry import LedgerRuntime

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            storage = _TamperableInMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            for bad in (0, -1, True):
                with self.assertRaisesRegex(ValueError, "max_tracked_streams"):
                    StreamVerifier(
                        storage,
                        app_id="app",
                        ledger_id="orders",
                        key_resolver=resolver,
                        max_tracked_streams=bad,  # type: ignore[arg-type]
                    )
                with self.assertRaisesRegex(ValueError, "max_tracked_streams"):
                    Ledger(
                        app_id="app",
                        ledger_id="orders",
                        stream_key="stream_key",
                        storage=storage,
                        signer=signer,
                        publisher=pub,
                        max_tracked_streams=bad,  # type: ignore[arg-type]
                    )
                with self.assertRaisesRegex(ValueError, "max_tracked_streams"):
                    LedgerRuntime.create(
                        app_id="app",
                        storage=storage,
                        signer=signer,
                        publisher=pub,
                        background_worker=False,
                        max_tracked_streams=bad,  # type: ignore[arg-type]
                    )

            # Contradictory seeded heads must still fail even when evicted by max_tracked_streams
            with self.assertRaisesRegex(ValueError, "Contradictory seeded heads"):
                StreamVerifier(
                    storage,
                    app_id="app",
                    ledger_id="orders",
                    key_resolver=resolver,
                    known_heads={"s1": (1, "h1"), "s2": (1, "h2")},
                    verified_heads={"s1": (2, "h1-bad")},
                    max_tracked_streams=1,
                )

            # Seeded truncation keeps verified_heads a subset of known_heads
            seeded = StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=resolver,
                known_heads={"s1": (1, "h1"), "s2": (1, "h2"), "s3": (1, "h3")},
                verified_heads={"s1": (1, "h1"), "s3": (1, "h3")},
                max_tracked_streams=2,
            )
            self.assertEqual(seeded.max_tracked_streams, 2)
            self.assertEqual(list(seeded.known_heads.keys()), ["s2", "s3"])
            self.assertEqual(list(seeded.verified_heads.keys()), ["s3"])
            self.assertLessEqual(set(seeded.verified_heads), set(seeded.known_heads))

            # LedgerRuntime forwards max_tracked_streams and enforces LRU order across ops
            runtime = LedgerRuntime.create(
                app_id="app",
                storage=storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub,
                background_worker=False,
                max_tracked_streams=2,
            )
            ledger = runtime.get_ledger("orders", stream_key="stream_key")
            self.assertEqual(ledger.max_tracked_streams, 2)

            await ledger.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
            await ledger.append({"stream_key": "s1", "n": 2}, actor="a", notes="v2")
            await ledger.append({"stream_key": "s2", "n": 1}, actor="a", notes="v1")
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s1", "s2"])

            # Repeated get_latest refreshes s1 (exercises else: touch() on both maps)
            self.assertEqual((await ledger.get_latest("s1")).version, 2)
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s2", "s1"])
            self.assertEqual(list(ledger._verifier.verified_heads.keys()), ["s2", "s1"])

            # Appending s3 evicts s2 from both known_heads and verified_heads
            await ledger.append({"stream_key": "s3", "n": 1}, actor="a", notes="v1")
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s1", "s3"])
            self.assertEqual(list(ledger._verifier.verified_heads.keys()), ["s1", "s3"])

            # iter_history refreshes s1 ahead of s3
            hist = [e async for e in ledger.iter_history("s1")]
            self.assertEqual([e.version for e in hist], [1, 2])
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s3", "s1"])

            # verify_stream refreshes s3 ahead of s1
            rep = await ledger.verify_stream("s3")
            self.assertEqual(len(rep), 1)
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s1", "s3"])

            # guard_heads does NOT reorder LRU
            await ledger._verifier.guard_heads(dict(ledger._verifier.known_heads))
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s1", "s3"])

            # verify_all updates valid streams via _remember_head while staying bounded
            await ledger.verify_all()
            self.assertEqual(list(ledger._verifier.known_heads.keys()), ["s2", "s3"])
            self.assertEqual(list(ledger._verifier.verified_heads.keys()), ["s2", "s3"])

            # Eviction trade-off (no snapshot): rollback while evicted is not caught locally
            # and cold-append continues cleanly from remaining tip
            self.assertNotIn("s1", ledger._verifier.known_heads)
            self.assertNotIn("s1", ledger._verifier.verified_heads)
            storage.docs["orders"] = [
                d
                for d in storage.docs["orders"]
                if not (d["stream_key"] == "s1" and d["version"] == 2)
            ]  # remove v2 while s1 is evicted
            self.assertEqual((await ledger.get_latest("s1")).version, 1)
            appended = await ledger.append({"stream_key": "s1", "n": 20}, actor="a", notes="v2")
            self.assertEqual(appended.version, 2)

            # Eviction trade-off (with snapshot): re-verifies from signed snapshot anchor
            await ledger.create_snapshot("s1")
            await ledger.append({"stream_key": "s5", "n": 1}, actor="a", notes="v1")
            await ledger.append({"stream_key": "s6", "n": 1}, actor="a", notes="v1")
            self.assertNotIn("s1", ledger._verifier.known_heads)

            orig_get_history = storage.get_history
            min_versions: list[int] = []

            async def _spy_history(
                ledger_id: str,
                stream_key: str,
                *,
                min_version: int = 1,
                max_version: int | None = None,
                limit: int | None = None,
            ) -> list[Any]:
                if stream_key == "s1":
                    min_versions.append(min_version)
                return await orig_get_history(
                    ledger_id,
                    stream_key,
                    min_version=min_version,
                    max_version=max_version,
                    limit=limit,
                )

            with patch.object(storage, "get_history", side_effect=_spy_history):
                self.assertEqual((await ledger.get_latest("s1")).version, 2)
            self.assertEqual(min_versions, [2])

    async def test_list_stream_heads_default_fallback_and_ledger_uses_bulk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            pub = InMemoryEventPublisher()
            storage = InMemoryLedgerStorage()
            ledger = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"stream_key": "s2", "n": 1}, actor="a", notes="v1")
            await ledger.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
            await ledger.append({"stream_key": "s1", "n": 2}, actor="a", notes="v2")

            # LedgerStorage default implementation falls back to list_stream_keys + get_latest
            class _DefaultHeadsStorage(InMemoryLedgerStorage):
                async def list_stream_keys(self, ledger_id: str) -> list[str]:
                    return sorted([*(await super().list_stream_keys(ledger_id)), "ghost"])

                async def list_stream_heads(self, ledger_id: str) -> dict[str, Any]:
                    return await LedgerStorage.list_stream_heads(self, ledger_id)

            fallback_store = _DefaultHeadsStorage()
            fallback_store.docs["orders"] = [dict(d) for d in storage.docs["orders"]]
            fallback_heads = await fallback_store.list_stream_heads("orders")
            self.assertEqual(list(fallback_heads), ["s1", "s2"])
            self.assertEqual(fallback_heads["s1"].version, 2)  # type: ignore[union-attr]
            self.assertEqual(fallback_heads["s2"].version, 1)  # type: ignore[union-attr]

            # Out-of-order docs in InMemoryLedgerStorage still select the highest version
            unordered_store = InMemoryLedgerStorage()
            unordered_store.docs["orders"] = [dict(d) for d in reversed(storage.docs["orders"])]
            unordered_heads = await unordered_store.list_stream_heads("orders")
            self.assertEqual(list(unordered_heads), ["s1", "s2"])
            self.assertEqual(unordered_heads["s1"].version, 2)  # type: ignore[union-attr]

            # Ledger.publish_head_attestation() and list_streams() do NOT call get_latest()
            with patch.object(
                storage, "get_latest", side_effect=AssertionError("unexpected get_latest")
            ):
                listed = await ledger.list_streams()
                self.assertEqual([s.stream_key for s in listed], ["s1", "s2"])
                self.assertEqual(await ledger.publish_head_attestation(), 1)
            self.assertEqual(
                [(h.stream_key, h.version) for h in pub.attestations[0].attestation.heads],
                [("s1", 2), ("s2", 1)],
            )

    async def test_max_tracked_streams_preserves_verify_all_and_inflight_anchors(self) -> None:
        from dapr_ledger import NullPublisher
        from dapr_ledger.errors import LedgerRollbackError
        from dapr_ledger.stream_verifier import StreamVerifier

        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryLedgerStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            writer = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            await writer.append({"sk": "a", "n": 1}, actor="alice", notes="a1")
            await writer.append({"sk": "z", "n": 1}, actor="alice", notes="z1")
            z2 = await writer.append({"sk": "z", "n": 2}, actor="alice", notes="z2")
            z_docs = list(storage.docs["orders"])
            # Truncate z back to v1 in storage
            storage.docs["orders"] = [
                d for d in z_docs if not (d["stream_key"] == "z" and d["version"] == 2)
            ]

            verifier = StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=resolver,
                known_heads={"z": (2, z2.entry_hash)},
                max_tracked_streams=1,
            )
            summaries = {s.stream_key: s for s in await verifier.verify_all()}
            self.assertEqual(summaries["a"].status, "valid")
            self.assertEqual(summaries["z"].status, "tampered")
            self.assertTrue(any("rollback:" in r for r in summaries["z"].tamper_reasons))

            # Disappeared stream remembered at audit start is still reported tampered
            storage.docs["orders"] = [d for d in storage.docs["orders"] if d["stream_key"] != "z"]
            verifier_gone = StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=resolver,
                known_heads={"z": (2, z2.entry_hash)},
                max_tracked_streams=1,
            )
            gone_summaries = {s.stream_key: s for s in await verifier_gone.verify_all()}
            self.assertEqual(gone_summaries["z"].status, "tampered")
            self.assertTrue(any("rollback:" in r for r in gone_summaries["z"].tamper_reasons))

            # In-flight get_history retains captured known_before anchor across LRU eviction
            storage.docs["orders"] = [
                d for d in z_docs if not (d["stream_key"] == "z" and d["version"] == 2)
            ]
            inflight = StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=resolver,
                known_heads={"z": (2, z2.entry_hash)},
                max_tracked_streams=1,
            )
            orig_get_history = storage.get_history

            def _make_evict_during_read(target: StreamVerifier):
                async def _evict(ledger_id: str, stream_key: str, **kw: Any):
                    res = await orig_get_history(ledger_id, stream_key, **kw)
                    if stream_key == "z":
                        target._remember_head("a", (1, "a" * 64))
                    return res

                return _evict

            with patch.object(
                storage, "get_history", side_effect=_make_evict_during_read(inflight)
            ):
                with self.assertRaises(LedgerRollbackError):
                    await inflight.get_history("z")
            self.assertNotIn("z", inflight.known_heads)

            # Empty-history path also retains captured known_before anchor across eviction
            storage.docs["orders"] = [d for d in storage.docs["orders"] if d["stream_key"] != "z"]
            inflight_empty = StreamVerifier(
                storage,
                app_id="app",
                ledger_id="orders",
                key_resolver=resolver,
                known_heads={"z": (2, z2.entry_hash)},
                max_tracked_streams=1,
            )
            with patch.object(
                storage, "get_history", side_effect=_make_evict_during_read(inflight_empty)
            ):
                with self.assertRaises(LedgerRollbackError):
                    await inflight_empty.get_latest("z")
            self.assertNotIn("z", inflight_empty.known_heads)

    async def test_anchor_violations_and_fork_after_eviction(self) -> None:
        from dapr_ledger import NullPublisher
        from dapr_ledger._internal import anchor_violations
        from dapr_ledger.errors import LedgerRollbackError
        from dapr_ledger.stream_verifier import StreamVerifier

        h_a, h_b, h_c = "a" * 64, "b" * 64, "c" * 64
        self.assertEqual(anchor_violations((), head=None), [])
        self.assertEqual(
            anchor_violations(((2, h_a), (2, h_b)), head=(2, h_b)),
            ["fork:known_v2_hash_changed"],
        )
        self.assertEqual(
            anchor_violations(((3, h_c), (2, h_a)), head=(2, h_b)),
            ["fork:known_v2_hash_changed", "rollback:known_v3_got_v2"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

            async def _build_chain(notes_suffix: str, count: int):
                store = InMemoryLedgerStorage()
                w = Ledger(
                    app_id="app",
                    ledger_id="orders",
                    stream_key="sk",
                    storage=store,
                    signer=signer,
                    publisher=NullPublisher(),
                )
                entries = [
                    await w.append({"sk": "z", "n": i}, actor="alice", notes=f"{notes_suffix}{i}")
                    for i in range(1, count + 1)
                ]
                return store, entries

            orig_store, orig_entries = await _build_chain("orig-", 2)
            eq_store, eq_entries = await _build_chain("fork-", 2)
            hi_store, hi_entries = await _build_chain("hifork-", 3)
            orig_v2 = (2, orig_entries[1].entry_hash)

            def _make_verifier(
                store: InMemoryLedgerStorage,
                *,
                known: dict[str, tuple[int, str]] | None = None,
            ) -> StreamVerifier:
                return StreamVerifier(
                    store,
                    app_id="app",
                    ledger_id="orders",
                    key_resolver=resolver,
                    known_heads=known if known is not None else {"z": orig_v2},
                    max_tracked_streams=1,
                )

            def _make_evict_and_seed(
                target: StreamVerifier,
                store: InMemoryLedgerStorage,
                seed_head: tuple[int, str],
                *,
                seed_verified: bool = False,
            ):
                orig = store.get_history
                done = False

                async def _hook(ledger_id: str, stream_key: str, **kw: Any):
                    nonlocal done
                    res = await orig(ledger_id, stream_key, **kw)
                    if stream_key == "z" and not done:
                        done = True
                        target._remember_head("a", (1, "a" * 64))
                        target._remember_head("z", seed_head)
                        if seed_verified:
                            target._remember_verified_head("z", seed_head)
                    return res

                return _hook

            # Equal-version fork after LRU eviction + cold read: (2, A) -> evict -> (2, B)
            eq_head = (2, eq_entries[1].entry_hash)
            for method_name in ("get_history", "get_latest"):
                v = _make_verifier(eq_store)
                with patch.object(
                    eq_store, "get_history", side_effect=_make_evict_and_seed(v, eq_store, eq_head)
                ):
                    with self.assertRaises(LedgerRollbackError) as ctx:
                        await getattr(v, method_name)("z")
                self.assertIn("fork:known_v2_hash_changed", ctx.exception.reasons)

            v_stream_eq = _make_verifier(eq_store)
            with patch.object(
                eq_store,
                "get_history",
                side_effect=_make_evict_and_seed(v_stream_eq, eq_store, eq_head),
            ):
                res_eq = await v_stream_eq.verify_stream("z")
            self.assertEqual(res_eq[1].status, "tampered")
            self.assertEqual(res_eq[1].tamper_reasons.count("fork:known_v2_hash_changed"), 1)

            # Two distinct conflicting v2 anchors against a third v2 hash deduplicate the reason
            v_stream_dup = _make_verifier(eq_store)
            with patch.object(
                eq_store,
                "get_history",
                side_effect=_make_evict_and_seed(v_stream_dup, eq_store, (2, "c" * 64)),
            ):
                res_dup = await v_stream_dup.verify_stream("z")
            self.assertEqual(res_dup[1].status, "tampered")
            self.assertEqual(res_dup[1].tamper_reasons.count("fork:known_v2_hash_changed"), 1)

            v_all_eq = _make_verifier(eq_store)
            with patch.object(
                eq_store,
                "get_history",
                side_effect=_make_evict_and_seed(v_all_eq, eq_store, eq_head),
            ):
                sums_eq = {s.stream_key: s for s in await v_all_eq.verify_all()}
            self.assertEqual(sums_eq["z"].status, "tampered")
            self.assertIn("fork:known_v2_hash_changed", sums_eq["z"].tamper_reasons)

            v_guard_eq = _make_verifier(eq_store)
            with self.assertRaises(LedgerRollbackError) as ctx:
                await v_guard_eq.guard_heads({"z": eq_head})
            self.assertTrue(any("fork:known_v2_hash_changed" in r for r in ctx.exception.reasons))

            # Higher-version fork after LRU eviction + cold read: (2, A) -> [(1,X),(2,B),(3,C)]
            hi_head = (3, hi_entries[2].entry_hash)
            for method_name, seed_ver in (
                ("get_history", False),
                ("get_latest", False),
                ("get_latest", True),
            ):
                v = _make_verifier(hi_store)
                with patch.object(
                    hi_store,
                    "get_history",
                    side_effect=_make_evict_and_seed(v, hi_store, hi_head, seed_verified=seed_ver),
                ):
                    with self.assertRaises(LedgerRollbackError) as ctx:
                        await getattr(v, method_name)("z")
                self.assertIn("fork:known_v2_hash_changed", ctx.exception.reasons)

            v_stream_hi = _make_verifier(hi_store)
            with patch.object(
                hi_store,
                "get_history",
                side_effect=_make_evict_and_seed(v_stream_hi, hi_store, hi_head),
            ):
                res_hi = await v_stream_hi.verify_stream("z")
            self.assertEqual(res_hi[1].status, "tampered")
            self.assertIn("fork:known_v2_hash_changed", res_hi[1].tamper_reasons)

            v_all_hi = _make_verifier(hi_store)
            with patch.object(
                hi_store,
                "get_history",
                side_effect=_make_evict_and_seed(v_all_hi, hi_store, hi_head),
            ):
                sums_hi = {s.stream_key: s for s in await v_all_hi.verify_all()}
            self.assertEqual(sums_hi["z"].status, "tampered")
            self.assertIn("fork:known_v2_hash_changed", sums_hi["z"].tamper_reasons)

            # guard_heads observing forked v2 or stale v1 detects fork:known_v2_hash_changed
            for observed_head in ((2, hi_entries[1].entry_hash), (1, hi_entries[0].entry_hash)):
                v_guard_hi = _make_verifier(hi_store)
                with self.assertRaises(LedgerRollbackError) as ctx:
                    await v_guard_hi.guard_heads({"z": observed_head})
                self.assertTrue(
                    any("fork:known_v2_hash_changed" in r for r in ctx.exception.reasons)
                )

            # guard_heads with direct conflicting anchors at v2 while observing v3
            v_guard_conflict = _make_verifier(orig_store, known={"z": orig_v2})
            orig_confirm = v_guard_conflict._confirm_or_raise

            async def _confirm_with_conflict(sk: str, head: Any, **kw: Any) -> None:
                v_guard_conflict._remember_head("a", (1, "a" * 64))
                v_guard_conflict._remember_head("z", (2, hi_entries[1].entry_hash))
                await orig_confirm(sk, head, **kw)

            with patch.object(
                v_guard_conflict, "_confirm_or_raise", side_effect=_confirm_with_conflict
            ):
                with self.assertRaises(LedgerRollbackError) as ctx:
                    await v_guard_conflict.guard_heads({"z": hi_head})
            self.assertTrue(any("fork:known_v2_hash_changed" in r for r in ctx.exception.reasons))

    async def test_snapshot_anchor_retained_across_eviction_on_empty_history(self) -> None:
        from dapr_ledger import NullPublisher
        from dapr_ledger.errors import LedgerRollbackError
        from dapr_ledger.stream_verifier import StreamVerifier

        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryLedgerStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            writer = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            await writer.append({"sk": "z", "n": 1}, actor="alice", notes="z1")
            await writer.append({"sk": "z", "n": 2}, actor="alice", notes="z2")
            await writer.create_snapshot("z")
            # Wipe entry history while keeping the valid signed v2 snapshot
            storage.docs["orders"] = []

            for max_attempts in (4, 1):
                verifier = StreamVerifier(
                    storage,
                    app_id="app",
                    ledger_id="orders",
                    key_resolver=resolver,
                    max_tracked_streams=1,
                    max_read_attempts=max_attempts,
                )
                orig_get_history = storage.get_history

                def _make_evict_every_read(
                    orig: Any = orig_get_history, target: StreamVerifier = verifier
                ):
                    async def _evict(ledger_id: str, stream_key: str, **kw: Any):
                        res = await orig(ledger_id, stream_key, **kw)
                        if stream_key == "z":
                            target._remember_head("a", (1, "a" * 64))
                        return res

                    return _evict

                with patch.object(storage, "get_history", side_effect=_make_evict_every_read()):
                    with self.assertRaises(LedgerRollbackError) as ctx:
                        await verifier.get_latest("z")
                self.assertIn("rollback:known_v2_got_empty", ctx.exception.reasons)

    async def test_stream_verifier_verify_all_drops_docs(self) -> None:
        from dapr_ledger.publisher import NullPublisher

        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryLedgerStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            writer = Ledger(
                app_id="app",
                ledger_id="orders",
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            e1 = await writer.append({"sk": "s1", "n": 1}, actor="alice", notes="v1")
            e2 = await writer.append({"sk": "s2", "n": 2}, actor="alice", notes="v2")

            verifier = StreamVerifier(
                storage, app_id="app", ledger_id="orders", key_resolver=resolver
            )
            rows = await verifier._verify_all_entries(include_docs=False)
            self.assertEqual([s.stream_key for s, _, _ in rows], ["s1", "s2"])
            self.assertTrue(all(docs == [] for _, docs, _ in rows))
            self.assertTrue(all(s.status == "valid" for s, _, _ in rows))
            self.assertEqual(verifier.known_heads["s1"], (1, e1.entry_hash))
            self.assertEqual(verifier.verified_heads["s2"], (1, e2.entry_hash))

            verifier2 = StreamVerifier(
                storage, app_id="app", ledger_id="orders", key_resolver=resolver
            )
            seen_kwargs: list[dict[str, Any]] = []
            orig = verifier2._verify_all_entries

            async def _spy(*args: Any, **kwargs: Any):
                seen_kwargs.append(kwargs)
                return await orig(*args, **kwargs)

            with patch.object(verifier2, "_verify_all_entries", side_effect=_spy):
                summaries = await verifier2.verify_all()
            self.assertEqual([s.stream_key for s in summaries], ["s1", "s2"])
            self.assertEqual(seen_kwargs, [{"include_docs": False}])


if __name__ == "__main__":
    unittest.main()
