from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
    Ledger,
    LedgerNotConfiguredError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.errors import KeyResolutionTransientError  # noqa: E402
from dapr_ledger.models import LedgerEntryAppendedEvent, StoredLedgerEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _TamperableInMemoryLedgerStorage(InMemoryLedgerStorage):
    """Test-only subclass to simulate out-of-band storage corruption."""

    def tamper(self, ledger_id: str, index: int, **updates: object) -> None:
        self._docs[ledger_id][index].update(updates)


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

            retried = await ledger.retry_unpublished()
            self.assertEqual(retried, 1)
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


if __name__ == "__main__":
    unittest.main()
