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
    LedgerNotConfiguredError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    UnsafeStorageError,
)
from dapr_ledger.errors import KeyResolutionTransientError  # noqa: E402
from dapr_ledger.models import LedgerEntryAppendedEvent, StoredLedgerEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
    UnsafeInMemoryLedgerStorage,
)


class _TamperableInMemoryLedgerStorage(InMemoryLedgerStorage):
    """Test-only subclass to simulate out-of-band storage corruption."""

    def tamper(self, ledger_id: str, index: int, **updates: object) -> None:
        self._docs[ledger_id][index].update(updates)


class SampleConfig(BaseModel):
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
            dapr_ledger.get_ledger("app_config_ledger")

    async def test_safe_vs_unsafe_storage_configure_and_append(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            unsafe_storage = UnsafeInMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            with self.assertRaises(UnsafeStorageError):
                dapr_ledger.configure(
                    app_id="billing-svc",
                    storage=unsafe_storage,
                    signer=signer,
                    publisher=pub,
                )

            dapr_ledger.configure_unsafe(
                app_id="billing-svc",
                storage=unsafe_storage,
                signer=signer,
                publisher=pub,
            )
            ledger = dapr_ledger.get_ledger("invoices")

            with self.assertRaises(UnsafeStorageError):
                await ledger.append("inv-1", {"amount": 42}, actor="svc", notes="create")

            entry = await ledger.append_unsafe("inv-1", {"amount": 42}, actor="svc", notes="create")
            self.assertEqual(entry.version, 1)
            self.assertEqual(entry.ledger_module_version, dapr_ledger.__version__)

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
            cfg_ledger = dapr_ledger.get_ledger("app_config_ledger", schema=SampleConfig)
            audit_ledger = dapr_ledger.get_ledger("audit_events")

            v1 = await cfg_ledger.append(
                "rate-limits",
                SampleConfig(rate_limit_rps=100.0),
                actor="alice@example.com",
                notes="init",
            )
            v2 = await cfg_ledger.append(
                "rate-limits",
                SampleConfig(rate_limit_rps=250.0),
                actor="bob@example.com",
                notes="raise limit",
            )
            self.assertTrue(v1.published and v2.published)
            self.assertEqual(len(pub.events), 2)
            self.assertEqual(pub.records[1][0], "ledger-entries")
            self.assertEqual(pub.records[1][1].entry.ledger_module_version, dapr_ledger.__version__)

            # Untyped dict ledger works alongside typed ledger
            a1 = await audit_ledger.append(
                "user-1",
                {"action": "login", "ip": "10.0.0.1"},
                actor="auth-service",
                notes="user login",
            )
            self.assertEqual(a1.payload["action"], "login")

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
            ).get_ledger("app_config_ledger", schema=SampleConfig)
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
            ledger = dapr_ledger.get_ledger("order_events")

            pub.fail_next = RuntimeError("dapr unavailable")
            entry = await ledger.append("ord-1", {"status": "paid"}, actor="checkout", notes="paid")
            self.assertFalse(entry.published)

            retried = await ledger.retry_unpublished()
            self.assertEqual(retried, 1)
            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertTrue(latest.published)

    async def test_ledger_reads_support_key_rotation_and_surface_transient_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "k1.pub.pem"
            p2 = Path(tmp) / "k2.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=p1)
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=p2)
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            dapr_ledger.configure(app_id="orders", storage=storage, signer=s1, publisher=pub)
            await dapr_ledger.get_ledger("orders_ledger").append(
                "ord-1", {"total": 10}, actor="svc", notes="v1"
            )

            # Rotate active signing key without key_resolver -> append & read fail closed on v1
            dapr_ledger.configure(app_id="orders", storage=storage, signer=s2, publisher=pub)
            with self.assertRaises(LedgerTamperedError) as append_ctx:
                await dapr_ledger.get_ledger("orders_ledger").append(
                    "ord-1", {"total": 20}, actor="svc", notes="v2"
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
            ledger = dapr_ledger.get_ledger("orders_ledger")
            await ledger.append("ord-1", {"total": 20}, actor="svc", notes="v2")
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
                await dapr_ledger.get_ledger("orders_ledger").get_latest("ord-1")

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
            st_b = UnsafeInMemoryLedgerStorage()
            pub_b = _TrackedPublisher()

            async with LedgerRuntime.create(
                app_id="svc-a", storage=st_a, signer=s_a, publisher=pub_a
            ) as rt_a:
                rt_b = LedgerRuntime.create_unsafe(
                    app_id="svc-b", storage=st_b, signer=s_b, publisher=pub_b
                )
                l_a = rt_a.get_ledger("cfg", schema=SampleConfig)
                l_b = rt_b.get_ledger("cfg")

                e_a = await l_a.append(
                    "k1", SampleConfig(rate_limit_rps=50.0), actor="alice", notes="a"
                )
                e_b = await l_b.append_unsafe("k1", {"other": True}, actor="bob", notes="b")
                self.assertEqual(e_a.app_id, "svc-a")
                self.assertEqual(e_b.app_id, "svc-b")
                await rt_b.close()

            # Caller-injected storage and publisher are NOT closed by runtime.close()
            self.assertFalse(st_a.closed)
            self.assertFalse(pub_a.closed)
            self.assertFalse(pub_b.closed)
            with self.assertRaises(LedgerNotConfiguredError):
                rt_a.get_ledger("cfg")


if __name__ == "__main__":
    unittest.main()
