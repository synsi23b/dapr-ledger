from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    InMemoryLedgerStorage,
    LedgerEntryAppendedEvent,
    LedgerNotConfiguredError,
    LedgerTamperedError,
    LocalSigner,
    UnsafeInMemoryLedgerStorage,
    UnsafeStorageError,
)


class SampleConfig(BaseModel):
    enabled: bool = True
    rate_limit_rps: float = 100.0


class RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[tuple[str, LedgerEntryAppendedEvent]] = []
        self.fail_next: Exception | None = None

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        if self.fail_next is not None:
            err = self.fail_next
            self.fail_next = None
            raise err
        self.events.append((topic, event))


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
            pub = RecordingPublisher()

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
            storage = InMemoryLedgerStorage()
            pub = RecordingPublisher()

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
            self.assertEqual(pub.events[1][0], "ledger-entries")
            self.assertEqual(pub.events[1][1].entry.ledger_module_version, dapr_ledger.__version__)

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

            # Simulate out-of-band tampering in storage
            docs = storage.raw_docs("app_config_ledger")
            docs[0]["notes"] = "TAMPERED"

            # Safe reads raise LedgerTamperedError
            with self.assertRaises(LedgerTamperedError) as ctx:
                await cfg_ledger.get_latest("rate-limits")
            self.assertIn("v1:entry_hash_mismatch", ctx.exception.reasons)

            with self.assertRaises(LedgerTamperedError):
                await cfg_ledger.get_history("rate-limits")

            # Unverified reads still return raw stored records without chain replay
            fast = await cfg_ledger.get_latest_unverified("rate-limits")
            assert fast is not None
            self.assertEqual(fast.version, 2)
            self.assertEqual(len(await cfg_ledger.get_history_unverified("rate-limits")), 2)

    async def test_retry_unpublished_after_publish_outage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()
            pub = RecordingPublisher()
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


if __name__ == "__main__":
    unittest.main()
