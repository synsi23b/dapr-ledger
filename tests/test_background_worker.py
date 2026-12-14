from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    LedgerNotConfiguredError,
    LedgerRollbackError,
    LedgerRuntime,
    LocalSigner,
)
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402


class _FlakyPublisher(InMemoryEventPublisher):
    def __init__(self) -> None:
        super().__init__()
        self.fail_entries = False
        self.fail_attestations = False

    async def publish(self, topic: str, event: Any) -> None:
        event_type = getattr(event, "event_type", "")
        if event_type == "head_attestation" and self.fail_attestations:
            raise RuntimeError("attestation outage")
        if event_type != "head_attestation" and self.fail_entries:
            raise RuntimeError("pubsub outage")
        await super().publish(topic, event)


class TestProducerBackgroundWorker(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "producer.pem")

    async def asyncTearDown(self) -> None:
        await dapr_ledger.close()
        self._tmp.cleanup()

    async def test_outbox_retry_and_attestation_loops_with_clean_close(self) -> None:
        pub = _FlakyPublisher()
        pub.fail_entries = True
        storage = InMemoryLedgerStorage()
        runtime = LedgerRuntime.create(
            app_id="worker-app",
            storage=storage,
            signer=self.signer,
            publisher=pub,
        )
        orders = runtime.get_ledger("orders")
        entry = await orders.append("s1", {"v": 1}, actor="alice", notes="queued")
        self.assertEqual(entry.version, 1)
        self.assertEqual(len(await storage.list_unpublished("orders")), 1)
        self.assertEqual(len(pub.events), 0)

        worker = runtime.start_background_worker(outbox_interval=0.02, attest_interval=0.02)
        self.assertTrue(worker.is_running)

        # Double start is rejected while running
        with self.assertRaises(RuntimeError):
            runtime.start_background_worker(outbox_interval=0.05, attest_interval=None)

        # Dynamically discovered second ledger after worker started
        audit = runtime.get_ledger("audit")
        await audit.append("a1", {"v": 1}, actor="bob", notes="audit queued")

        # Recover pubsub; worker drains both ledgers and publishes head attestations
        pub.fail_entries = False
        for _ in range(50):
            if worker.stats.retried_published >= 2 and worker.stats.attestations_published >= 2:
                break
            await asyncio.sleep(0.02)

        self.assertGreaterEqual(worker.stats.outbox_ticks, 1)
        self.assertGreaterEqual(worker.stats.attest_ticks, 1)
        self.assertEqual(worker.stats.retried_published, 2)
        self.assertGreaterEqual(len(pub.events), 2)
        self.assertGreaterEqual(len(pub.attestations), 2)

        await runtime.close()
        self.assertFalse(worker.is_running)
        # Idempotent stop
        await worker.stop()

    async def test_error_isolation_async_callback_and_explicit_ledger_ids(self) -> None:
        pub = _FlakyPublisher()
        pub.fail_attestations = True
        storage = InMemoryLedgerStorage()
        runtime = LedgerRuntime.create(
            app_id="worker-app",
            storage=storage,
            signer=self.signer,
            publisher=pub,
        )
        orders = runtime.get_ledger("orders")
        await orders.append("s1", {"v": 1}, actor="alice", notes="v1")
        await orders.append("s1", {"v": 2}, actor="alice", notes="v2")
        # Warm known head to v2, then wipe storage to trigger LedgerRollbackError on attestation
        await orders.get_latest("s1")
        storage._docs["orders"] = [d for d in storage._docs["orders"] if d["version"] == 1]

        seen_errors: list[tuple[str, str, type[Exception]]] = []

        async def _on_err(op: str, ledger_id: str, exc: Exception) -> None:
            seen_errors.append((op, ledger_id, type(exc)))

        async with runtime:
            pub.fail_attestations = False
            worker = runtime.start_background_worker(
                outbox_interval=None,
                attest_interval=0.02,
                ledger_ids=["orders"],
                on_error=_on_err,
            )
            for _ in range(40):
                if seen_errors:
                    break
                await asyncio.sleep(0.02)

            self.assertTrue(worker.is_running)
            self.assertGreaterEqual(worker.stats.errors, 1)
            self.assertEqual(
                seen_errors[0], ("publish_head_attestation", "orders", LedgerRollbackError)
            )
        self.assertFalse(worker.is_running)

    async def test_module_level_helpers_and_validation(self) -> None:
        with self.assertRaises(LedgerNotConfiguredError):
            dapr_ledger.start_background_worker()

        pub = InMemoryEventPublisher()
        dapr_ledger.configure(
            app_id="mod-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
        )
        with self.assertRaises(ValueError):
            dapr_ledger.start_background_worker(outbox_interval=None, attest_interval=None)
        with self.assertRaises(ValueError):
            dapr_ledger.start_background_worker(outbox_interval=0.0)
        with self.assertRaises(ValueError):
            dapr_ledger.start_background_worker(attest_interval=-1.0)
        with self.assertRaises(ValueError):
            dapr_ledger.start_background_worker(ledger_ids=["system.bad"])

        sync_errors: list[str] = []
        worker = dapr_ledger.start_background_worker(
            outbox_interval=0.02,
            attest_interval=None,
            ledger_ids=["billing"],
            on_error=lambda op, lid, exc: sync_errors.append(f"{op}:{lid}:{exc}"),
        )
        self.assertTrue(worker.is_running)
        await dapr_ledger.get_ledger("billing").append("b1", {"n": 1}, actor="a", notes="n1")
        for _ in range(30):
            if worker.stats.outbox_ticks >= 1:
                break
            await asyncio.sleep(0.02)
        self.assertGreaterEqual(worker.stats.outbox_ticks, 1)
        await dapr_ledger.stop_background_worker()
        self.assertFalse(worker.is_running)
        self.assertEqual(sync_errors, [])
        await dapr_ledger.close()


if __name__ == "__main__":
    unittest.main()
