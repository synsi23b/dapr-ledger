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
            background_worker=False,
        )
        orders = runtime.get_ledger("orders", stream_key="stream_key")
        entry = await orders.append({"v": 1}, actor="alice", notes="queued", stream_key="s1")
        self.assertEqual(entry.version, 1)
        self.assertEqual(len(await storage.list_unpublished("orders")), 1)
        self.assertEqual(len(pub.events), 0)

        worker = runtime.start_background_worker(outbox_interval=0.02, attest_interval=0.02)
        self.assertTrue(worker.is_running)

        # Double start is rejected while running
        with self.assertRaises(RuntimeError):
            runtime.start_background_worker(outbox_interval=0.05, attest_interval=None)

        # Dynamically discovered second ledger after worker started
        audit = runtime.get_ledger("audit", stream_key="stream_key")
        await audit.append({"v": 1}, actor="bob", notes="audit queued", stream_key="a1")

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
            background_worker=False,
        )
        orders = runtime.get_ledger("orders", stream_key="stream_key")
        await orders.append({"v": 1}, actor="alice", notes="v1", stream_key="s1")
        await orders.append({"v": 2}, actor="alice", notes="v2", stream_key="s1")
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
            background_worker=False,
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
        await dapr_ledger.get_ledger("billing", stream_key="stream_key").append(
            {"n": 1}, actor="a", notes="n1", stream_key="b1"
        )
        for _ in range(30):
            if worker.stats.outbox_ticks >= 1:
                break
            await asyncio.sleep(0.02)
        self.assertGreaterEqual(worker.stats.outbox_ticks, 1)
        await dapr_ledger.stop_background_worker()
        self.assertFalse(worker.is_running)
        self.assertEqual(sync_errors, [])
        await dapr_ledger.close()

    async def test_opt_out_default_runs_startup_drain_before_attestation(self) -> None:
        class _RecordingPublisher(InMemoryEventPublisher):
            def __init__(self) -> None:
                super().__init__()
                self.order: list[str] = []

            async def publish(self, topic: str, event: Any) -> None:
                self.order.append(getattr(event, "event_type", ""))
                await super().publish(topic, event)

        # Seed an unpublished entry from a simulated prior crash before runtime starts
        storage = InMemoryLedgerStorage()
        seed_pub = _FlakyPublisher()
        seed_pub.fail_entries = True
        seed_rt = LedgerRuntime.create(
            app_id="worker-app",
            storage=storage,
            signer=self.signer,
            publisher=seed_pub,
            background_worker=False,
        )
        await seed_rt.get_ledger("orders", stream_key="stream_key").append(
            {"v": 1}, actor="alice", notes="crash", stream_key="s1"
        )
        self.assertEqual(len(await storage.list_unpublished("orders")), 1)
        await seed_rt.close()

        pub = _RecordingPublisher()
        runtime = LedgerRuntime.create(
            app_id="worker-app",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            outbox_interval=60.0,
            attest_interval=60.0,
        )
        worker = runtime.background_worker
        assert worker is not None
        self.assertTrue(worker.is_running)

        orders = runtime.get_ledger("orders", stream_key="stream_key")
        self.assertIsNotNone(orders)
        for _ in range(50):
            if worker.stats.outbox_ticks >= 1 and worker.stats.attest_ticks >= 1:
                break
            await asyncio.sleep(0.01)

        self.assertEqual(worker.stats.retried_published, 1)
        self.assertEqual(worker.stats.attestations_published, 1)
        self.assertEqual(len(await storage.list_unpublished("orders")), 0)
        self.assertEqual(pub.order, ["ledger_entry_appended", "head_attestation"])

        # Dynamically added second ledger also runs immediate startup pass
        audit = runtime.get_ledger("audit", stream_key="stream_key")
        self.assertIsNotNone(audit)
        for _ in range(50):
            if worker.stats.outbox_ticks >= 2 and worker.stats.attest_ticks >= 2:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(worker.stats.attestations_published, 2)
        await runtime.close()
        self.assertFalse(worker.is_running)
        self.assertIsNone(runtime.background_worker)

    def test_lazy_autostart_from_sync_configure_and_no_restart_after_stop(self) -> None:
        # Step 1: Sync configuration outside any running event loop
        pub = InMemoryEventPublisher()
        storage = InMemoryLedgerStorage()
        runtime = LedgerRuntime.create(
            app_id="sync-app",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            outbox_interval=60.0,
            attest_interval=60.0,
        )
        ledger = runtime.get_ledger("orders", stream_key="stream_key")
        self.assertIsNone(runtime.background_worker)

        async def _run_activity() -> None:
            await ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="s1")
            worker = runtime.background_worker
            assert worker is not None
            self.assertTrue(worker.is_running)
            for _ in range(50):
                if worker.stats.attest_ticks >= 1:
                    break
                await asyncio.sleep(0.01)
            self.assertEqual(worker.stats.attestations_published, 1)

            # Stopping explicitly must not auto-restart on later Ledger calls
            await runtime.stop_background_worker()
            self.assertFalse(worker.is_running)
            await ledger.append({"v": 2}, actor="alice", notes="v2", stream_key="s1")
            self.assertIsNone(runtime.background_worker)
            await runtime.close()

        asyncio.run(_run_activity())

        # Step 2: Sync configuration started cleanly via async with runtime:
        pub2 = InMemoryEventPublisher()
        runtime2 = LedgerRuntime.create(
            app_id="sync-ctx-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub2,
            outbox_interval=60.0,
            attest_interval=60.0,
        )
        ledger2 = runtime2.get_ledger("orders", stream_key="stream_key")
        self.assertIsNone(runtime2.background_worker)

        async def _run_ctx() -> None:
            async with runtime2:
                worker2 = runtime2.background_worker
                assert worker2 is not None
                self.assertTrue(worker2.is_running)
                await ledger2.append({"v": 1}, actor="alice", notes="ctx", stream_key="s1")
            self.assertIsNone(runtime2.background_worker)

        asyncio.run(_run_ctx())

    async def test_opt_out_modes_run_on_start_false_and_get_background_worker(self) -> None:
        # background_worker=False
        rt_disabled = LedgerRuntime.create(
            app_id="off-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            background_worker=False,
        )
        self.assertIsNone(rt_disabled.background_worker)
        await rt_disabled.get_ledger("orders", stream_key="stream_key").append(
            {"v": 1}, actor="a", notes="n1", stream_key="s1"
        )
        self.assertIsNone(rt_disabled.background_worker)
        await rt_disabled.close()

        # outbox_interval=None, attest_interval=None
        rt_no_loops = LedgerRuntime.create(
            app_id="noloop-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            outbox_interval=None,
            attest_interval=None,
        )
        self.assertIsNone(rt_no_loops.background_worker)
        await rt_no_loops.get_ledger("orders", stream_key="stream_key").append(
            {"v": 1}, actor="a", notes="n1", stream_key="s1"
        )
        self.assertIsNone(rt_no_loops.background_worker)
        await rt_no_loops.close()

        # run_on_start=False delays first tick until interval elapses
        pub_delayed = InMemoryEventPublisher()
        rt_delayed = LedgerRuntime.create(
            app_id="delayed-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub_delayed,
            outbox_interval=0.05,
            attest_interval=0.05,
            run_on_start=False,
        )
        rt_delayed.get_ledger("orders", stream_key="stream_key")
        await asyncio.sleep(0.015)
        w_delayed = rt_delayed.background_worker
        assert w_delayed is not None
        self.assertEqual(w_delayed.stats.outbox_ticks, 0)
        self.assertEqual(w_delayed.stats.attest_ticks, 0)
        for _ in range(50):
            if w_delayed.stats.outbox_ticks >= 1 and w_delayed.stats.attest_ticks >= 1:
                break
            await asyncio.sleep(0.01)
        self.assertGreaterEqual(w_delayed.stats.outbox_ticks, 1)
        self.assertGreaterEqual(w_delayed.stats.attest_ticks, 1)
        await rt_delayed.close()

        # Module-level dapr_ledger.get_background_worker()
        dapr_ledger.configure(
            app_id="mod-default-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            outbox_interval=60.0,
            attest_interval=60.0,
        )
        mod_worker = dapr_ledger.get_background_worker()
        self.assertIsNotNone(mod_worker)
        assert mod_worker is not None
        self.assertTrue(mod_worker.is_running)
        await dapr_ledger.stop_background_worker()
        self.assertIsNone(dapr_ledger.get_background_worker())
        await dapr_ledger.close()
        self.assertIsNone(dapr_ledger.get_background_worker())


if __name__ == "__main__":
    unittest.main()
