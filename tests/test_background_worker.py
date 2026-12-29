from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    DaprStateLedgerStorage,
    Ledger,
    LedgerNotConfiguredError,
    LedgerRollbackError,
    LedgerRuntime,
    LocalSigner,
)
from dapr_ledger._internal import resolve_app_id  # noqa: E402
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
            if len(pub.events) >= 2 and worker.stats.attestations_published >= 2:
                break
            await asyncio.sleep(0.02)

        self.assertGreaterEqual(worker.stats.outbox_ticks, 1)
        self.assertGreaterEqual(worker.stats.attest_ticks, 1)
        self.assertEqual(len(pub.events), 2)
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
        storage.docs["orders"] = [d for d in storage.docs["orders"] if d["version"] == 1]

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

        self.assertEqual(len(pub.events), 1)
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

    async def test_registry_worker_error_callbacks_app_id_and_sync_close_edges(self) -> None:
        # resolve_app_id from env and missing ValueError
        with patch.dict(os.environ, {"DAPR_APP_ID": "env-app"}, clear=False):
            self.assertEqual(resolve_app_id(None), "env-app")
        with patch.dict(os.environ, {"DAPR_APP_ID": "", "APP_ID": ""}, clear=False):
            with self.assertRaisesRegex(ValueError, "app_id is required"):
                resolve_app_id(None)

        # on_error raising inside worker is logged; notify_ledger_registered filters & dedups
        pub = _FlakyPublisher()
        pub.fail_entries = True
        storage = InMemoryLedgerStorage()

        def _raising_on_err(_op: str, _lid: str, _exc: Exception) -> None:
            raise RuntimeError("callback exploded")

        rt = LedgerRuntime.create(
            app_id="cb-app",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            outbox_interval=0.05,
            attest_interval=None,
            worker_on_error=_raising_on_err,
        )
        worker = (
            rt.start_background_worker(
                outbox_interval=0.05,
                attest_interval=None,
                ledger_ids=["only-this"],
                on_error=_raising_on_err,
            )
            if rt.background_worker is None
            else rt.background_worker
        )
        # Filtered ledger_id & already-bootstrapped ledger_id are ignored cleanly
        ignored = rt.get_ledger("other-ledger", stream_key="stream_key")
        worker.notify_ledger_registered(ignored)
        orders = rt.get_ledger("only-this", stream_key="stream_key")
        await orders.append({"v": 1}, actor="a", notes="n1", stream_key="s1")
        worker.notify_ledger_registered(orders)
        with self.assertLogs("dapr_ledger.registry", level="ERROR"):
            await worker._handle_error("flush", "only-this", RuntimeError("outbox err"))

        # _run_tick stops early when stop_event is set
        worker._stop_event.set()
        await worker._run_tick("flush")
        await rt.close()

        # Runtime tracking a pending closing task awaits it on close()
        rt2 = LedgerRuntime.create(
            app_id="close-task-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            background_worker=False,
        )
        done_flag = False

        async def _slow_close() -> None:
            nonlocal done_flag
            await asyncio.sleep(0.01)
            done_flag = True

        rt2._track_task(asyncio.create_task(_slow_close()))
        await rt2.close()
        self.assertTrue(done_flag)

        # Cancelled stop() propagates CancelledError and cancels remaining pending tasks
        rt3 = LedgerRuntime.create(
            app_id="cancel-app",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            outbox_interval=60.0,
            attest_interval=None,
        )
        rt3.get_ledger("orders", stream_key="stream_key")
        w3 = rt3.background_worker
        assert w3 is not None
        with patch("dapr_ledger.registry.asyncio.gather", side_effect=asyncio.CancelledError):
            with self.assertRaises(asyncio.CancelledError):
                await w3.stop()
        # Clean up real tasks
        tasks = w3.cancel_nowait()
        await asyncio.gather(*tasks, return_exceptions=True)

    def test_retire_prev_state_sync_publisher_cleanup_paths(self) -> None:
        # Exercise _retire_prev_state with close_nowait() and fallback close()
        rt = LedgerRuntime.create(
            app_id="sync-retire",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            background_worker=False,
        )
        closed: list[str] = []

        class _SyncNowaitPub:
            def close_nowait(self) -> None:
                closed.append("nowait")

        class _SyncClosePub:
            async def close(self) -> None:
                closed.append("close")

        class _NonAsyncClosePub:
            def close(self) -> None:
                closed.append("sync-close")

        assert rt._config is not None
        rt._config.owns_publisher = True

        # 1) Publisher implementing close_nowait() -> uses it directly without reading _http
        rt._config.publisher = _SyncNowaitPub()  # type: ignore[assignment]
        rt._retire_prev_state(rt._config, None)
        self.assertEqual(closed, ["nowait"])

        # 2) Custom async close() without close_nowait() outside event loop -> asyncio.run
        closed.clear()
        rt._config.publisher = _SyncClosePub()  # type: ignore[assignment]
        rt._retire_prev_state(rt._config, None)
        self.assertEqual(closed, ["close"])

        # 3) Custom sync close() outside event loop -> invoked synchronously
        closed.clear()
        rt._config.publisher = _NonAsyncClosePub()  # type: ignore[assignment]
        rt._retire_prev_state(rt._config, None)
        self.assertEqual(closed, ["sync-close"])

        # 4) Non-callable close -> early return
        rt._config.publisher = SimpleNamespace()  # type: ignore[assignment]
        rt._retire_prev_state(rt._config, None)

        # 5) Inside a running loop, close_nowait() and fallback close() track tasks
        async def _async_checks() -> None:
            class _TaskNowaitPub:
                def close_nowait(self) -> asyncio.Task[None]:
                    async def _close() -> None:
                        closed.append("task-nowait")

                    return asyncio.create_task(_close())

            class _PlainLoopClosePub:
                def close(self) -> None:
                    closed.append("sync-in-loop")

            assert rt._config is not None
            closed.clear()
            rt._config.publisher = _TaskNowaitPub()  # type: ignore[assignment]
            rt._retire_prev_state(rt._config, None)
            rt._config.publisher = _SyncClosePub()  # type: ignore[assignment]
            rt._retire_prev_state(rt._config, None)
            rt._config.publisher = _PlainLoopClosePub()  # type: ignore[assignment]
            rt._retire_prev_state(rt._config, None)
            await asyncio.gather(*list(rt._closing_tasks), return_exceptions=True)
            self.assertEqual(sorted(closed), ["close", "sync-in-loop", "task-nowait"])

        asyncio.run(_async_checks())

    async def test_outbox_wake_backoff_leases_flush_and_drain_on_close(self) -> None:
        sidecar = FakeDaprSidecar()
        dapr_st = DaprStateLedgerStorage("statestore", transport=sidecar.transport())
        try:
            # Validation error on LedgerRuntime
            with self.assertRaisesRegex(ValueError, "lease_ttl"):
                LedgerRuntime.create(
                    app_id="a",
                    storage=dapr_st,
                    signer=self.signer,
                    publisher=InMemoryEventPublisher(),
                    outbox_lease_ttl=-1.0,
                )

            # Explicit flush() and close(drain=True) on LedgerRuntime & module-level API
            mem_drain = InMemoryLedgerStorage()
            pub_drain = InMemoryEventPublisher()
            rt_drain = LedgerRuntime.create(
                app_id="drain-app",
                storage=mem_drain,
                signer=self.signer,
                publisher=pub_drain,
                background_worker=False,
            )
            ld_drain = rt_drain.get_ledger("d_ldg", stream_key="sk")
            await ld_drain.append({"sk": "s1", "n": 1}, actor="a", notes="1")
            await ld_drain.append({"sk": "s1", "n": 2}, actor="a", notes="2")
            self.assertEqual(len(pub_drain.events), 0)
            self.assertTrue(await rt_drain.flush(ledger_ids=["d_ldg", "missing_ldg"]))
            self.assertEqual(len(pub_drain.events), 2)
            await ld_drain.append({"sk": "s1", "n": 3}, actor="a", notes="3")
            await rt_drain.close(drain=True)
            self.assertEqual(len(pub_drain.events), 3)

            dapr_ledger.configure(
                app_id="mod-flush",
                storage=mem_drain,
                signer=self.signer,
                publisher=pub_drain,
                background_worker=False,
            )
            m_ld = dapr_ledger.get_ledger("m_ldg", stream_key="sk")
            await m_ld.append({"sk": "s2", "n": 1}, actor="a", notes="1")
            self.assertTrue(await dapr_ledger.flush())
            await dapr_ledger.close()

            # Outbox wake-on-append with coalescing
            pub = _FlakyPublisher()
            rt_wake = LedgerRuntime.create(
                app_id="wake-app",
                storage=dapr_st,
                signer=self.signer,
                publisher=pub,
                outbox_interval=5.0,
                attest_interval=None,
                run_on_start=False,
            )
            led = rt_wake.get_ledger("wake_ldg", stream_key="sk")
            rt_wake.get_ledger("idle_ldg", stream_key="sk")
            await led.append({"sk": "s1", "n": 1}, actor="a", notes="w1")
            await led.append({"sk": "s1", "n": 2}, actor="a", notes="w2")
            # Immediate return without inline publish
            self.assertEqual(len(pub.events), 0)
            # Wakes promptly (< 1s despite 5s outbox_interval) and coalesces both entries
            for _ in range(50):
                if len(pub.events) >= 2 and not await dapr_st.list_unpublished("wake_ldg"):
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(len(pub.events), 2)
            self.assertEqual(await dapr_st.list_unpublished("wake_ldg"), [])
            # Stopping during coalesce & _run_outbox_tick with stop_event set
            w_wake = rt_wake.background_worker
            assert w_wake is not None
            await rt_wake.stop_background_worker()
            await w_wake._run_outbox_tick(local_only=True)
            await rt_wake.close()

            # Outage backoff: does not spin on wake while broker is failing; recovers after timeout
            pub_bo = _FlakyPublisher()
            pub_bo.fail_entries = True
            rt_bo = LedgerRuntime.create(
                app_id="bo-app",
                storage=dapr_st,
                signer=self.signer,
                publisher=pub_bo,
                outbox_interval=0.08,
                attest_interval=None,
                run_on_start=False,
            )
            led_bo = rt_bo.get_ledger("bo_ldg", stream_key="sk")
            await led_bo.append({"sk": "b1", "n": 1}, actor="a", notes="fail")
            for _ in range(25):
                assert rt_bo.background_worker is not None
                if rt_bo.background_worker.stats.outbox_ticks >= 1:
                    break
                await asyncio.sleep(0.02)
            assert rt_bo.background_worker is not None
            ticks_before = rt_bo.background_worker.stats.outbox_ticks
            # Wake during backoff must not trigger an immediate extra tick
            await led_bo.append({"sk": "b1", "n": 2}, actor="a", notes="still-fail")
            await asyncio.sleep(0.03)
            self.assertLessEqual(rt_bo.background_worker.stats.outbox_ticks, ticks_before + 1)
            pub_bo.fail_entries = False
            for _ in range(40):
                if len(pub_bo.events) >= 2:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(len(pub_bo.events), 2)
            # Timeout (local_only=False) tick recording failure
            pub_bo.fail_entries = True
            await led_bo.append({"sk": "b1", "n": 3}, actor="a", notes="timeout-fail")
            assert rt_bo.background_worker is not None
            self.assertTrue(await rt_bo.background_worker._run_outbox_tick(local_only=False))
            await rt_bo.close()

            # Multi-runtime lease coordination -> 0 duplicate publishes
            st1 = DaprStateLedgerStorage("statestore", transport=sidecar.transport())
            st2 = DaprStateLedgerStorage("statestore", transport=sidecar.transport())
            shared_pub = InMemoryEventPublisher()
            rt1 = LedgerRuntime.create(
                app_id="mw",
                storage=st1,
                signer=self.signer,
                publisher=shared_pub,
                background_worker=False,
            )
            rt2 = LedgerRuntime.create(
                app_id="mw",
                storage=st2,
                signer=self.signer,
                publisher=shared_pub,
                background_worker=False,
            )
            l1 = rt1.get_ledger("mw_ldg", stream_key="sk")
            l2 = rt2.get_ledger("mw_ldg", stream_key="sk")
            for sk in ("x1", "x2", "x3", "x4"):
                await l1.append({"sk": sk, "n": 1}, actor="a", notes="seed")
            results = await asyncio.gather(
                l1.flush(lease_ttl=5.0, use_lease=True),
                l2.flush(lease_ttl=5.0, use_lease=True),
            )
            self.assertEqual(results, [True, True])
            self.assertEqual(len(shared_pub.events), 4)
            # outbox_stream_keys filters which streams each worker drains
            await l1.append({"sk": "y1", "n": 1}, actor="a", notes="only-y1")
            await l1.append({"sk": "y2", "n": 1}, actor="a", notes="only-y2")
            rt1.start_background_worker(
                outbox_interval=0.04,
                attest_interval=None,
                outbox_stream_keys=["y1"],
                run_on_start=True,
            )
            rem: list[Any] = []
            for _ in range(50):
                rem = await st1.list_unpublished("mw_ldg")
                if len(shared_pub.events) >= 5 and [e.stream_key for e in rem] == ["y2"]:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual([e.stream_key for e in rem], ["y2"])  # type: ignore[union-attr]
            await rt1.close()
            await rt2.close()
        finally:
            await dapr_st.close()

    async def test_flush_validation_batch_flush_and_mark_failure(self) -> None:
        sidecar = FakeDaprSidecar()
        dapr_st = DaprStateLedgerStorage("statestore", transport=sidecar.transport())
        pub = InMemoryEventPublisher()
        led = Ledger(
            app_id="rv",
            ledger_id="rv_ldg",
            stream_key="sk",
            storage=dapr_st,
            signer=self.signer,
            publisher=pub,
        )
        for n in range(1, 5):
            await led.append({"sk": "s1", "n": n}, actor="a", notes=f"n{n}")
        # Mid-loop flush with stream_batch_size=2 and use_lease=False
        self.assertTrue(await led.flush(stream_batch_size=2, use_lease=False))
        self.assertEqual(await dapr_st.list_unpublished("rv_ldg"), [])

        # stream_keys with empty remaining returns True early
        self.assertTrue(await led.flush(stream_keys=["s1"]))

        # Mark failure returns False and halts ledger flush for that stream
        await led.append({"sk": "s1", "n": 5}, actor="a", notes="n5")
        await led.append({"sk": "s1", "n": 6}, actor="a", notes="n6")
        with patch.object(dapr_st, "mark_published", side_effect=RuntimeError("mark boom")):
            self.assertFalse(await led.flush(batch_size=1, stream_keys=["s1"]))

        # Runtime flush aggregates False across multiple ledgers without short-circuiting
        mem = InMemoryLedgerStorage()
        mem_pub = _FlakyPublisher()
        rt = LedgerRuntime.create(
            app_id="rt-flush",
            storage=mem,
            signer=self.signer,
            publisher=mem_pub,
            background_worker=False,
        )
        l_bad = rt.get_ledger("bad_ldg", stream_key="sk")
        l_good = rt.get_ledger("good_ldg", stream_key="sk")
        await l_bad.append({"sk": "s1", "n": 1}, actor="a", notes="bad")
        await l_good.append({"sk": "s2", "n": 1}, actor="a", notes="good")
        orig_pub = mem_pub.publish

        async def _fail_bad(topic: str, event: Any) -> None:
            if getattr(getattr(event, "entry", None), "ledger_id", None) == "bad_ldg":
                raise RuntimeError("bad down")
            await orig_pub(topic, event)

        mem_pub.publish = _fail_bad  # type: ignore[method-assign]
        self.assertFalse(await rt.flush())
        self.assertEqual([e.entry.ledger_id for e in mem_pub.events], ["good_ldg"])
        await rt.close()
        await dapr_st.close()

    async def test_background_worker_flush_uses_ledger_flush_and_enforces_policy(self) -> None:
        from dapr_ledger.errors import LedgerPolicyError

        storage = InMemoryLedgerStorage()
        pub = _FlakyPublisher()
        errors: list[tuple[str, str, Exception]] = []
        rt = LedgerRuntime.create(
            app_id="bw-policy",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            background_worker=False,
        )
        ledger = rt.get_ledger("orders", stream_key="sk", on_tamper="continue")
        await ledger.append({"sk": "s1", "n": 1}, actor="a", notes="init")
        worker = rt.start_background_worker(
            outbox_interval=60.0,
            attest_interval=None,
            run_on_start=False,
            on_error=lambda op, lid, exc: errors.append((op, lid, exc)),
        )
        with patch.object(
            ledger._policy_seal,
            "enforce",
            side_effect=LedgerPolicyError("seal mismatch"),
        ) as mock_enforce:
            self.assertTrue(await worker._run_op("flush", ledger))
            mock_enforce.assert_awaited_once()
        self.assertEqual(worker.stats.errors, 1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0][0], "flush")
        self.assertIsInstance(errors[0][2], LedgerPolicyError)
        self.assertEqual(pub.events, [])
        await rt.close()

    async def test_outbox_wake_tracker_and_configure_validation(self) -> None:
        import dapr_ledger.registry as registry_mod

        wake = registry_mod._OutboxWake()
        self.assertEqual(wake.take_target_streams("orders", None, local_only=True), (False, None))
        wake.record("orders", "s1")
        self.assertEqual(
            wake.take_target_streams("orders", ["other"], local_only=True), (False, [])
        )
        wake.record("orders", "s1")
        self.assertEqual(
            wake.take_target_streams("orders", ["s1", "s2"], local_only=True), (True, ["s1"])
        )
        wake.record("orders", "s1")
        self.assertEqual(wake.take_target_streams("orders", None, local_only=False), (True, None))
        LedgerRuntime()._on_entry_appended("orders", "s1")

        orig_cap = registry_mod._MAX_PENDING_STREAMS
        try:
            registry_mod._MAX_PENDING_STREAMS = 1
            wake.record("orders", "s1")
            wake.record("orders", "s2")
            wake.record("orders", "s3")
        finally:
            registry_mod._MAX_PENDING_STREAMS = orig_cap
        self.assertEqual(wake.take_target_streams("orders", None, local_only=True), (True, None))

        stop = asyncio.Event()
        self.assertEqual(await wake.wait(stop, 0.01, allow_wake=False), "timeout")
        wake.record("orders", "s1")
        self.assertEqual(await wake.wait(stop, 1.0, allow_wake=True, coalesce=0.01), "wake")
        self.assertEqual(await wake.wait(stop, 0.01, allow_wake=True), "timeout")

        wake.record("orders", "s1")
        stop_during_coalesce = asyncio.Event()

        async def _set_stop() -> None:
            await asyncio.sleep(0.01)
            stop_during_coalesce.set()

        t = asyncio.create_task(_set_stop())
        self.assertEqual(
            await wake.wait(stop_during_coalesce, 1.0, allow_wake=True, coalesce=0.5),
            "stop",
        )
        await t

        stop.set()
        self.assertEqual(await wake.wait(stop, 1.0, allow_wake=False), "stop")
        self.assertEqual(await wake.wait(stop, 1.0, allow_wake=True), "stop")

        storage = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        with self.assertRaisesRegex(ValueError, "allowed_key_ids"):
            LedgerRuntime.create(
                app_id="cfg-val",
                storage=storage,
                signer=self.signer,
                publisher=pub,
                allowed_key_ids=[],
            )
        for bad_kw in (
            {"outbox_interval": True},
            {"attest_interval": False},
            {"outbox_lease_ttl": True},
            {"snapshot_interval": True},
        ):
            with self.assertRaises(ValueError):
                LedgerRuntime.create(
                    app_id="cfg-val",
                    storage=storage,
                    signer=self.signer,
                    publisher=pub,
                    **bad_kw,  # type: ignore[arg-type]
                )


if __name__ == "__main__":
    unittest.main()
