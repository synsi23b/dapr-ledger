"""Worker replica for the Dapr State (mainline pub-cursor + outbox wave) load test.

All load-test-only scaffolding (local ``daprd`` sidecar, coordinator protocol, drain-scope
toggles, chaos-restart ``seq`` recovery, and shutdown outbox flush) lives in
``worker_test_harness.py`` so this file stays focused on wiring ``LedgerRuntime`` and pacing
``await ledger.append(...)``.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import random
import sys
import time
from datetime import UTC, datetime
from typing import Any

from worker_test_harness import (
    DrainConfig,
    ProducerState,
    WorkerHarness,
    drain_outbox_before_exit,
    env_float,
    env_int,
    local_daprd_sidecar,
)

from dapr_ledger import (
    ConcurrentWriteError,
    DaprEventPublisher,
    DaprStateLedgerStorage,
    Ledger,
    LedgerRuntime,
)
from dapr_ledger.azure import AzureKeyVaultSigner

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest_dapr_store_combined.worker")
logging.getLogger("httpx2").setLevel(os.getenv("HTTP_LOG_LEVEL", "WARNING").upper())
logging.getLogger("azure").setLevel(os.getenv("AZURE_LOG_LEVEL", "WARNING").upper())


class Worker:
    def __init__(self) -> None:
        self.app_id = os.getenv("DAPR_APP_ID", "loadtest-producer")
        self.ledger_id = os.getenv("LEDGER_ID", "load_ledger")
        self.statestore = os.getenv("DAPR_STATESTORE_NAME", "statestore")
        self.vault_url = os.getenv("KEY_VAULT_URL", "https://loadtest.vault.azure.net")
        self.vault_key_name = os.getenv("KEY_VAULT_KEY_NAME", "loadtest-es256")
        self.pubsub = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        self.topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
        self.dapr_port = env_int("DAPR_HTTP_PORT", 3500)
        self.dapr_timeout = env_float("LOADTEST_DAPR_TIMEOUT_SECONDS", 10.0)
        self.publish_timeout = env_float("LOADTEST_PUBLISH_TIMEOUT_SECONDS", 3.0)
        self.outbox_interval = env_float("LOADTEST_OUTBOX_INTERVAL_SECONDS", 1.0)
        self.attest_interval = env_float("LOADTEST_ATTEST_INTERVAL_SECONDS", 30.0)
        self.drain_cfg = DrainConfig.from_env()
        self.harness = WorkerHarness()

    async def _producer_loop(
        self,
        storage: DaprStateLedgerStorage,
        ledger: Ledger[Any],
        state: ProducerState,
    ) -> None:
        rng = random.Random()  # noqa: S311 - timing jitter only
        loop = asyncio.get_running_loop()
        rate = self.harness.rate
        stop = self.harness.stop_signal
        while rate.phase == "waiting_workers" and not stop.is_set():
            await rate.wait(0.5)
        due = loop.time() + rng.uniform(0, max(0.05, 1.0 / rate.producer_rps))

        while rate.phase not in ("stopping", "finished") and not stop.is_set():
            if await rate.wait(due - loop.time()):
                if rate.phase in ("stopping", "finished") or stop.is_set():
                    break
                due = loop.time() + rate.next_delay(rng)
                continue
            started = loop.time()
            await self._append_once(storage, ledger, state)
            due = max(loop.time(), started + rate.next_delay(rng))

    async def _append_once(
        self,
        storage: DaprStateLedgerStorage,
        ledger: Ledger[Any],
        state: ProducerState,
    ) -> None:
        step_idx = self.harness.rate.step_index
        if state.needs_resync and not await self.harness.resync_seq(
            storage, self.ledger_id, state, step_idx
        ):
            return

        seq = state.last_seq + 1
        t0 = time.perf_counter()
        try:
            entry = await ledger.append(
                {
                    "stream": state.stream,
                    "producer": state.index,
                    "worker": self.harness.worker_id,
                    "run_id": self.harness.run_id,
                    "seq": seq,
                    "step": step_idx,
                    "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                },
                actor=f"{state.stream}@loadtest.example.com",
                notes=f"loadtest {self.harness.run_id} {state.stream} #{seq}",
            )
        except ConcurrentWriteError as exc:
            self.harness.record_error(step_idx, state, exc, conflict=True)
            return
        except Exception as exc:
            self.harness.record_error(step_idx, state, exc)
            logger.warning("%s append #%d failed: %s", state.stream, seq, exc)
            return

        latency_ms = (time.perf_counter() - t0) * 1000
        self.harness.record_append(step_idx, state, seq, entry.version, latency_ms)

    async def run(self) -> int:
        self.harness.install_signal_handlers()
        dapr_http_url = f"http://127.0.0.1:{self.dapr_port}"

        async with local_daprd_sidecar(app_id=self.app_id, http_port=self.dapr_port):
            storage = DaprStateLedgerStorage(
                store_name=self.statestore,
                dapr_http_url=dapr_http_url,
                timeout_seconds=self.dapr_timeout,
            )
            publisher = DaprEventPublisher(
                dapr_http_url=dapr_http_url,
                pubsub_name=self.pubsub,
                timeout_seconds=self.publish_timeout,
            )
            signer = AzureKeyVaultSigner(vault_url=self.vault_url, key_name=self.vault_key_name)
            runtime: LedgerRuntime | None = None

            try:
                async with self.harness:
                    if not await self.harness.register():
                        return 0
                    owned_streams = self.harness.owned_streams
                    runtime = LedgerRuntime.create(
                        app_id=self.app_id,
                        storage=storage,
                        signer=signer,
                        publisher=publisher,
                        topic=self.topic,
                        dapr_http_url=dapr_http_url,
                        outbox_interval=self.outbox_interval if self.outbox_interval > 0 else None,
                        attest_interval=self.attest_interval if self.attest_interval > 0 else None,
                        background_worker=self.outbox_interval > 0 or self.attest_interval > 0,
                        **self.drain_cfg.runtime_kwargs(owned_streams),
                    )
                    ledger = runtime.get_ledger(self.ledger_id, stream_key="stream")
                    logger.info(
                        "Worker %s (boot=%s drain_scope=%s) owning %s for %s",
                        self.harness.worker_id,
                        self.harness.boot_id,
                        self.drain_cfg.scope,
                        self.harness.stream_range_label,
                        self.harness.run_id,
                    )

                    poller = asyncio.create_task(self.harness.poll_directives())
                    reporter = asyncio.create_task(self.harness.report_loop())
                    prod_tasks = [
                        asyncio.create_task(self._producer_loop(storage, ledger, p), name=p.stream)
                        for p in self.harness.producers
                    ]
                    try:
                        await asyncio.gather(*prod_tasks, return_exceptions=True)
                    finally:
                        for task in prod_tasks:
                            task.cancel()
                        poller.cancel()
                        reporter.cancel()
                        await asyncio.gather(*prod_tasks, poller, reporter, return_exceptions=True)

                    drain = await drain_outbox_before_exit(
                        storage, ledger, runtime, self.ledger_id, owned_streams, self.drain_cfg
                    )
                    await self.harness.send_report(final=True, drain=drain)
                    appended, errors = self.harness.totals()
                    logger.info(
                        "Worker %s finished: appended=%d errors=%d drain=%s",
                        self.harness.worker_id,
                        appended,
                        errors,
                        drain,
                    )
                return 0
            finally:
                if runtime is not None:
                    with contextlib.suppress(Exception):
                        await runtime.close()
                with contextlib.suppress(Exception):
                    await publisher.close()
                with contextlib.suppress(Exception):
                    await storage.close()
                with contextlib.suppress(Exception):
                    await signer.close()


def main() -> None:
    sys.exit(asyncio.run(Worker().run()))


if __name__ == "__main__":
    main()
