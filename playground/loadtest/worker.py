"""Worker replica for the scaled-out load test.

Each worker container runs its own local `daprd` sidecar (RabbitMQ pub/sub) and its own
`LedgerRuntime` backed by MongoDB and Lowkey Vault (`AzureKeyVaultSigner`). It registers with
`coordinator`, receives a disjoint stream slice (`prod-start .. prod-end`), and runs one
async producer loop per stream.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import random
import signal
import socket
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx2
from pymongo import AsyncMongoClient

from dapr_ledger import ConcurrentWriteError, Ledger, LedgerRuntime
from dapr_ledger.azure import AzureKeyVaultSigner
from dapr_ledger.models import StoredLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest.worker")
logging.getLogger("httpx2").setLevel(os.getenv("HTTP_LOG_LEVEL", "WARNING").upper())
logging.getLogger("azure").setLevel(os.getenv("AZURE_LOG_LEVEL", "WARNING").upper())


def utc_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    return float(raw) if raw else default


VALID_PACING = ("poisson", "constant")


@dataclass
class RateState:
    rev: int = -1
    phase: str = "waiting_workers"
    step_index: int = 0
    producer_rps: float = 1.0
    pacing: str = "poisson"
    _wake: asyncio.Event = field(default_factory=asyncio.Event)

    def apply(self, directive: dict[str, Any]) -> None:
        new_rev = int(directive.get("rev", 0))
        if new_rev <= self.rev:
            return
        self.rev = new_rev
        self.phase = str(directive.get("phase") or self.phase)
        self.step_index = int(directive.get("step_index") or 0)
        raw_rps = directive.get("producer_rps")
        if raw_rps is not None:
            rps = float(raw_rps)
            if math.isfinite(rps) and rps > 0:
                self.producer_rps = rps
        raw_pacing = directive.get("pacing")
        if isinstance(raw_pacing, str) and raw_pacing in VALID_PACING:
            self.pacing = raw_pacing
        ev, self._wake = self._wake, asyncio.Event()
        ev.set()

    def wake(self) -> None:
        ev, self._wake = self._wake, asyncio.Event()
        ev.set()

    def next_delay(self, rng: random.Random) -> float:
        if self.pacing == "constant":
            return 1.0 / self.producer_rps
        return rng.expovariate(self.producer_rps)

    async def wait(self, timeout: float) -> bool:
        if timeout <= 0:
            return False
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=timeout)
        except TimeoutError:
            return False
        return True


@dataclass
class StepDelta:
    step_index: int
    appended: int = 0
    errors: int = 0
    conflicts: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "appended": self.appended,
            "errors": self.errors,
            "conflicts": self.conflicts,
            "latencies_ms": self.latencies_ms,
        }


@dataclass
class ProducerState:
    index: int
    stream: str
    appended: int = 0
    errors: int = 0
    conflicts: int = 0
    first_version: int | None = None
    last_version: int | None = None
    last_seq: int = 0
    last_error: str | None = None
    needs_resync: bool = True

    def to_json(self) -> dict[str, Any]:
        return {
            "stream": self.stream,
            "appended": self.appended,
            "errors": self.errors,
            "conflicts": self.conflicts,
            "first_version": self.first_version,
            "last_version": self.last_version,
            "last_seq": self.last_seq,
            "last_error": self.last_error,
        }


class LocalDaprd:
    """Manages a local `daprd` sidecar process inside the worker container."""

    def __init__(self, app_id: str, components_path: str, http_port: int = 3500) -> None:
        self.app_id = app_id
        self.components_path = components_path
        self.http_port = http_port
        self.proc: subprocess.Popen[bytes] | None = None

    async def start(self, timeout_seconds: float = 30.0) -> None:
        cmd = [
            "/usr/local/bin/daprd",
            "--app-id",
            self.app_id,
            "--dapr-http-port",
            str(self.http_port),
            "--dapr-grpc-port",
            "50001",
            "--resources-path",
            self.components_path,
            "--log-level",
            os.getenv("DAPR_LOG_LEVEL", "warn"),
        ]
        self.proc = subprocess.Popen(cmd)  # noqa: S603
        url = f"http://127.0.0.1:{self.http_port}/v1.0/healthz/outbound"
        deadline = time.monotonic() + timeout_seconds
        async with httpx2.AsyncClient(timeout=2.0) as client:
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"daprd exited prematurely with code {self.proc.returncode}")
                try:
                    resp = await client.get(url)
                    if 200 <= resp.status_code < 300:
                        logger.info("Local daprd ready on :%d", self.http_port)
                        return
                except Exception as exc:
                    logger.debug("Waiting for local daprd: %s", exc)
                await asyncio.sleep(0.5)
        raise RuntimeError(f"Local daprd did not become ready within {timeout_seconds}s")

    async def stop(self) -> None:
        if self.proc is None or self.proc.poll() is not None:
            return
        with contextlib.suppress(Exception):
            async with httpx2.AsyncClient(timeout=3.0) as client:
                await client.post(f"http://127.0.0.1:{self.http_port}/v1.0/shutdown")
        try:
            await asyncio.to_thread(self.proc.wait, timeout=10.0)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                await asyncio.to_thread(self.proc.wait, timeout=5.0)
            if self.proc.poll() is None:
                self.proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    await asyncio.to_thread(self.proc.wait, timeout=5.0)


class Worker:
    def __init__(self) -> None:
        self.coordinator_url = os.getenv("COORDINATOR_URL", "http://coordinator:8090").rstrip("/")
        self.app_id = os.getenv("DAPR_APP_ID", "loadtest-producer")
        self.ledger_id = os.getenv("LEDGER_ID", "load_ledger")
        self.mongo_uri = os.getenv("MONGO_URI", "mongodb://mongo:27017")
        self.mongo_db = os.getenv("MONGO_DB", "dapr_ledger_loadtest")
        self.vault_url = os.getenv("KEY_VAULT_URL", "https://loadtest.vault.azure.net")
        self.vault_key_name = os.getenv("KEY_VAULT_KEY_NAME", "loadtest-es256")
        self.pubsub = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        self.topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
        self.dapr_port = int(os.getenv("DAPR_HTTP_PORT", "3500"))
        self.outbox_interval = env_float("LOADTEST_OUTBOX_INTERVAL_SECONDS", 5.0)
        self.attest_interval = env_float("LOADTEST_ATTEST_INTERVAL_SECONDS", 30.0)
        self.drain_timeout = env_float("LOADTEST_DRAIN_TIMEOUT_SECONDS", 60.0)
        self.worker_id = os.getenv("WORKER_ID") or socket.gethostname()
        self.boot_id = uuid.uuid4().hex[:8]

        self.rate = RateState()
        self.run_id = ""
        self.producers: list[ProducerState] = []
        self._pending_deltas: dict[int, StepDelta] = {}
        self._report_seq = 0
        self._stop_signal = asyncio.Event()

    def _delta(self, step_index: int) -> StepDelta:
        d = self._pending_deltas.get(step_index)
        if d is None:
            d = StepDelta(step_index=step_index)
            self._pending_deltas[step_index] = d
        return d

    async def _register(self, client: httpx2.AsyncClient) -> dict[str, Any]:
        while not self._stop_signal.is_set():
            try:
                resp = await client.post(
                    f"{self.coordinator_url}/register",
                    json={"worker_id": self.worker_id, "boot_id": self.boot_id},
                )
                resp.raise_for_status()
                return resp.json()
            except Exception as exc:
                logger.info("Waiting for coordinator (%s)...", type(exc).__name__)
                await asyncio.sleep(1.0)
        raise RuntimeError("Worker stopped before registering")

    async def _sync_seq(self, storage: MongoLedgerStorage, state: ProducerState) -> None:
        latest = await storage.get_latest(self.ledger_id, state.stream)
        if latest is None:
            state.last_seq = 0
        else:
            data = (
                latest.model_dump(mode="json") if isinstance(latest, StoredLedgerEntry) else latest
            )
            payload = data.get("payload")
            if isinstance(payload, dict) and payload.get("run_id") == self.run_id:
                seq = payload.get("seq")
                if isinstance(seq, int):
                    state.last_seq = seq
            else:
                state.last_seq = 0
        state.needs_resync = False

    async def _producer_loop(
        self, storage: MongoLedgerStorage, ledger: Ledger[Any], state: ProducerState
    ) -> None:
        rng = random.Random()  # noqa: S311 - timing jitter only
        loop = asyncio.get_running_loop()
        while self.rate.phase == "waiting_workers" and not self._stop_signal.is_set():
            await self.rate.wait(0.5)
        due = loop.time() + rng.uniform(0, max(0.05, 1.0 / self.rate.producer_rps))

        while self.rate.phase not in ("stopping", "finished") and not self._stop_signal.is_set():
            if await self.rate.wait(due - loop.time()):
                if self.rate.phase in ("stopping", "finished") or self._stop_signal.is_set():
                    break
                due = loop.time() + self.rate.next_delay(rng)
                continue
            started = loop.time()
            await self._append_once(storage, ledger, state)
            due = max(loop.time(), started + self.rate.next_delay(rng))

    async def _append_once(
        self, storage: MongoLedgerStorage, ledger: Ledger[Any], state: ProducerState
    ) -> None:
        if state.needs_resync:
            try:
                await self._sync_seq(storage, state)
            except Exception as exc:
                state.errors += 1
                state.last_error = f"{type(exc).__name__}: {exc}"
                self._delta(self.rate.step_index).errors += 1
                return

        step_idx = self.rate.step_index
        seq = state.last_seq + 1
        t0 = time.perf_counter()
        try:
            entry = await ledger.append(
                {
                    "stream": state.stream,
                    "producer": state.index,
                    "worker": self.worker_id,
                    "run_id": self.run_id,
                    "seq": seq,
                    "step": step_idx,
                    "ts": utc_iso(),
                },
                actor=f"{state.stream}@loadtest.example.com",
                notes=f"loadtest {self.run_id} {state.stream} #{seq}",
            )
        except ConcurrentWriteError as exc:
            state.conflicts += 1
            state.errors += 1
            state.last_error = f"ConcurrentWriteError: {exc}"
            state.needs_resync = True
            d = self._delta(step_idx)
            d.conflicts += 1
            d.errors += 1
            return
        except Exception as exc:
            state.errors += 1
            state.last_error = f"{type(exc).__name__}: {exc}"
            state.needs_resync = True
            self._delta(step_idx).errors += 1
            logger.warning("%s append #%d failed: %s", state.stream, seq, exc)
            return

        ms = (time.perf_counter() - t0) * 1000
        d = self._delta(step_idx)
        d.appended += 1
        d.latencies_ms.append(ms)
        state.appended += 1
        state.last_seq = seq
        if state.first_version is None:
            state.first_version = entry.version
        state.last_version = entry.version

    async def _poll_directives(self, client: httpx2.AsyncClient) -> None:
        while self.rate.phase not in ("stopping", "finished") and not self._stop_signal.is_set():
            try:
                resp = await client.get(
                    f"{self.coordinator_url}/directive",
                    params={"since": self.rate.rev, "timeout": 5},
                    timeout=10.0,
                )
                resp.raise_for_status()
                self.rate.apply(resp.json())
            except Exception as exc:
                logger.warning("Directive poll error: %s", exc)
                await asyncio.sleep(1.0)

    async def _send_report(
        self,
        client: httpx2.AsyncClient,
        *,
        final: bool = False,
        drain: dict[str, Any] | None = None,
    ) -> None:
        self._report_seq += 1
        deltas = self._pending_deltas
        self._pending_deltas = {}
        payload: dict[str, Any] = {
            "worker_id": self.worker_id,
            "boot_id": self.boot_id,
            "report_seq": self._report_seq,
            "final": final,
            "step_deltas": [d.to_json() for d in deltas.values()],
            "per_producer": [p.to_json() for p in self.producers],
        }
        if drain is not None:
            payload["drain"] = drain
        try:
            resp = await client.post(f"{self.coordinator_url}/report", json=payload, timeout=5.0)
            resp.raise_for_status()
        except Exception as exc:
            # Put unsent deltas back so the next report still delivers them.
            for idx, d in deltas.items():
                cur = self._delta(idx)
                cur.appended += d.appended
                cur.errors += d.errors
                cur.conflicts += d.conflicts
                cur.latencies_ms = d.latencies_ms + cur.latencies_ms
            if final:
                logger.warning("Final report failed: %s", exc)

    async def _report_loop(self, client: httpx2.AsyncClient) -> None:
        while self.rate.phase not in ("stopping", "finished") and not self._stop_signal.is_set():
            await asyncio.sleep(2.0)
            await self._send_report(client)

    async def _drain_outbox(
        self, storage: MongoLedgerStorage, ledger: Ledger[Any]
    ) -> dict[str, Any]:
        deadline = time.monotonic() + self.drain_timeout
        drained = False
        remaining = -1
        while True:
            try:
                drained = await ledger.flush()
                remaining = len(await storage.list_unpublished(self.ledger_id))
            except Exception as exc:
                logger.warning("Outbox drain attempt failed: %s", exc)
            if remaining == 0 or time.monotonic() >= deadline:
                break
            await asyncio.sleep(1.0)
        return {"drained": drained, "remaining_unpublished": remaining}

    async def run(self) -> int:
        loop = asyncio.get_running_loop()

        def _request_stop() -> None:
            self._stop_signal.set()
            self.rate.wake()

        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, _request_stop)

        daprd: LocalDaprd | None = None
        mongo_client: AsyncMongoClient[dict[str, Any]] | None = None
        signer: AzureKeyVaultSigner | None = None
        runtime: LedgerRuntime | None = None
        try:
            if os.getenv("SKIP_LOCAL_DAPRD", "0") != "1":
                daprd = LocalDaprd(
                    app_id=self.app_id,
                    components_path=os.getenv("DAPR_COMPONENTS_PATH", "/components"),
                    http_port=self.dapr_port,
                )
                await daprd.start()

            mongo_client = AsyncMongoClient(self.mongo_uri)
            storage = MongoLedgerStorage(mongo_client[self.mongo_db], auto_create_indexes=True)
            signer = AzureKeyVaultSigner(vault_url=self.vault_url, key_name=self.vault_key_name)
            runtime = LedgerRuntime.create(
                app_id=self.app_id,
                storage=storage,
                signer=signer,
                pubsub=self.pubsub,
                topic=self.topic,
                dapr_http_url=f"http://127.0.0.1:{self.dapr_port}",
                outbox_interval=self.outbox_interval if self.outbox_interval > 0 else None,
                attest_interval=self.attest_interval if self.attest_interval > 0 else None,
                background_worker=self.outbox_interval > 0 or self.attest_interval > 0,
            )
            ledger = runtime.get_ledger(self.ledger_id, stream_key="stream")

            async with httpx2.AsyncClient(timeout=10.0) as client:
                reg = await self._register(client)
                self.run_id = reg["run_id"]
                self.rate.apply(reg["directive"])
                if self.rate.phase in ("stopping", "finished"):
                    logger.info("Coordinator already %s; exiting cleanly", self.rate.phase)
                    return 0

                prefix = reg["stream_prefix"]
                start = int(reg["stream_start"])
                count = int(reg["stream_count"])
                self.producers = [
                    ProducerState(index=i, stream=f"{prefix}{i}")
                    for i in range(start, start + count)
                ]
                logger.info(
                    "Worker %s (boot=%s) owning %s%d..%s%d for run %s",
                    self.worker_id,
                    self.boot_id,
                    prefix,
                    start,
                    prefix,
                    start + count - 1,
                    self.run_id,
                )

                poller = asyncio.create_task(self._poll_directives(client))
                reporter = asyncio.create_task(self._report_loop(client))
                prod_tasks = [
                    asyncio.create_task(self._producer_loop(storage, ledger, p), name=p.stream)
                    for p in self.producers
                ]
                try:
                    await asyncio.gather(*prod_tasks, return_exceptions=True)
                finally:
                    for task in prod_tasks:
                        task.cancel()
                    poller.cancel()
                    reporter.cancel()
                    await asyncio.gather(*prod_tasks, poller, reporter, return_exceptions=True)
                drain = await self._drain_outbox(storage, ledger)
                await self._send_report(client, final=True, drain=drain)
                logger.info(
                    "Worker %s finished: appended=%d errors=%d drain=%s",
                    self.worker_id,
                    sum(p.appended for p in self.producers),
                    sum(p.errors for p in self.producers),
                    drain,
                )
            return 0
        finally:
            if runtime is not None:
                with contextlib.suppress(Exception):
                    await runtime.close()
            if signer is not None:
                with contextlib.suppress(Exception):
                    await signer.close()
            if mongo_client is not None:
                with contextlib.suppress(Exception):
                    await mongo_client.close()
            if daprd is not None:
                await daprd.stop()


def main() -> None:
    sys.exit(asyncio.run(Worker().run()))


if __name__ == "__main__":
    main()
