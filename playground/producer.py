from __future__ import annotations

import asyncio
import logging
import os
import signal
from datetime import UTC, datetime

import httpx2

import dapr_ledger
from dapr_ledger import DaprStateLedgerStorage, LocalSigner

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.producer")


async def wait_for_dapr(dapr_http_url: str, *, attempts: int = 30, delay: float = 1.0) -> None:
    """Wait until the Dapr sidecar outbound health endpoint is ready."""
    url = f"{dapr_http_url.rstrip('/')}/v1.0/healthz/outbound"
    async with httpx2.AsyncClient(timeout=2.0) as client:
        for attempt in range(1, attempts + 1):
            try:
                resp = await client.get(url)
                if 200 <= resp.status_code < 300:
                    logger.info("Dapr sidecar ready at %s", dapr_http_url)
                    return
            except Exception as exc:
                if attempt == attempts:
                    raise RuntimeError(f"Dapr sidecar not ready at {url}: {exc}") from exc
            await asyncio.sleep(delay)
    raise RuntimeError(f"Dapr sidecar not ready at {url}")


async def run_producer() -> None:
    dapr_http_url = os.getenv("DAPR_HTTP_URL", "http://producer-dapr:3500").rstrip("/")
    app_id = os.getenv("DAPR_APP_ID", "playground-producer")
    ledger_id = os.getenv("LEDGER_ID", "demo_ledger")
    stream_key = os.getenv("PRODUCER_STREAM", "heartbeat")
    interval = float(os.getenv("PRODUCER_INTERVAL_SECONDS", "5.0"))
    attest_every = int(os.getenv("PRODUCER_ATTEST_EVERY", "3"))
    statestore = os.getenv("DAPR_STATESTORE_NAME", "statestore")
    pubsub = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
    topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
    key_path = os.getenv("SIGNING_KEY_PATH", "/data/keys/producer.pem")

    await wait_for_dapr(dapr_http_url)

    storage = DaprStateLedgerStorage(store_name=statestore, dapr_http_url=dapr_http_url)
    signer = LocalSigner(key_path)
    dapr_ledger.configure(
        app_id=app_id,
        storage=storage,
        signer=signer,
        pubsub=pubsub,
        topic=topic,
        dapr_http_url=dapr_http_url,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    try:
        ledger = dapr_ledger.get_ledger(ledger_id)
        drained = await ledger.retry_unpublished()
        if drained:
            logger.info("Drained %d unpublished outbox entries on startup", drained)

        seq = 0
        while not stop_event.is_set():
            seq += 1
            now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            try:
                entry = await ledger.append(
                    stream_key,
                    {"seq": seq, "source": "playground-producer", "ts": now_iso},
                    actor="playground-producer@example.com",
                    notes=f"playground heartbeat #{seq}",
                )
                logger.info(
                    "Appended %s/%s/%s v%d hash=%s published=%s",
                    app_id,
                    ledger_id,
                    stream_key,
                    entry.version,
                    entry.entry_hash[:12],
                    entry.published,
                )
                if attest_every > 0 and seq % attest_every == 0:
                    chunks = await ledger.publish_head_attestation()
                    logger.info("Published head attestation (%d chunk(s))", chunks)
            except Exception:
                logger.exception("Producer loop error on tick %d", seq)

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass
    finally:
        await dapr_ledger.close()
        await storage.close()


if __name__ == "__main__":
    asyncio.run(run_producer())
