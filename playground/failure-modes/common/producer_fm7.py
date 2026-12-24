from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2
from pydantic import BaseModel

from dapr_ledger import (
    DaprEventPublisher,
    DaprStateLedgerStorage,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.signing import SignerKeyResolver

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.fm7")


class OrderV1(BaseModel):
    stream: str
    order_id: int
    amount: int


class OrderV2Strict(BaseModel):
    """Misconfigured v2 model: required field without default breaks reading v1 entries."""

    stream: str
    order_id: int
    amount: int
    currency: str


class OrderV2Compat(BaseModel):
    """Compatible v2 model: optional field with default parses v1 and v2 entries cleanly."""

    stream: str
    order_id: int
    amount: int
    currency: str = "USD"


_SCHEMA_MAP: dict[str, type[BaseModel]] = {
    "v1": OrderV1,
    "v2_strict": OrderV2Strict,
    "v2_compat": OrderV2Compat,
}


def load_producer_mode(config_path: Path) -> dict[str, str]:
    """Load FM7 producer mode configuration or return safe v1 defaults."""
    if config_path.is_file():
        data = json.loads(config_path.read_text(encoding="utf-8"))
        return {
            "signing_key_path": str(data.get("signing_key_path", "/data/keys/producer.pem")),
            "key_resolver": str(data.get("key_resolver", "directory")),
            "schema_mode": str(data.get("schema_mode", "v1")),
        }
    return {
        "signing_key_path": "/data/keys/producer.pem",
        "key_resolver": "directory",
        "schema_mode": "v1",
    }


def _build_key_resolver(
    mode: str, *, signer: LocalSigner, public_keys_dir: Path
) -> SignerKeyResolver | LocalPemKeyResolver:
    if mode == "single":
        return SignerKeyResolver(signer)
    if mode == "directory":
        return LocalPemKeyResolver(key_path=public_keys_dir)
    raise ValueError(f"Unsupported key_resolver mode: {mode!r}")


async def _wait_for_dapr(dapr_http_url: str, *, attempts: int = 30, delay: float = 1.0) -> None:
    url = f"{dapr_http_url.rstrip('/')}/v1.0/healthz/outbound"
    async with httpx2.AsyncClient(timeout=2.0) as client:
        for attempt in range(1, attempts + 1):
            try:
                resp = await client.get(url)
                if 200 <= resp.status_code < 300:
                    return
            except Exception as exc:
                if attempt == attempts:
                    raise RuntimeError(f"Dapr sidecar not ready at {url}: {exc}") from exc
            await asyncio.sleep(delay)
    raise RuntimeError(f"Dapr sidecar not ready at {url}")


async def seed_orders(
    *,
    dapr_http_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    signing_key_path: Path,
    public_keys_dir: Path,
) -> dict[str, Any]:
    """Seed 2 OrderV1 entries signed with the initial producer key."""
    signer = LocalSigner(signing_key_path)
    storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_http_url)
    publisher = DaprEventPublisher(dapr_http_url=dapr_http_url, pubsub_name="pubsub")
    runtime = None
    try:
        resolver = LocalPemKeyResolver(key_path=public_keys_dir)
        runtime = LedgerRuntime.create(
            app_id=app_id,
            storage=storage,
            signer=signer,
            publisher=publisher,
            topic="ledger-entries",
            key_resolver=resolver,
            background_worker=False,
        )
        ledger = runtime.get_ledger(ledger_id, OrderV1, stream_key="stream")
        e1 = await ledger.append(
            OrderV1(stream=stream, order_id=1, amount=100),
            actor="fm7-seed@example.com",
            notes="FM7 seed v1 order 1",
        )
        e2 = await ledger.append(
            OrderV1(stream=stream, order_id=2, amount=200),
            actor="fm7-seed@example.com",
            notes="FM7 seed v1 order 2",
        )
        await ledger.flush()
        return {
            "stream": stream,
            "seeded_versions": [e1.version, e2.version],
            "key_id": signer.key_id,
        }
    finally:
        if runtime is not None:
            await runtime.close()
        await publisher.close()
        await storage.close()


async def check_once(
    *,
    dapr_http_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    config_path: Path,
    public_keys_dir: Path,
) -> tuple[int, dict[str, Any]]:
    """Run safe reads under current FM7 mode; also probe both fault dimensions if misconfigured."""
    mode = load_producer_mode(config_path)
    signer = LocalSigner(mode["signing_key_path"])
    storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_http_url)
    try:
        schema_cls = _SCHEMA_MAP[mode["schema_mode"]]
        resolver = _build_key_resolver(
            mode["key_resolver"], signer=signer, public_keys_dir=public_keys_dir
        )

        report: dict[str, Any] = {
            "mode": mode,
            "stream": stream,
            "checks": {},
        }
        exit_code = 0

        async def _probe(
            probe_resolver: SignerKeyResolver | LocalPemKeyResolver, probe_schema: type[BaseModel]
        ) -> dict[str, Any]:
            rt = LedgerRuntime.create(
                app_id=app_id,
                storage=storage,
                signer=signer,
                key_resolver=probe_resolver,
                background_worker=False,
            )
            try:
                ledger = rt.get_ledger(ledger_id, probe_schema, stream_key="stream")
                hist = await ledger.get_history(stream)
                return {"ok": True, "count": len(hist)}
            except LedgerTamperedError as exc:
                return {"ok": False, "error": type(exc).__name__, "reasons": list(exc.reasons)}
            finally:
                await rt.close()

        primary = await _probe(resolver, schema_cls)
        report["checks"]["configured"] = primary
        if not primary["ok"]:
            exit_code = 2

        if mode["key_resolver"] == "single":
            report["checks"]["key_resolver_probe"] = await _probe(
                SignerKeyResolver(signer), OrderV1
            )
        if mode["schema_mode"] == "v2_strict":
            report["checks"]["schema_probe"] = await _probe(
                LocalPemKeyResolver(key_path=public_keys_dir), OrderV2Strict
            )
    finally:
        await storage.close()

    return exit_code, report


async def append_v2_entry(
    *,
    dapr_http_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    config_path: Path,
    public_keys_dir: Path,
) -> dict[str, Any]:
    """Append an OrderV2Compat entry using the active FM7 config."""
    mode = load_producer_mode(config_path)
    signer = LocalSigner(mode["signing_key_path"])
    storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_http_url)
    publisher = DaprEventPublisher(dapr_http_url=dapr_http_url, pubsub_name="pubsub")
    resolver = _build_key_resolver(
        mode["key_resolver"], signer=signer, public_keys_dir=public_keys_dir
    )
    schema_cls = _SCHEMA_MAP[mode["schema_mode"]]
    runtime = LedgerRuntime.create(
        app_id=app_id,
        storage=storage,
        signer=signer,
        publisher=publisher,
        topic="ledger-entries",
        key_resolver=resolver,
        background_worker=False,
    )
    try:
        ledger = runtime.get_ledger(ledger_id, schema_cls, stream_key="stream")
        entry = await ledger.append(
            OrderV2Compat(stream=stream, order_id=3, amount=350, currency="EUR"),
            actor="fm7-redeployed@example.com",
            notes="FM7 post-fix v2_compat append with rotated key",
        )
        await ledger.flush()
        return {
            "stream": stream,
            "version": entry.version,
            "key_id": entry.key_id,
            "entry_hash": entry.entry_hash,
            "payload": entry.payload.model_dump(mode="json")
            if isinstance(entry.payload, BaseModel)
            else entry.payload,
        }
    finally:
        await runtime.close()
        await publisher.close()
        await storage.close()


async def run_daemon(
    *,
    dapr_http_url: str,
    app_id: str,
    ledger_id: str,
    stream: str,
    config_path: Path,
    public_keys_dir: Path,
    interval: float,
) -> None:
    await _wait_for_dapr(dapr_http_url)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    mode = load_producer_mode(config_path)
    signer = LocalSigner(mode["signing_key_path"])
    storage = DaprStateLedgerStorage(store_name="statestore", dapr_http_url=dapr_http_url)
    publisher = DaprEventPublisher(dapr_http_url=dapr_http_url, pubsub_name="pubsub")
    resolver = _build_key_resolver(
        mode["key_resolver"], signer=signer, public_keys_dir=public_keys_dir
    )
    schema_cls = _SCHEMA_MAP[mode["schema_mode"]]
    runtime = LedgerRuntime.create(
        app_id=app_id,
        storage=storage,
        signer=signer,
        publisher=publisher,
        topic="ledger-entries",
        key_resolver=resolver,
        background_worker=True,
    )
    try:
        hb_ledger = runtime.get_ledger(ledger_id, stream_key="stream")
        check_ledger = runtime.get_ledger(ledger_id, schema_cls, stream_key="stream")
        seq = 0
        while not stop_event.is_set():
            seq += 1
            try:
                entry = await hb_ledger.append(
                    {
                        "stream": "heartbeat",
                        "seq": seq,
                        "ts": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    },
                    actor="fm7-producer@example.com",
                    notes=f"fm7 heartbeat #{seq}",
                )
                logger.info("Heartbeat v%d signed with %s", entry.version, entry.key_id)
            except Exception:
                logger.exception("Heartbeat append error")

            try:
                hist = await check_ledger.get_history(stream)
                if hist:
                    logger.info("Safe read on %s OK (%d entries)", stream, len(hist))
            except LedgerTamperedError as exc:
                logger.error("False tamper alarm on %s: %s", stream, exc.reasons)

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass
    finally:
        await runtime.close()
        await publisher.close()
        await storage.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="FM7 configurable producer and verifier")
    parser.add_argument("--seed", action="store_true", help="Seed 2 OrderV1 entries")
    parser.add_argument("--check-once", action="store_true", help="Verify stream once and exit")
    parser.add_argument("--append-v2", action="store_true", help="Append OrderV2Compat entry")
    parser.add_argument("--stream", default=os.getenv("FM7_STREAM", "orders-fm7"))
    parser.add_argument(
        "--config-path",
        type=Path,
        default=Path(os.getenv("FM7_CONFIG_PATH", "/data/config/producer_mode.json")),
    )
    parser.add_argument(
        "--public-keys-dir",
        type=Path,
        default=Path(os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys")),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    dapr_http_url = os.getenv("DAPR_HTTP_URL", "http://producer-dapr:3500").rstrip("/")
    app_id = os.getenv("DAPR_APP_ID", "playground-producer")
    ledger_id = os.getenv("LEDGER_ID", "demo_ledger")
    interval = float(os.getenv("PRODUCER_INTERVAL_SECONDS", "5.0"))

    if args.seed:
        out = asyncio.run(
            seed_orders(
                dapr_http_url=dapr_http_url,
                app_id=app_id,
                ledger_id=ledger_id,
                stream=args.stream,
                signing_key_path=Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/producer.pem")),
                public_keys_dir=args.public_keys_dir,
            )
        )
        print(json.dumps(out, indent=2))
        return 0

    if args.check_once:
        rc, out = asyncio.run(
            check_once(
                dapr_http_url=dapr_http_url,
                app_id=app_id,
                ledger_id=ledger_id,
                stream=args.stream,
                config_path=args.config_path,
                public_keys_dir=args.public_keys_dir,
            )
        )
        print(json.dumps(out, indent=2))
        return rc

    if args.append_v2:
        out = asyncio.run(
            append_v2_entry(
                dapr_http_url=dapr_http_url,
                app_id=app_id,
                ledger_id=ledger_id,
                stream=args.stream,
                config_path=args.config_path,
                public_keys_dir=args.public_keys_dir,
            )
        )
        print(json.dumps(out, indent=2))
        return 0

    asyncio.run(
        run_daemon(
            dapr_http_url=dapr_http_url,
            app_id=app_id,
            ledger_id=ledger_id,
            stream=args.stream,
            config_path=args.config_path,
            public_keys_dir=args.public_keys_dir,
            interval=interval,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
