"""timeit benchmark comparing dapr-ledger vs bare MongoDB + Dapr Pub/Sub + local ES256."""

from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import json
import os
import statistics
import tempfile
import timeit
import uuid
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import httpx2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from pymongo import AsyncMongoClient

from dapr_ledger import DaprEventPublisher, Ledger, LocalSigner, __version__
from dapr_ledger.models import LedgerEntryAppendedEvent, LedgerEntryData, StoredLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.signing import SignerKeyResolver
from dapr_ledger.verification import canonical_entry_digest, verify_chain

try:
    from bare_append import bare_append_and_publish
except ImportError:  # pragma: no cover - when imported as playground.benchmark.benchmark
    from playground.benchmark.bare_append import bare_append_and_publish

APP_ID = "bench-producer"
ACTOR = "bench@example.com"
NOTES = "benchmark entry"


async def wait_for_dapr(dapr_http_url: str, *, attempts: int = 30, delay: float = 0.5) -> None:
    """Wait until the Dapr sidecar outbound health endpoint is ready."""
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


def _summarize_rounds(rounds_s: list[float], iterations: int) -> dict[str, Any]:
    per_op_ms = [(sec / iterations) * 1000.0 for sec in rounds_s]
    mean_ms = statistics.mean(per_op_ms)
    return {
        "iterations": iterations,
        "repeats": len(rounds_s),
        "rounds_s": rounds_s,
        "total_s": sum(rounds_s),
        "min_ms": min(per_op_ms),
        "median_ms": statistics.median(per_op_ms),
        "mean_ms": mean_ms,
        "ops_per_sec": 1000.0 / mean_ms if mean_ms > 0 else 0.0,
    }


def _compare(ledger_stats: dict[str, Any], bare_stats: dict[str, Any]) -> dict[str, float]:
    l_med = ledger_stats["median_ms"]
    b_med = bare_stats["median_ms"]
    overhead_ms = l_med - b_med
    overhead_pct = (overhead_ms / b_med * 100.0) if b_med > 0 else 0.0
    ratio = (l_med / b_med) if b_med > 0 else 0.0
    return {
        "overhead_ms": overhead_ms,
        "overhead_pct": overhead_pct,
        "ratio": ratio,
    }


def _time_pair(
    runner: asyncio.Runner,
    coro_factory_ledger: Callable[[], Coroutine[Any, Any, Any]],
    coro_factory_bare: Callable[[], Coroutine[Any, Any, Any]],
    *,
    iterations: int,
    repeats: int,
) -> dict[str, Any]:
    ledger_rounds: list[float] = []
    bare_rounds: list[float] = []
    ledger_timer = timeit.Timer(lambda: runner.run(coro_factory_ledger()))
    bare_timer = timeit.Timer(lambda: runner.run(coro_factory_bare()))

    for r in range(repeats):
        if r % 2 == 0:
            ledger_rounds.append(ledger_timer.timeit(number=iterations))
            bare_rounds.append(bare_timer.timeit(number=iterations))
        else:
            bare_rounds.append(bare_timer.timeit(number=iterations))
            ledger_rounds.append(ledger_timer.timeit(number=iterations))

    ledger_stats = _summarize_rounds(ledger_rounds, iterations)
    bare_stats = _summarize_rounds(bare_rounds, iterations)
    return {
        "dapr_ledger": ledger_stats,
        "bare": bare_stats,
        "diff": _compare(ledger_stats, bare_stats),
    }


def _make_sample_entry(stream_key: str, version: int, prev_hash: str | None) -> dict[str, Any]:
    return {
        "app_id": APP_ID,
        "ledger_id": "bench_db_ledger",
        "ledger_module_version": __version__,
        "stream_key": stream_key,
        "version": version,
        "schema_version": 0,
        "allow_chain_reset": False,
        "actor": ACTOR,
        "notes": NOTES,
        "timestamp": "2026-01-01T00:00:00Z",
        "prev_hash": prev_hash,
        "payload": {"stream": stream_key, "seq": version, "amount": 42, "status": "ok"},
    }


async def _verify_outputs(
    db: Any,
    storage: MongoLedgerStorage,
    signer: LocalSigner,
    stream_key: str,
    expected_count: int,
) -> dict[str, Any]:
    resolver = SignerKeyResolver(signer)
    ledger_docs = await storage.get_history("bench_dapr_ledger", stream_key)
    bare_docs = (
        await db["bench_bare"]
        .find({"stream_key": stream_key}, sort=[("version", 1)])
        .to_list(length=None)
    )
    if len(ledger_docs) != expected_count:
        raise RuntimeError(
            f"Expected {expected_count} docs in bench_dapr_ledger, got {len(ledger_docs)}"
        )
    if len(bare_docs) != expected_count:
        raise RuntimeError(f"Expected {expected_count} docs in bench_bare, got {len(bare_docs)}")

    ledger_checked = await verify_chain(
        ledger_docs,
        key_resolver=resolver,
        expected_app_id=APP_ID,
        expected_ledger_id="bench_dapr_ledger",
        expected_stream_key=stream_key,
    )
    bare_checked = await verify_chain(
        bare_docs,
        key_resolver=resolver,
        expected_app_id=APP_ID,
        expected_ledger_id="bench_bare",
        expected_stream_key=stream_key,
    )
    ledger_tampered = [r for c in ledger_checked for r in c.tamper_reasons]
    bare_tampered = [r for c in bare_checked for r in c.tamper_reasons]
    if ledger_tampered:
        raise RuntimeError(f"bench_dapr_ledger failed chain verification: {ledger_tampered[:3]}")
    if bare_tampered:
        raise RuntimeError(f"bench_bare failed chain verification: {bare_tampered[:3]}")

    unpublished = await storage.list_unpublished("bench_dapr_ledger")
    if unpublished:
        raise RuntimeError(f"Expected empty outbox, found {len(unpublished)} unpublished entries")

    return {
        "dapr_ledger_docs": len(ledger_docs),
        "bare_docs": len(bare_docs),
        "dapr_ledger_chain_valid": True,
        "bare_chain_valid": True,
        "outbox_empty": True,
    }


def run_benchmark(
    *,
    mongo_uri: str = "mongodb://127.0.0.1:27018",
    mongo_db: str = "dapr_ledger_bench",
    dapr_http_url: str = "http://127.0.0.1:3502",
    pubsub: str = "pubsub",
    topic: str = "ledger-entries",
    iterations: int = 100,
    repeats: int = 5,
    warmup: int = 10,
    key_path: Path | None = None,
    database: Any | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Run timeit comparisons of dapr-ledger vs bare MongoDB + Dapr Pub/Sub + local ES256."""
    if iterations < 1 or repeats < 1 or warmup < 0:
        raise ValueError("iterations and repeats must be >= 1, warmup >= 0")

    run_id = uuid.uuid4().hex[:8]
    stream_key = f"bench-{run_id}"
    publish_url = f"{dapr_http_url.rstrip('/')}/v1.0/publish/{pubsub}/{topic}"

    with contextlib.ExitStack() as stack:
        if key_path is None:
            tmp_dir = stack.enter_context(tempfile.TemporaryDirectory())
            resolved_key_path = Path(tmp_dir) / "bench.pem"
        else:
            resolved_key_path = key_path

        signer = LocalSigner(resolved_key_path)
        loaded_key = serialization.load_pem_private_key(
            resolved_key_path.read_bytes(), password=None
        )
        if not isinstance(loaded_key, ec.EllipticCurvePrivateKey):
            raise RuntimeError("Expected EC private key for bare benchmark")
        private_key: ec.EllipticCurvePrivateKey = loaded_key

        with asyncio.Runner() as runner:
            mongo_client: AsyncMongoClient[dict[str, Any]] | None = None
            publisher: DaprEventPublisher | None = None
            bare_http: httpx2.AsyncClient | None = None

            async def _setup() -> tuple[Any, MongoLedgerStorage, DaprEventPublisher, Ledger[Any]]:
                nonlocal mongo_client, publisher, bare_http
                if transport is None:
                    await wait_for_dapr(dapr_http_url)

                if database is None:
                    mongo_client = AsyncMongoClient(mongo_uri)
                    await mongo_client.admin.command("ping")
                    db = mongo_client[mongo_db]
                else:
                    db = database

                storage = MongoLedgerStorage(db, auto_create_indexes=True)
                for col_name in (
                    "bench_dapr_ledger",
                    "bench_dapr_ledger__snapshots",
                    "bench_db_ledger",
                    "bench_db_ledger__snapshots",
                    "bench_bare",
                    "bench_db_bare",
                    storage.heads_collection,
                    storage.cursors_collection,
                ):
                    await db.drop_collection(col_name)
                publisher = DaprEventPublisher(
                    dapr_http_url=dapr_http_url,
                    pubsub_name=pubsub,
                    timeout_seconds=5.0,
                    transport=transport,
                )
                ledger: Ledger[Any] = Ledger(
                    app_id=APP_ID,
                    ledger_id="bench_dapr_ledger",
                    stream_key="stream",
                    storage=storage,
                    signer=signer,
                    publisher=publisher,
                    topic_name=topic,
                )
                await ledger.ensure_indexes()
                await storage.ensure_indexes("bench_db_ledger")

                await db["bench_bare"].create_index(
                    [("stream_key", 1), ("version", 1)], unique=True
                )
                await db["bench_db_bare"].create_index(
                    [("stream_key", 1), ("version", 1)], unique=True
                )

                bare_http = httpx2.AsyncClient(timeout=5.0, transport=transport)
                return db, storage, publisher, ledger

            async def _cleanup() -> None:
                if publisher is not None:
                    with contextlib.suppress(Exception):
                        await publisher.close()
                if bare_http is not None:
                    with contextlib.suppress(Exception):
                        await bare_http.aclose()
                if mongo_client is not None:
                    with contextlib.suppress(Exception):
                        await mongo_client.close()

            try:
                db, storage, pub, ledger = runner.run(_setup())
                if bare_http is None:
                    raise RuntimeError("bare_http was not initialized")
                bare_col = db["bench_bare"]
                bare_db_col = db["bench_db_bare"]

                e2e_ledger_seq = 0
                e2e_bare_seq = 0

                async def _e2e_ledger() -> None:
                    nonlocal e2e_ledger_seq
                    e2e_ledger_seq += 1
                    await ledger.append(
                        {"stream": stream_key, "seq": e2e_ledger_seq, "amount": 42, "status": "ok"},
                        actor=ACTOR,
                        notes=NOTES,
                    )
                    await ledger.flush(stream_keys=[stream_key], use_lease=False)

                async def _e2e_bare() -> None:
                    nonlocal e2e_bare_seq
                    e2e_bare_seq += 1
                    await bare_append_and_publish(
                        bare_col,
                        bare_http,
                        publish_url,
                        private_key,
                        signer.key_id,
                        app_id=APP_ID,
                        ledger_id="bench_bare",
                        stream_key=stream_key,
                        payload={
                            "stream": stream_key,
                            "seq": e2e_bare_seq,
                            "amount": 42,
                            "status": "ok",
                        },
                        actor=ACTOR,
                        notes=NOTES,
                    )

                async def _warmup() -> None:
                    for _ in range(warmup):
                        await _e2e_ledger()
                        await _e2e_bare()

                runner.run(_warmup())

                end_to_end = _time_pair(
                    runner,
                    _e2e_ledger,
                    _e2e_bare,
                    iterations=iterations,
                    repeats=repeats,
                )

                # Phase 2: MongoDB-only interaction
                db_ledger_ver = 0
                db_ledger_prev: str | None = None
                db_bare_ver = 0
                db_bare_prev: str | None = None

                async def _db_ledger() -> None:
                    nonlocal db_ledger_ver, db_ledger_prev
                    _, token = await storage.read_latest_for_append("bench_db_ledger", stream_key)
                    db_ledger_ver += 1
                    entry_hash = f"{db_ledger_ver:064x}"
                    record = StoredLedgerEntry(
                        app_id=APP_ID,
                        ledger_id="bench_db_ledger",
                        ledger_module_version=__version__,
                        stream_key=stream_key,
                        version=db_ledger_ver,
                        schema_version=0,
                        allow_chain_reset=False,
                        actor=ACTOR,
                        notes=NOTES,
                        timestamp="2026-01-01T00:00:00Z",
                        prev_hash=db_ledger_prev,
                        payload={"stream": stream_key, "seq": db_ledger_ver},
                        entry_hash=entry_hash,
                        key_id=signer.key_id,
                        algorithm="ES256",
                        signature="A" * 86 + "==",
                    )
                    await storage.commit_append_entry("bench_db_ledger", record, token=token)
                    await storage.mark_published("bench_db_ledger", stream_key, db_ledger_ver)
                    db_ledger_prev = entry_hash

                async def _db_bare() -> None:
                    nonlocal db_bare_ver, db_bare_prev
                    await bare_db_col.find_one(
                        {"stream_key": stream_key},
                        projection={"version": 1, "entry_hash": 1},
                        sort=[("version", -1)],
                    )
                    db_bare_ver += 1
                    entry_hash = f"{db_bare_ver:064x}"
                    doc = {
                        "app_id": APP_ID,
                        "ledger_id": "bench_db_bare",
                        "ledger_module_version": __version__,
                        "stream_key": stream_key,
                        "version": db_bare_ver,
                        "schema_version": 0,
                        "allow_chain_reset": False,
                        "actor": ACTOR,
                        "notes": NOTES,
                        "timestamp": "2026-01-01T00:00:00Z",
                        "prev_hash": db_bare_prev,
                        "payload": {"stream": stream_key, "seq": db_bare_ver},
                        "entry_hash": entry_hash,
                        "key_id": signer.key_id,
                        "algorithm": "ES256",
                        "signature": "A" * 86 + "==",
                    }
                    await bare_db_col.insert_one(doc)
                    db_bare_prev = entry_hash

                mongodb = _time_pair(
                    runner,
                    _db_ledger,
                    _db_bare,
                    iterations=iterations,
                    repeats=repeats,
                )

                # Phase 3: Dapr Pub/Sub-only interaction
                pub_seq = 0
                bare_pub_seq = 0

                async def _pub_ledger() -> None:
                    nonlocal pub_seq
                    pub_seq += 1
                    entry_hash = f"{pub_seq:064x}"
                    event = LedgerEntryAppendedEvent(
                        event_version=1,
                        event_id=entry_hash,
                        entry=LedgerEntryData(
                            app_id=APP_ID,
                            ledger_id="bench_dapr_ledger",
                            ledger_module_version=__version__,
                            stream_key=stream_key,
                            version=pub_seq,
                            schema_version=0,
                            allow_chain_reset=False,
                            actor=ACTOR,
                            notes=NOTES,
                            timestamp="2026-01-01T00:00:00Z",
                            prev_hash=None,
                            payload={"stream": stream_key, "seq": pub_seq},
                        ),
                        entry_hash=entry_hash,
                        key_id=signer.key_id,
                        algorithm="ES256",
                        signature="A" * 86 + "==",
                    )
                    await pub.publish(topic, event)

                async def _pub_bare() -> None:
                    nonlocal bare_pub_seq
                    bare_pub_seq += 1
                    entry_hash = f"{bare_pub_seq:064x}"
                    event = {
                        "event_type": "ledger_entry_appended",
                        "event_version": 1,
                        "event_id": entry_hash,
                        "entry": {
                            "app_id": APP_ID,
                            "ledger_id": "bench_bare",
                            "ledger_module_version": __version__,
                            "stream_key": stream_key,
                            "version": bare_pub_seq,
                            "schema_version": 0,
                            "allow_chain_reset": False,
                            "actor": ACTOR,
                            "notes": NOTES,
                            "timestamp": "2026-01-01T00:00:00Z",
                            "prev_hash": None,
                            "payload": {"stream": stream_key, "seq": bare_pub_seq},
                        },
                        "entry_hash": entry_hash,
                        "key_id": signer.key_id,
                        "algorithm": "ES256",
                        "signature": "A" * 86 + "==",
                    }
                    resp = await bare_http.post(publish_url, json=event)
                    resp.raise_for_status()

                dapr_pubsub = _time_pair(
                    runner,
                    _pub_ledger,
                    _pub_bare,
                    iterations=iterations,
                    repeats=repeats,
                )

                # Phase 4: Local ES256 signing-only
                sample_entry = _make_sample_entry(stream_key, 1, None)

                async def _sign_ledger() -> None:
                    digest = canonical_entry_digest(sample_entry)
                    sig_bytes = await signer.sign(digest)
                    base64.b64encode(sig_bytes).decode("ascii")

                async def _sign_bare() -> None:
                    canonical = json.dumps(
                        sample_entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                    )
                    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
                    der_sig = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
                    r, s = utils.decode_dss_signature(der_sig)
                    base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode("ascii")

                local_sign = _time_pair(
                    runner,
                    _sign_ledger,
                    _sign_bare,
                    iterations=iterations,
                    repeats=repeats,
                )

                expected_total = warmup + (iterations * repeats)
                verification = runner.run(
                    _verify_outputs(db, storage, signer, stream_key, expected_total)
                )

                return {
                    "config": {
                        "stream_key": stream_key,
                        "iterations": iterations,
                        "repeats": repeats,
                        "warmup": warmup,
                        "mongo_db": mongo_db,
                        "pubsub": pubsub,
                        "topic": topic,
                        "key_id": signer.key_id,
                    },
                    "end_to_end": end_to_end,
                    "mongodb": mongodb,
                    "dapr_pubsub": dapr_pubsub,
                    "local_sign": local_sign,
                    "verification": verification,
                }
            finally:
                runner.run(_cleanup())


def format_report(results: dict[str, Any]) -> str:
    """Format benchmark results into a readable comparison table."""
    cfg = results["config"]
    lines = [
        (
            f"Benchmark: stream={cfg['stream_key']} iterations={cfg['iterations']} "
            f"repeats={cfg['repeats']} warmup={cfg['warmup']} key={cfg['key_id'][:24]}..."
        ),
        "",
        (
            f"{'Phase':<18} {'Impl':<12} {'Min (ms)':>10} {'Med (ms)':>10} "
            f"{'Mean (ms)':>10} {'Ops/s':>10} {'Overhead':>18}"
        ),
        "-" * 94,
    ]
    sections = [
        ("End-to-End", results["end_to_end"]),
        ("MongoDB", results["mongodb"]),
        ("Dapr Pub/Sub", results["dapr_pubsub"]),
        ("Local ES256", results["local_sign"]),
    ]
    for label, section in sections:
        dl = section["dapr_ledger"]
        br = section["bare"]
        diff = section["diff"]
        overhead = (
            f"{diff['overhead_ms']:+.3f}ms ({diff['overhead_pct']:+.1f}%, {diff['ratio']:.2f}x)"
        )
        lines.append(
            f"{label:<18} {'dapr-ledger':<12} {dl['min_ms']:>10.3f} {dl['median_ms']:>10.3f} "
            f"{dl['mean_ms']:>10.3f} {dl['ops_per_sec']:>10.1f} {overhead:>18}"
        )
        lines.append(
            f"{'':<18} {'bare':<12} {br['min_ms']:>10.3f} {br['median_ms']:>10.3f} "
            f"{br['mean_ms']:>10.3f} {br['ops_per_sec']:>10.1f}"
        )
    ver = results["verification"]
    lines.extend(
        [
            "-" * 94,
            (
                f"Verified: dapr_ledger_docs={ver['dapr_ledger_docs']} "
                f"(valid={ver['dapr_ledger_chain_valid']}), "
                f"bare_docs={ver['bare_docs']} (valid={ver['bare_chain_valid']}), "
                f"outbox_empty={ver['outbox_empty']}"
            ),
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark dapr-ledger vs bare MongoDB + Dapr Pub/Sub + local ES256"
    )
    parser.add_argument("--mongo-uri", default=os.getenv("MONGO_URI", "mongodb://127.0.0.1:27018"))
    parser.add_argument("--mongo-db", default=os.getenv("MONGO_DB", "dapr_ledger_bench"))
    parser.add_argument(
        "--dapr-http-url", default=os.getenv("DAPR_HTTP_URL", "http://127.0.0.1:3502")
    )
    parser.add_argument("--pubsub", default=os.getenv("DAPR_PUBSUB_NAME", "pubsub"))
    parser.add_argument("--topic", default=os.getenv("LEDGER_TOPIC", "ledger-entries"))
    parser.add_argument("--key-path", default=os.getenv("SIGNING_KEY_PATH", ""))
    parser.add_argument("--iterations", type=int, default=int(os.getenv("BENCH_ITERATIONS", "100")))
    parser.add_argument("--repeats", type=int, default=int(os.getenv("BENCH_REPEATS", "5")))
    parser.add_argument("--warmup", type=int, default=int(os.getenv("BENCH_WARMUP", "10")))
    parser.add_argument("--json", action="store_true", help="Output JSON instead of table")
    args = parser.parse_args()

    results = run_benchmark(
        mongo_uri=args.mongo_uri,
        mongo_db=args.mongo_db,
        dapr_http_url=args.dapr_http_url,
        pubsub=args.pubsub,
        topic=args.topic,
        iterations=args.iterations,
        repeats=args.repeats,
        warmup=args.warmup,
        key_path=Path(args.key_path) if args.key_path.strip() else None,
    )
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(format_report(results))


if __name__ == "__main__":
    main()
