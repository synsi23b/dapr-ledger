"""timeit benchmark comparing raw, uncached private, and cached private ledgers on MongoDB."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import statistics
import tempfile
import timeit
import uuid
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any, Literal

from pymongo import AsyncMongoClient

from dapr_ledger import (
    Ledger,
    LocalAesKeyWrapper,
    LocalSigner,
    NullPublisher,
    PrivacyPolicy,
    create_privacy_manager,
)
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.privacy import is_encrypted_token

ADMIN_ACTOR = "admin@example.com"
NOTES = "privacy benchmark entry"
VARIANTS = ("raw", "private", "private_cached")
VALID_POLICIES = ("fields", "payload")
_DEK_SIZE = 32


def _build_policy(policy: str) -> PrivacyPolicy:
    if policy == "fields":
        return PrivacyPolicy.user_ledger(encrypt_fields=["email", "full_name"])
    if policy == "payload":
        return PrivacyPolicy.user_ledger(encrypt_payload=True)
    raise ValueError(f"policy must be one of {VALID_POLICIES}, got {policy!r}")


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


def _compare(candidate_stats: dict[str, Any], baseline_stats: dict[str, Any]) -> dict[str, float]:
    c_med = candidate_stats["median_ms"]
    b_med = baseline_stats["median_ms"]
    overhead_ms = c_med - b_med
    overhead_pct = (overhead_ms / b_med * 100.0) if b_med > 0 else 0.0
    ratio = (c_med / b_med) if b_med > 0 else 0.0
    return {
        "overhead_ms": overhead_ms,
        "overhead_pct": overhead_pct,
        "ratio": ratio,
    }


def _time_trio(
    runner: asyncio.Runner,
    factories: dict[str, Callable[[], Coroutine[Any, Any, Any]]],
    *,
    iterations: int,
    repeats: int,
) -> dict[str, Any]:
    rounds: dict[str, list[float]] = {name: [] for name in VARIANTS}
    timers = {
        name: timeit.Timer(lambda f=factories[name]: runner.run(f()))  # type: ignore[misc]
        for name in VARIANTS
    }
    for r in range(repeats):
        order = VARIANTS[r % 3 :] + VARIANTS[: r % 3]
        for name in order:
            rounds[name].append(timers[name].timeit(number=iterations))
    stats = {name: _summarize_rounds(rounds[name], iterations) for name in VARIANTS}
    return {
        **stats,
        "private_vs_raw": _compare(stats["private"], stats["raw"]),
        "cached_vs_raw": _compare(stats["private_cached"], stats["raw"]),
        "cached_vs_private": _compare(stats["private_cached"], stats["private"]),
    }


def _payload(stream_key: str, run_id: str, seq: int) -> dict[str, Any]:
    return {
        "user_id": stream_key,
        "email": f"{stream_key}@example.com",
        "full_name": f"User {run_id}",
        "seq": seq,
        "hours": 4,
        "status": "ok",
    }


async def _verify_outputs(
    db: Any,
    ledgers: dict[str, Ledger[Any]],
    *,
    stream_append: str,
    stream_self: str,
    policy: str,
    expected_append: int,
    history_size: int,
) -> dict[str, Any]:
    for name, ledger in ledgers.items():
        summaries = await ledger.verify_all()
        bad = [s for s in summaries if s.status != "valid"]
        if bad:
            raise RuntimeError(f"{name} failed verify_all: {[s.tamper_reasons for s in bad[:2]]}")
        append_hist = await ledger.get_history(stream_append)
        if len(append_hist) != expected_append:
            raise RuntimeError(
                f"Expected {expected_append} append docs in {name}, got {len(append_hist)}"
            )
        self_hist = await ledger.get_history(stream_self)
        if len(self_hist) != history_size:
            raise RuntimeError(
                f"Expected {history_size} history docs in {name}, got {len(self_hist)}"
            )

    raw_latest = await ledgers["raw"].get_latest(stream_self)
    if raw_latest is None:
        raise RuntimeError("raw latest entry missing")
    raw_keys = await ledgers["raw"].lookup_stream_keys(stream_self)
    raw_docs = (
        await db[ledgers["raw"].ledger_id]
        .find({"sk": {"$in": list(raw_keys)}})
        .to_list(length=None)
    )
    raw_dec = await ledgers["raw"].decrypt_raw_entries(raw_docs)
    raw_dec_by_ver = {d["version"]: d for d in raw_dec}

    for name in ("private", "private_cached"):
        ledger = ledgers[name]
        latest = await ledger.get_latest(stream_self)
        if latest is None:
            raise RuntimeError(f"{name} latest entry missing")
        for field in ("email", "full_name", "hours"):
            if latest.payload[field] != raw_latest.payload[field]:
                raise RuntimeError(f"{name} latest payload mismatch on {field}")
        if latest.notes != raw_latest.notes or latest.actor != raw_latest.actor:
            raise RuntimeError(f"{name} latest metadata mismatch")

        keys = await ledger.lookup_stream_keys(stream_self)
        stored_docs = (
            await db[ledger.ledger_id].find({"sk": {"$in": list(keys)}}).to_list(length=None)
        )
        if len(stored_docs) != history_size:
            raise RuntimeError(f"{name} direct query returned {len(stored_docs)} docs")
        for doc in stored_docs:
            if doc["sk"] == stream_self:
                raise RuntimeError(f"{name} stored plaintext stream_key in MongoDB")
            if not is_encrypted_token(doc["n"]):
                raise RuntimeError(f"{name} stored plaintext notes in MongoDB")
            if policy == "payload":
                if not is_encrypted_token(doc["p"].get("_enc")):
                    raise RuntimeError(f"{name} missing encrypted payload envelope")
            else:
                for pii_field in ("email", "full_name"):
                    if not is_encrypted_token(doc["p"].get(pii_field)):
                        raise RuntimeError(f"{name} stored plaintext {pii_field} in MongoDB")

        dec_docs = await ledger.decrypt_raw_entries(stored_docs)
        if len(dec_docs) != history_size or {d["version"] for d in dec_docs} != set(raw_dec_by_ver):
            raise RuntimeError(f"{name} direct decrypt count/versions mismatch")
        for doc in dec_docs:
            ref = raw_dec_by_ver[doc["version"]]
            for field in ("email", "full_name", "hours"):
                if doc["payload"][field] != ref["payload"][field]:
                    raise RuntimeError(f"{name} direct decrypt mismatch on {field}")

    return {
        "all_chains_valid": True,
        "payloads_match": True,
        "ciphertext_verified": True,
        "append_docs_per_ledger": expected_append,
        "history_docs_per_ledger": history_size,
    }


def run_benchmark(
    *,
    mongo_uri: str = "mongodb://127.0.0.1:27020",
    mongo_db: str = "dapr_ledger_privacy_bench",
    iterations: int = 100,
    repeats: int = 5,
    warmup: int = 10,
    history_size: int = 20,
    policy: Literal["fields", "payload"] = "fields",
    cache_ttl_seconds: float = 300.0,
    cache_max_entries: int = 10_000,
    key_path: Path | None = None,
    database: Any | None = None,
) -> dict[str, Any]:
    """Compare raw, uncached private, and cached private ledgers on MongoDB."""
    if iterations < 1 or repeats < 1 or warmup < 0 or history_size < 1:
        raise ValueError("iterations, repeats, and history_size must be >= 1; warmup >= 0")
    privacy_policy = _build_policy(policy)
    run_id = uuid.uuid4().hex[:8]
    stream_append = f"user-append-{run_id}"
    stream_self = f"user-self-{run_id}"
    stream_other = f"user-other-{run_id}"

    with contextlib.ExitStack() as stack:
        if key_path is None:
            tmp_dir = stack.enter_context(tempfile.TemporaryDirectory())
            resolved_key_path = Path(tmp_dir) / "bench.pem"
        else:
            resolved_key_path = key_path
        signer = LocalSigner(resolved_key_path)
        wrapper = LocalAesKeyWrapper(keys={"v1": os.urandom(_DEK_SIZE)}, active_key_id="v1")

        with asyncio.Runner() as runner:
            mongo_client: AsyncMongoClient[dict[str, Any]] | None = None

            async def _setup() -> tuple[Any, dict[str, Ledger[Any]], list[Any]]:
                nonlocal mongo_client
                if database is None:
                    mongo_client = AsyncMongoClient(mongo_uri)
                    await mongo_client.admin.command("ping")
                    db = mongo_client[mongo_db]
                else:
                    db = database

                storage = MongoLedgerStorage(db, auto_create_indexes=True)
                for col_name in (
                    "bench_raw",
                    "bench_raw__snapshots",
                    "bench_private",
                    "bench_private__snapshots",
                    "bench_private_cached",
                    "bench_private_cached__snapshots",
                    "bench_subjects_uncached",
                    "bench_subjects_cached",
                    storage.heads_collection,
                    storage.cursors_collection,
                ):
                    await db.drop_collection(col_name)

                pub = NullPublisher()
                pm_uncached = create_privacy_manager(
                    storage, key_wrapper=wrapper, collection="bench_subjects_uncached"
                )
                pm_cached = create_privacy_manager(
                    storage,
                    key_wrapper=wrapper,
                    collection="bench_subjects_cached",
                    cache_ttl_seconds=cache_ttl_seconds,
                    cache_max_entries=cache_max_entries,
                )
                ledgers: dict[str, Ledger[Any]] = {
                    "raw": Ledger(
                        app_id="privacy-bench",
                        ledger_id="bench_raw",
                        stream_key="user_id",
                        storage=storage,
                        signer=signer,
                        publisher=pub,
                    ),
                    "private": Ledger(
                        app_id="privacy-bench",
                        ledger_id="bench_private",
                        stream_key="user_id",
                        storage=storage,
                        signer=signer,
                        publisher=pub,
                        privacy=pm_uncached,
                        privacy_policy=privacy_policy,
                    ),
                    "private_cached": Ledger(
                        app_id="privacy-bench",
                        ledger_id="bench_private_cached",
                        stream_key="user_id",
                        storage=storage,
                        signer=signer,
                        publisher=pub,
                        privacy=pm_cached,
                        privacy_policy=privacy_policy,
                    ),
                }
                for ledger in ledgers.values():
                    await ledger.ensure_indexes()
                    for seq in range(1, history_size + 1):
                        await ledger.append(
                            _payload(stream_self, run_id, seq),
                            actor=stream_self,
                            notes=NOTES,
                        )
                    await ledger.append(
                        _payload(stream_other, run_id, 1),
                        actor=ADMIN_ACTOR,
                        notes=NOTES,
                    )
                return db, ledgers, [pm_uncached, pm_cached]

            async def _cleanup(managers: list[Any]) -> None:
                for pm in managers:
                    with contextlib.suppress(Exception):
                        await pm.close()
                if mongo_client is not None:
                    with contextlib.suppress(Exception):
                        await mongo_client.close()

            managers: list[Any] = []
            try:
                db, ledgers, managers = runner.run(_setup())
                seqs = {name: 0 for name in VARIANTS}

                def _make_append(name: str) -> Callable[[], Coroutine[Any, Any, Any]]:
                    async def _op() -> None:
                        seqs[name] += 1
                        await ledgers[name].append(
                            _payload(stream_append, run_id, seqs[name]),
                            actor=ADMIN_ACTOR,
                            notes=NOTES,
                        )

                    return _op

                def _make_latest(name: str, sk: str) -> Callable[[], Coroutine[Any, Any, Any]]:
                    async def _op() -> None:
                        await ledgers[name].get_latest(sk)

                    return _op

                def _make_history(name: str) -> Callable[[], Coroutine[Any, Any, Any]]:
                    async def _op() -> None:
                        await ledgers[name].get_history(stream_self)

                    return _op

                def _make_direct(name: str) -> Callable[[], Coroutine[Any, Any, Any]]:
                    async def _op() -> None:
                        ledger = ledgers[name]
                        keys = await ledger.lookup_stream_keys(stream_self)
                        docs = (
                            await db[ledger.ledger_id]
                            .find({"sk": {"$in": list(keys)}})
                            .to_list(length=None)
                        )
                        await ledger.decrypt_raw_entries(docs)

                    return _op

                append_ops = {n: _make_append(n) for n in VARIANTS}
                latest_self_ops = {n: _make_latest(n, stream_self) for n in VARIANTS}
                latest_other_ops = {n: _make_latest(n, stream_other) for n in VARIANTS}
                history_ops = {n: _make_history(n) for n in VARIANTS}
                direct_ops = {n: _make_direct(n) for n in VARIANTS}

                async def _warmup() -> None:
                    for _ in range(warmup):
                        for name in VARIANTS:
                            await append_ops[name]()
                            await latest_self_ops[name]()
                            await latest_other_ops[name]()
                            await history_ops[name]()
                            await direct_ops[name]()

                runner.run(_warmup())

                phases = {
                    "append": _time_trio(
                        runner, append_ops, iterations=iterations, repeats=repeats
                    ),
                    "get_latest_self": _time_trio(
                        runner, latest_self_ops, iterations=iterations, repeats=repeats
                    ),
                    "get_latest_other": _time_trio(
                        runner, latest_other_ops, iterations=iterations, repeats=repeats
                    ),
                    "get_history": _time_trio(
                        runner, history_ops, iterations=iterations, repeats=repeats
                    ),
                    "direct_query_decrypt": _time_trio(
                        runner, direct_ops, iterations=iterations, repeats=repeats
                    ),
                }
                expected_append = warmup + (iterations * repeats)
                verification = runner.run(
                    _verify_outputs(
                        db,
                        ledgers,
                        stream_append=stream_append,
                        stream_self=stream_self,
                        policy=policy,
                        expected_append=expected_append,
                        history_size=history_size,
                    )
                )
                return {
                    "config": {
                        "mongo_db": mongo_db,
                        "policy": policy,
                        "iterations": iterations,
                        "repeats": repeats,
                        "warmup": warmup,
                        "history_size": history_size,
                        "cache_ttl_seconds": cache_ttl_seconds,
                        "cache_max_entries": cache_max_entries,
                        "key_id": signer.key_id,
                    },
                    "phases": phases,
                    "verification": verification,
                }
            finally:
                runner.run(_cleanup(managers))


def format_report(results: dict[str, Any]) -> str:
    """Format privacy benchmark results into a readable comparison table."""
    cfg = results["config"]
    lines = [
        (
            f"Privacy benchmark: policy={cfg['policy']} iterations={cfg['iterations']} "
            f"repeats={cfg['repeats']} warmup={cfg['warmup']} history={cfg['history_size']} "
            f"cache_ttl={cfg['cache_ttl_seconds']}s"
        ),
        "",
        (
            f"{'Phase':<22} {'Variant':<10} {'Min (ms)':>9} {'Med (ms)':>9} "
            f"{'Mean (ms)':>9} {'Ops/s':>9} {'vs raw':>17} {'cached/priv':>12}"
        ),
        "-" * 105,
    ]
    labels = [
        ("append", "append"),
        ("get_latest_self", "get_latest_self"),
        ("get_latest_other", "get_latest_other"),
        ("get_history", "get_history"),
        ("direct_query_decrypt", "direct_query_decrypt"),
    ]
    short_names = {"raw": "raw", "private": "private", "private_cached": "cached"}
    for key, label in labels:
        phase = results["phases"][key]
        for idx, name in enumerate(VARIANTS):
            s = phase[name]
            vs_raw = ""
            vs_priv = ""
            if name == "private":
                d = phase["private_vs_raw"]
                vs_raw = f"{d['overhead_ms']:+.3f}ms ({d['ratio']:.2f}x)"
            elif name == "private_cached":
                d = phase["cached_vs_raw"]
                p = phase["cached_vs_private"]
                vs_raw = f"{d['overhead_ms']:+.3f}ms ({d['ratio']:.2f}x)"
                vs_priv = f"{p['ratio']:.2f}x"
            row_label = label if idx == 0 else ""
            lines.append(
                f"{row_label:<22} {short_names[name]:<10} {s['min_ms']:>9.3f} "
                f"{s['median_ms']:>9.3f} {s['mean_ms']:>9.3f} {s['ops_per_sec']:>9.1f} "
                f"{vs_raw:>17} {vs_priv:>12}"
            )
    ver = results["verification"]
    lines.extend(
        [
            "-" * 105,
            (
                f"Verified: all_chains_valid={ver['all_chains_valid']}, "
                f"payloads_match={ver['payloads_match']}, "
                f"ciphertext_verified={ver['ciphertext_verified']}, "
                f"append_docs={ver['append_docs_per_ledger']}, "
                f"history_docs={ver['history_docs_per_ledger']}"
            ),
        ]
    )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark raw, uncached private, and cached private ledgers on MongoDB"
    )
    parser.add_argument("--mongo-uri", default=os.getenv("MONGO_URI", "mongodb://127.0.0.1:27020"))
    parser.add_argument("--mongo-db", default=os.getenv("MONGO_DB", "dapr_ledger_privacy_bench"))
    parser.add_argument("--key-path", default=os.getenv("SIGNING_KEY_PATH", ""))
    parser.add_argument(
        "--policy",
        choices=VALID_POLICIES,
        default=os.getenv("BENCH_POLICY", "fields"),
    )
    parser.add_argument("--iterations", type=int, default=int(os.getenv("BENCH_ITERATIONS", "100")))
    parser.add_argument("--repeats", type=int, default=int(os.getenv("BENCH_REPEATS", "5")))
    parser.add_argument("--warmup", type=int, default=int(os.getenv("BENCH_WARMUP", "10")))
    parser.add_argument(
        "--history-size", type=int, default=int(os.getenv("BENCH_HISTORY_SIZE", "20"))
    )
    parser.add_argument(
        "--cache-ttl", type=float, default=float(os.getenv("BENCH_CACHE_TTL", "300.0"))
    )
    parser.add_argument(
        "--cache-max-entries", type=int, default=int(os.getenv("BENCH_CACHE_MAX_ENTRIES", "10000"))
    )
    parser.add_argument("--json", action="store_true", help="Output JSON instead of table")
    args = parser.parse_args()

    results = run_benchmark(
        mongo_uri=args.mongo_uri,
        mongo_db=args.mongo_db,
        iterations=args.iterations,
        repeats=args.repeats,
        warmup=args.warmup,
        history_size=args.history_size,
        policy=args.policy,
        cache_ttl_seconds=args.cache_ttl,
        cache_max_entries=args.cache_max_entries,
        key_path=Path(args.key_path) if args.key_path.strip() else None,
    )
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(format_report(results))


if __name__ == "__main__":
    main()
