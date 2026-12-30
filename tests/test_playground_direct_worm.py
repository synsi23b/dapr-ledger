from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "playground" / "loadtest_direct_worm"))

from common import (  # noqa: E402
    InMemoryLatencyStats,
    LoadtestConfig,
    parse_attempts_from_notes,
    parse_winner_from_notes,
    sanitize_stream_key,
)
from dashboard_app import DashboardReader, create_dashboard_app  # noqa: E402
from writer import DirectWormWriter, TimedWormPublisher  # noqa: E402

from dapr_ledger.jcs import canonicalize  # noqa: E402
from playground.loadtest_direct_worm.check_gaps import DirectWormGapChecker  # noqa: E402
from tests._fake_azure import FakeBlobServiceClient  # noqa: E402
from tests._fake_mongo import FakeAsyncDatabase  # noqa: E402


def _make_config(
    replica_name: str,
    *,
    ledger_ids: tuple[str, ...] = ("ledger_alpha", "ledger_beta"),
    streams_per_ledger: int = 4,
    baseline_writes: int = 3,
    auto_start: bool = False,
    duration_seconds: float = 0.0,
    replica_rps: float = 10.0,
    stress_rps: float = 2.0,
) -> LoadtestConfig:
    return LoadtestConfig(
        replica_name=replica_name,
        app_id="direct-worm-test",
        ledger_ids=ledger_ids,
        streams_per_ledger=streams_per_ledger,
        stream_prefix="stream-",
        stress_ledger_id="stress_ledger",
        stress_stream_key="hot-stream",
        stress_rps=stress_rps,
        stress_max_retries=4,
        stats_ledger_id="latencystats",
        stats_interval_seconds=10.0,
        baseline_writes=baseline_writes,
        mongo_uri="mongodb://unused:27017",
        mongo_db="test_db",
        mongo_max_pool_size=4,
        mongo_auto_create_indexes=True,
        azure_connection_string=None,
        azure_account_url=None,
        checkpoints_container="checkpoints",
        azure_ensure_container=True,
        replica_rps=replica_rps,
        writer_concurrency=1,
        max_conflict_retries=0,
        outbox_interval=60.0,
        outbox_lease_ttl=15.0,
        auto_start=auto_start,
        duration_seconds=duration_seconds,
        host="127.0.0.1",
        port=8000,
    )


class TestCommonAndStats(unittest.TestCase):
    def test_config_defaults_and_sanitization(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            cfg = LoadtestConfig.from_env()
        self.assertEqual(cfg.ledger_ids, ("ledger_alpha", "ledger_beta"))
        self.assertEqual(cfg.streams_per_ledger, 20)
        self.assertEqual(cfg.stress_ledger_id, "stress_ledger")
        self.assertEqual(cfg.stress_stream_key, "hot-stream")
        self.assertEqual(cfg.stats_ledger_id, "latencystats")
        self.assertEqual(cfg.baseline_writes, 5)
        self.assertEqual(cfg.stats_interval_seconds, 10.0)
        self.assertEqual(cfg.duration_seconds, 600.0)
        self.assertEqual(
            cfg.all_ledger_ids,
            ("ledger_alpha", "ledger_beta", "stress_ledger", "latencystats"),
        )
        self.assertEqual(sanitize_stream_key("system.bad/name here"), "r-system.bad-name-here")
        self.assertEqual(sanitize_stream_key(".."), "replica")

    def test_notes_parsers(self) -> None:
        notes = "winner=replica-3 attempts=4 ledger=stress_ledger stream=hot-stream"
        self.assertEqual(parse_winner_from_notes(notes), "replica-3")
        self.assertEqual(parse_attempts_from_notes(notes), 4)
        self.assertIsNone(parse_winner_from_notes("no token"))
        self.assertIsNone(parse_attempts_from_notes("no token"))

    def test_stats_snapshot_is_jcs_compatible(self) -> None:
        stats = InMemoryLatencyStats(
            ("ledger_alpha", "ledger_beta", "stress_ledger"),
            stress_ledger_id="stress_ledger",
            window_size=3,
        )
        self.assertEqual(stats.last_worm_write_ms, -1.0)
        initial_snap = stats.snapshot(replica_name="rep-1", outbox_ticks=0, outbox_errors=0)
        self.assertEqual(initial_snap["worm_write_latency_ms"], -1.0)
        self.assertEqual(initial_snap["worm_writes"]["last_latency_ms"], -1.0)
        self.assertEqual(initial_snap["worm_writes"]["wins"], 0)

        stats.record_worm_write(float("nan"))
        stats.record_worm_write(-2.0)
        self.assertEqual(stats.last_worm_write_ms, -1.0)

        stats.record_worm_write(14.5)
        stats.record_worm_write(18.5)
        stats.record_worm_write_error("timeout")
        stats.record_baseline_sample(4.0)
        stats.record_baseline_sample(6.0)
        stats.record_uncontended_write(5.0)
        stats.record_win("ledger_alpha", 12.0, attempts_to_win=1)
        stats.record_win("stress_ledger", 28.0, attempts_to_win=3)
        stats.record_conflict("stress_ledger")
        stats.record_conflict("stress_ledger")
        stats.record_error("ledger_beta", "transient")

        snap = stats.snapshot(replica_name="rep-1", outbox_ticks=4, outbox_errors=0)
        # Must canonicalize cleanly under RFC 8785 (no NaN/Infinity).
        self.assertIsInstance(canonicalize(snap), bytes)
        self.assertEqual(snap["worm_write_latency_ms"], 18.5)
        self.assertEqual(snap["worm_writes"]["last_latency_ms"], 18.5)
        self.assertEqual(snap["worm_writes"]["avg_latency_ms"], 16.5)
        self.assertEqual(snap["worm_writes"]["wins"], 2)
        self.assertEqual(snap["worm_writes"]["errors"], 1)
        self.assertEqual(snap["worm_writes"]["last_error"], "timeout")
        self.assertEqual(
            snap["startup_baseline"], {"samples": 2, "avg_ms": 5.0, "min_ms": 4.0, "max_ms": 6.0}
        )
        self.assertEqual(snap["uncontended_stats_writes"]["avg_latency_ms"], 5.0)
        self.assertEqual(snap["multi_stream"]["avg_latency_ms"], 12.0)
        self.assertEqual(snap["stress"]["avg_latency_ms"], 28.0)
        self.assertEqual(snap["stress"]["max_attempts_to_win"], 3)
        self.assertEqual(snap["wins"], 2)
        self.assertEqual(snap["conflicts"], 2)
        self.assertEqual(snap["avg_attempts_to_win"], 2.0)

        stats.reset()
        self.assertEqual(stats.last_worm_write_ms, -1.0)
        self.assertEqual(
            stats.snapshot(replica_name="rep-1", outbox_ticks=0, outbox_errors=0)["worm_writes"][
                "wins"
            ],
            0,
        )


class TestCombinedDirectWormLoadtest(unittest.IsolatedAsyncioTestCase):
    async def test_five_writers_three_tiers_dashboard_and_gap_checker(self) -> None:
        db = FakeAsyncDatabase()
        blobs = FakeBlobServiceClient()
        writers = [
            DirectWormWriter(
                _make_config(f"replica-{i}", streams_per_ledger=4, baseline_writes=3),
                database=db,
                blob_service_client=blobs,
            )
            for i in range(1, 6)
        ]

        for w in writers:
            await w.start()
        try:
            # Each replica wrote 3 startup baseline samples + 1 initial periodic_stats snapshot.
            self.assertEqual(len(db["latencystats"].docs), 5 * 4)

            # Competing multi-stream writes across both ledgers.
            for idx, w in enumerate(writers):
                for lid in ("ledger_alpha", "ledger_beta"):
                    sk = f"stream-{(idx % 4) + 1:02d}"
                    self.assertTrue(await w.append_contended(lid, sk))

            # Single-stream max-contention stress writes with simulated conflicts before winning.
            db["stress_ledger"].inject_duplicate_on_next_insert = True
            self.assertFalse(
                await writers[0].append_contended(
                    "stress_ledger", "hot-stream", max_retries=0, retry_jitter=False
                )
            )
            # Second attempt by replica-1 succeeds with attempts_to_win == 2.
            self.assertTrue(
                await writers[0].append_contended(
                    "stress_ledger", "hot-stream", max_retries=0, retry_jitter=False
                )
            )
            first_stress_doc = db["stress_ledger"].docs[0]
            self.assertEqual(first_stress_doc["p"]["winner"], "replica-1")
            self.assertEqual(first_stress_doc["p"]["attempts_to_win"], 2)
            self.assertIn("attempts=2", first_stress_doc["n"])

            # Next win by replica-1 resets attempts_to_win back to 1.
            self.assertTrue(
                await writers[0].append_contended(
                    "stress_ledger", "hot-stream", max_retries=0, retry_jitter=False
                )
            )
            self.assertEqual(db["stress_ledger"].docs[1]["p"]["attempts_to_win"], 1)

            for w in writers[1:]:
                self.assertTrue(
                    await w.append_contended(
                        "stress_ledger", "hot-stream", max_retries=2, retry_jitter=False
                    )
                )

            # Publish periodic telemetry snapshot for every replica.
            for w in writers:
                self.assertTrue(await w.publish_stats_snapshot(kind="periodic_stats"))

            # Flush all outboxes directly to WORM blobs.
            for w in writers:
                assert w._runtime is not None
                self.assertTrue(await w._runtime.flush())

            # Dashboard reader reads MongoDB and optional read-only WORM Blob storage.
            reader = DashboardReader(
                _make_config("dashboard"),
                database=db,
                blob_service_client=blobs,
            )
            app = create_dashboard_app(reader, manage_lifecycle=True)
            with TestClient(app) as client:
                self.assertEqual(client.get("/health").status_code, 200)
                self.assertIn("Direct-to-WORM Loadtest", client.get("/").text)
                self.assertIn("WORM Browser", client.get("/dashboard").text)
                snap = client.get("/api/dashboard").json()

                # Walk WORM hierarchy: root -> app -> stress_ledger -> hot-stream
                root_list = client.get("/api/worm/list").json()
                self.assertTrue(root_list["configured"])
                self.assertEqual(
                    [p["prefix"] for p in root_list["prefixes"]], ["direct-worm-test/"]
                )
                app_list = client.get(
                    "/api/worm/list", params={"prefix": "direct-worm-test/"}
                ).json()
                self.assertEqual(
                    [p["display_name"] for p in app_list["prefixes"]],
                    ["latencystats/", "ledger_alpha/", "ledger_beta/", "stress_ledger/"],
                )
                hot_prefix = "direct-worm-test/stress_ledger/hot-stream/"
                hot_desc = client.get(
                    "/api/worm/list",
                    params={"prefix": hot_prefix, "order": "desc", "limit": 2, "offset": 0},
                ).json()
                self.assertEqual(hot_desc["total_blobs"], 6)
                self.assertEqual(
                    [b["display_name"] for b in hot_desc["blobs"]],
                    ["0000000006.json", "0000000005.json"],
                )
                self.assertEqual(
                    [c["label"] for c in hot_desc["breadcrumbs"]],
                    ["checkpoints", "direct-worm-test", "stress_ledger", "hot-stream"],
                )
                hot_asc = client.get(
                    "/api/worm/list",
                    params={"prefix": hot_prefix, "order": "asc", "limit": 2, "offset": 1},
                ).json()
                self.assertEqual(
                    [b["display_name"] for b in hot_asc["blobs"]],
                    ["0000000002.json", "0000000003.json"],
                )
                hot_search = client.get(
                    "/api/worm/list", params={"prefix": hot_prefix, "search": "000003"}
                ).json()
                self.assertEqual(
                    [b["display_name"] for b in hot_search["blobs"]], ["0000000003.json"]
                )

                # Inspect a single WORM blob and verify its matching compact MongoDB document.
                blob_name = f"{hot_prefix}0000000001.json"
                blob_resp = client.get("/api/worm/blob", params={"name": blob_name})
                self.assertEqual(blob_resp.status_code, 200)
                blob_data = blob_resp.json()
                self.assertEqual(blob_data["name"], blob_name)
                self.assertGreater(blob_data["size_bytes"], 0)
                self.assertEqual(len(blob_data["sha256"]), 64)
                self.assertIn("replica-1", blob_data["raw_text"])
                self.assertEqual(blob_data["parsed"]["entry"]["payload"]["winner"], "replica-1")
                self.assertEqual(blob_data["path_info"]["version"], 1)
                self.assertEqual(blob_data["mongo_doc"]["sk"], "hot-stream")
                self.assertEqual(blob_data["mongo_doc"]["v"], 1)

                # Guardrails: traversal, leading slash, and missing blob.
                self.assertEqual(
                    client.get("/api/worm/list", params={"prefix": "../secret"}).status_code, 400
                )
                self.assertEqual(
                    client.get("/api/worm/blob", params={"name": "/leading.json"}).status_code, 400
                )
                self.assertEqual(
                    client.get(
                        "/api/worm/blob", params={"name": f"{hot_prefix}0000009999.json"}
                    ).status_code,
                    404,
                )

            self.assertTrue(snap["worm_configured"])
            self.assertEqual(snap["checkpoints_container"], "checkpoints")
            self.assertEqual(snap["totals"]["total_replicas"], 5)
            self.assertEqual(snap["totals"]["active_replicas"], 5)
            self.assertIsNotNone(snap["totals"]["startup_baseline_avg_ms"])
            self.assertIsNotNone(snap["totals"]["uncontended_avg_ms"])
            self.assertIsNotNone(snap["totals"]["multi_stream_avg_ms"])
            self.assertIsNotNone(snap["totals"]["stress_avg_ms"])
            self.assertEqual(snap["stress"]["current_index"], 6)
            self.assertEqual(snap["stress"]["lag"], 0)
            self.assertEqual(snap["stress"]["recent_max_attempts"], 2)
            self.assertIn("worm_write_latency_ms", snap["stress"]["recent_wins"][0])
            self.assertEqual(snap["multi_ledgers"]["total_index"], 10)
            self.assertEqual(snap["multi_ledgers"]["total_lag"], 0)
            self.assertIn(
                "last_worm_write_latency_ms",
                snap["multi_ledgers"]["ledgers"][0]["streams"][0],
            )
            self.assertEqual(len(snap["replicas"]), 5)
        finally:
            for w in writers:
                await w.stop(drain=False, publish_final_stats=False)

        checker = DirectWormGapChecker(
            app_id="direct-worm-test",
            ledger_ids=("ledger_alpha", "ledger_beta", "stress_ledger", "latencystats"),
            checkpoints_container="checkpoints",
            database=db,
            blob_service_client=blobs,
        )
        try:
            report = await checker.check_all()
        finally:
            await checker.close()

        self.assertTrue(report.passed, report.to_json())
        by_ledger = {lr.ledger_id: lr for lr in report.ledgers}
        self.assertEqual(by_ledger["stress_ledger"].max_attempts, 2)
        self.assertEqual(len(by_ledger["latencystats"].winner_counts), 5)

    async def test_dashboard_without_worm_config_is_graceful(self) -> None:
        db = FakeAsyncDatabase()
        reader = DashboardReader(_make_config("dashboard"), database=db)
        app = create_dashboard_app(reader, manage_lifecycle=True)
        with TestClient(app) as client:
            snap = client.get("/api/dashboard").json()
            self.assertFalse(snap["worm_configured"])
            listing = client.get("/api/worm/list").json()
            self.assertFalse(listing["configured"])
            self.assertEqual(listing["blobs"], [])
            resp = client.get(
                "/api/worm/blob",
                params={"name": "direct-worm-test/stress_ledger/hot-stream/0000000001.json"},
            )
            self.assertEqual(resp.status_code, 503)

    async def test_writer_auto_stops_drains_and_dashboard_keeps_completed_stats(self) -> None:
        db = FakeAsyncDatabase()
        blobs = FakeBlobServiceClient()
        choice_idx = 0

        class _DeterministicRng:
            def expovariate(self, lambd: float) -> float:
                return 1.0 / lambd

            def choice(self, seq: Any) -> Any:
                nonlocal choice_idx
                item = seq[choice_idx % len(seq)]
                choice_idx += 1
                return item

            def uniform(self, a: float, b: float) -> float:
                return (a + b) / 2.0

        writers = [
            DirectWormWriter(
                _make_config(
                    f"replica-{i}",
                    streams_per_ledger=2,
                    baseline_writes=2,
                    auto_start=True,
                    duration_seconds=0.35,
                    replica_rps=40.0,
                    stress_rps=20.0,
                ),
                database=db,
                blob_service_client=blobs,
            )
            for i in range(1, 3)
        ]

        try:
            with patch("writer.random.Random", _DeterministicRng):
                for w in writers:
                    await w.start()
                deadline = asyncio.get_running_loop().time() + 5.0
                while not all(w.is_completed for w in writers):
                    if asyncio.get_running_loop().time() >= deadline:
                        self.fail("Writers did not auto-complete within 5s")
                    await asyncio.sleep(0.05)

            ledgers = ("ledger_alpha", "ledger_beta", "stress_ledger", "latencystats")
            counts_after_complete = {lid: len(db[lid].docs) for lid in ledgers}
            await asyncio.sleep(0.2)
            self.assertEqual({lid: len(db[lid].docs) for lid in ledgers}, counts_after_complete)

            reader = DashboardReader(
                _make_config("dashboard", duration_seconds=0.35),
                database=db,
                blob_service_client=blobs,
            )
            app = create_dashboard_app(reader, manage_lifecycle=True)
            with TestClient(app) as client:
                snap = client.get("/api/dashboard").json()
                self.assertEqual(snap["totals"]["run_state"], "completed")
                self.assertEqual(snap["totals"]["completed_replicas"], 2)
                self.assertEqual(snap["totals"]["active_replicas"], 0)
                self.assertEqual(snap["totals"]["total_lag"], 0)
                self.assertIsNotNone(snap["totals"]["worm_write_avg_ms"])
                for rep in snap["replicas"]:
                    self.assertEqual(rep["status"], "completed")
                    self.assertIsNotNone(rep["startup_baseline"]["avg_ms"])
                    self.assertGreaterEqual(rep["worm_write_latency_ms"], 0.0)
                    self.assertGreater(rep["worm_writes"]["wins"], 0)
                root_list = client.get("/api/worm/list").json()
                self.assertTrue(root_list["configured"])
                self.assertEqual(
                    [p["prefix"] for p in root_list["prefixes"]], ["direct-worm-test/"]
                )

            checker = DirectWormGapChecker(
                app_id="direct-worm-test",
                ledger_ids=ledgers,
                checkpoints_container="checkpoints",
                database=db,
                blob_service_client=blobs,
            )
            try:
                report = await checker.check_all()
            finally:
                await checker.close()
            self.assertTrue(report.passed, report.to_json())
        finally:
            for w in writers:
                await w.stop()
        # Stopping an already-completed writer must not append another snapshot.
        self.assertEqual(
            {lid: len(db[lid].docs) for lid in ledgers},
            counts_after_complete,
        )

    async def test_worm_write_latency_defaults_to_minus_one_and_updates_from_outbox(self) -> None:
        db = FakeAsyncDatabase()
        blobs = FakeBlobServiceClient()
        writer = DirectWormWriter(
            _make_config("rep-worm", baseline_writes=0, auto_start=False),
            database=db,
            blob_service_client=blobs,
        )
        await writer.start()
        try:
            self.assertEqual(writer.stats.last_worm_write_ms, -1.0)
            self.assertTrue(await writer.append_contended("ledger_alpha", "stream-01"))
            self.assertEqual(db["ledger_alpha"].docs[0]["p"]["worm_write_latency_ms"], -1.0)

            assert writer._runtime is not None
            self.assertTrue(await writer._runtime.flush())
            measured_ms = writer.stats.last_worm_write_ms
            self.assertGreaterEqual(measured_ms, 0.0)
            snap = writer.stats.snapshot(replica_name="rep-worm", outbox_ticks=0, outbox_errors=0)
            self.assertGreaterEqual(snap["worm_writes"]["wins"], 1)

            self.assertTrue(await writer.append_contended("ledger_alpha", "stream-01"))
            self.assertEqual(
                db["ledger_alpha"].docs[1]["p"]["worm_write_latency_ms"],
                measured_ms,
            )

            class _FailingPublisher:
                async def publish(self, topic: str, event: object) -> None:
                    raise RuntimeError("blob fail")

            class _FakeEvent:
                entry = object()

            timed = TimedWormPublisher(_FailingPublisher(), writer.stats)  # type: ignore[arg-type]
            with self.assertRaises(RuntimeError):
                await timed.publish("topic", _FakeEvent())
            self.assertEqual(writer.stats.last_worm_write_ms, measured_ms)
            err_snap = writer.stats.snapshot(
                replica_name="rep-worm", outbox_ticks=0, outbox_errors=0
            )
            self.assertEqual(err_snap["worm_writes"]["errors"], 1)
            self.assertIn("blob fail", err_snap["worm_writes"]["last_error"])
        finally:
            await writer.stop(drain=False, publish_final_stats=False)

    async def test_writer_start_cleans_up_on_ensure_container_failure(self) -> None:
        db = FakeAsyncDatabase()
        blobs = FakeBlobServiceClient()
        cfg = _make_config("rep-fail", baseline_writes=0, auto_start=False)
        writer = DirectWormWriter(cfg, database=db, blob_service_client=blobs)
        with (
            patch(
                "writer.AzureBlobWormPublisher.ensure_container",
                side_effect=RuntimeError("azurite down"),
            ),
            self.assertRaises(RuntimeError),
        ):
            await writer.start()
        self.assertIsNone(writer._publisher)
        self.assertIsNone(writer._runtime)
        self.assertIsNone(writer._mongo_client)

    async def test_dashboard_read_worm_blob_catches_recursion_error(self) -> None:
        import json as _json

        db = FakeAsyncDatabase()
        blobs = FakeBlobServiceClient()
        blobs.containers.setdefault("checkpoints", {})["a/b/c/1"] = b"{}"
        reader = DashboardReader(
            _make_config("dashboard-rec"), database=db, blob_service_client=blobs
        )
        with patch.object(_json, "loads", side_effect=RecursionError("depth")):
            out = await reader.read_worm_blob("a/b/c/1")
        self.assertIsNone(out["parsed"])

    def test_compose_dashboard_healthcheck_disables_proxies(self) -> None:
        compose = (ROOT / "playground" / "loadtest_direct_worm" / "docker-compose.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("ProxyHandler({})", compose)


if __name__ == "__main__":
    unittest.main()
