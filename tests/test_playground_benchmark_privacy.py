from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from playground.benchmark_privacy.benchmark import format_report, run_benchmark  # noqa: E402
from tests._fake_mongo import FakeAsyncDatabase as _FakeDatabase  # noqa: E402


class TestPlaygroundBenchmarkPrivacy(unittest.TestCase):
    def test_validation(self) -> None:
        db = _FakeDatabase()
        for kwargs in (
            {"iterations": 0},
            {"repeats": 0},
            {"warmup": -1},
            {"history_size": 0},
            {"policy": "invalid"},
        ):
            with self.assertRaises(ValueError):
                run_benchmark(database=db, **kwargs)  # type: ignore[arg-type]

    def test_run_benchmark_fields_and_payload_policies(self) -> None:
        expected_phases = (
            "append",
            "get_latest_self",
            "get_latest_other",
            "get_history",
            "direct_query_decrypt",
        )
        for policy in ("fields", "payload"):
            with self.subTest(policy=policy):
                db = _FakeDatabase()
                results = run_benchmark(
                    iterations=4,
                    repeats=3,
                    warmup=2,
                    history_size=5,
                    policy=policy,
                    database=db,
                )
                self.assertEqual(results["config"]["policy"], policy)
                for phase in expected_phases:
                    p = results["phases"][phase]
                    for name in ("raw", "private", "private_cached"):
                        self.assertGreater(p[name]["median_ms"], 0.0)
                        self.assertEqual(p[name]["iterations"], 4)
                        self.assertEqual(p[name]["repeats"], 3)
                    for diff_key in ("private_vs_raw", "cached_vs_raw", "cached_vs_private"):
                        self.assertIn("ratio", p[diff_key])

                ver = results["verification"]
                self.assertTrue(ver["all_chains_valid"])
                self.assertTrue(ver["payloads_match"])
                self.assertTrue(ver["ciphertext_verified"])
                self.assertEqual(ver["append_docs_per_ledger"], 14)
                self.assertEqual(ver["history_docs_per_ledger"], 5)

                report = format_report(results)
                for phase in expected_phases:
                    self.assertIn(phase, report)
                self.assertIn("all_chains_valid=True", report)

    def test_verify_outputs_rejects_decrypt_count_or_version_mismatch(self) -> None:
        with (
            patch(
                "dapr_ledger.ledger.Ledger.decrypt_raw_entries",
                new_callable=AsyncMock,
                return_value=[],
            ),
            self.assertRaises(RuntimeError),
        ):
            run_benchmark(
                iterations=4,
                repeats=3,
                warmup=2,
                history_size=5,
                policy="fields",
                database=_FakeDatabase(),
            )


if __name__ == "__main__":
    unittest.main()
