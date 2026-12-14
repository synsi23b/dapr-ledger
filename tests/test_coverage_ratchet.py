from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_coverage.py"
BASELINE_PATH = REPO_ROOT / "scripts" / "coverage_ratchet.json"


def _load_check_coverage():
    module_name = "check_coverage"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


cc = _load_check_coverage()


class TestCoverageRatchet(unittest.TestCase):
    def test_floor_percent_boundaries(self) -> None:
        self.assertEqual(cc.floor_percent(85.1), 85.1)
        self.assertEqual(cc.floor_percent(87.16), 87.1)
        self.assertEqual(cc.floor_percent(100.0), 100.0)
        self.assertEqual(cc.floor_percent(0.0), 0.0)
        self.assertEqual(cc.floor_percent(74.298), 74.2)

    def test_evaluate_passing_exact_and_within_tenth_without_hints(self) -> None:
        baseline_suite = {
            "total_min": 87.1,
            "files": {
                "src/dapr_ledger/a.py": 90.0,
                "src/dapr_ledger/b.py": 85.1,
            },
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=87.16,
            files={
                "src/dapr_ledger/a.py": 90.05,
                "src/dapr_ledger/b.py": 85.1,
            },
        )
        report = cc.evaluate_suite_ratchet("core", baseline_suite, actual)
        self.assertEqual(report.failures, [])
        self.assertEqual(report.opportunities, [])

    def test_evaluate_emits_non_failing_ratchet_opportunity(self) -> None:
        baseline_suite = {
            "total_min": 87.1,
            "files": {"src/dapr_ledger/a.py": 90.0},
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=87.35,
            files={"src/dapr_ledger/a.py": 90.24},
        )
        report = cc.evaluate_suite_ratchet("core", baseline_suite, actual)
        self.assertEqual(report.failures, [])
        self.assertEqual(len(report.opportunities), 2)
        self.assertIn("TOTAL coverage can ratchet up: 87.1% -> 87.3%", report.opportunities[0])
        self.assertIn(
            "src/dapr_ledger/a.py can ratchet up: 90.0% -> 90.2%",
            report.opportunities[1],
        )

    def test_evaluate_fails_on_total_regression(self) -> None:
        baseline_suite = {
            "total_min": 87.1,
            "files": {"src/dapr_ledger/a.py": 90.0},
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=87.05,
            files={"src/dapr_ledger/a.py": 90.0},
        )
        report = cc.evaluate_suite_ratchet("core", baseline_suite, actual)
        self.assertEqual(len(report.failures), 1)
        self.assertIn("TOTAL coverage regressed", report.failures[0])

    def test_evaluate_fails_on_per_file_regression_even_when_total_passes(self) -> None:
        baseline_suite = {
            "total_min": 87.0,
            "files": {
                "src/dapr_ledger/a.py": 90.0,
                "src/dapr_ledger/b.py": 85.0,
            },
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=88.5,
            files={
                "src/dapr_ledger/a.py": 95.0,
                "src/dapr_ledger/b.py": 84.9,
            },
        )
        report = cc.evaluate_suite_ratchet("core", baseline_suite, actual)
        self.assertEqual(len(report.failures), 1)
        self.assertIn("src/dapr_ledger/b.py coverage regressed", report.failures[0])

    def test_evaluate_fails_on_stale_baseline_entry(self) -> None:
        baseline_suite = {
            "total_min": 87.0,
            "files": {
                "src/dapr_ledger/a.py": 90.0,
                "src/dapr_ledger/removed.py": 85.0,
            },
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=87.0,
            files={"src/dapr_ledger/a.py": 90.0},
        )
        report = cc.evaluate_suite_ratchet("core", baseline_suite, actual)
        self.assertEqual(len(report.failures), 1)
        self.assertIn("Removed module(s)", report.failures[0])
        self.assertIn("src/dapr_ledger/removed.py", report.failures[0])

    def test_evaluate_fails_on_unbaselined_new_files_above_and_below_min(self) -> None:
        baseline_suite = {
            "total_min": 87.0,
            "files": {"src/dapr_ledger/a.py": 90.0},
        }
        actual = cc.SuiteResult(
            name="core",
            total_percent=87.0,
            files={
                "src/dapr_ledger/a.py": 90.0,
                "src/dapr_ledger/new_ok.py": 82.0,
                "src/dapr_ledger/new_low.py": 75.0,
            },
        )
        report = cc.evaluate_suite_ratchet(
            "core", baseline_suite, actual, min_new_file_percent=80.0
        )
        self.assertEqual(len(report.failures), 2)
        self.assertIn("below new-file minimum 80.0%", report.failures[0])
        self.assertIn("src/dapr_ledger/new_low.py", report.failures[0])
        self.assertIn("Unbaselined module(s)", report.failures[1])
        self.assertIn("src/dapr_ledger/new_ok.py", report.failures[1])

    def test_compute_updated_baseline_ratchets_up_and_prunes_removed(self) -> None:
        baseline = {
            "metric": "branch_and_line",
            "min_new_file_percent": 80.0,
            "suites": {
                "core": {
                    "source": "src/dapr_ledger",
                    "test_dir": "tests",
                    "total_min": 87.1,
                    "files": {
                        "src/dapr_ledger/a.py": 90.0,
                        "src/dapr_ledger/removed.py": 88.0,
                    },
                }
            },
        }
        results = {
            "core": cc.SuiteResult(
                name="core",
                total_percent=88.49,
                files={
                    "src/dapr_ledger/a.py": 92.37,
                    "src/dapr_ledger/new_mod.py": 81.25,
                },
            )
        }
        updated, errors = cc.compute_updated_baseline(baseline, results, allow_lower=False)
        self.assertEqual(errors, [])
        core = updated["suites"]["core"]
        self.assertEqual(core["total_min"], 88.4)
        self.assertEqual(
            core["files"],
            {
                "src/dapr_ledger/a.py": 92.3,
                "src/dapr_ledger/new_mod.py": 81.2,
            },
        )

    def test_compute_updated_baseline_refuses_lowering_without_allow_lower(self) -> None:
        baseline = {
            "metric": "branch_and_line",
            "min_new_file_percent": 80.0,
            "suites": {
                "core": {
                    "source": "src/dapr_ledger",
                    "test_dir": "tests",
                    "total_min": 87.1,
                    "files": {"src/dapr_ledger/a.py": 90.0},
                }
            },
        }
        results = {
            "core": cc.SuiteResult(
                name="core",
                total_percent=86.5,
                files={
                    "src/dapr_ledger/a.py": 89.2,
                    "src/dapr_ledger/new_low.py": 70.0,
                },
            )
        }
        _, errors = cc.compute_updated_baseline(baseline, results, allow_lower=False)
        self.assertEqual(len(errors), 3)
        self.assertIn("Refusing to lower total_min", errors[0])
        self.assertIn("Refusing to lower src/dapr_ledger/a.py", errors[1])
        self.assertIn("Refusing to add src/dapr_ledger/new_low.py", errors[2])

    def test_compute_updated_baseline_permits_lowering_with_allow_lower(self) -> None:
        baseline = {
            "metric": "branch_and_line",
            "min_new_file_percent": 80.0,
            "suites": {
                "core": {
                    "source": "src/dapr_ledger",
                    "test_dir": "tests",
                    "total_min": 87.1,
                    "files": {"src/dapr_ledger/a.py": 90.0},
                }
            },
        }
        results = {
            "core": cc.SuiteResult(
                name="core",
                total_percent=86.59,
                files={
                    "src/dapr_ledger/a.py": 89.25,
                    "src/dapr_ledger/new_low.py": 70.05,
                },
            )
        }
        updated, errors = cc.compute_updated_baseline(baseline, results, allow_lower=True)
        self.assertEqual(errors, [])
        core = updated["suites"]["core"]
        self.assertEqual(core["total_min"], 86.5)
        self.assertEqual(
            core["files"],
            {
                "src/dapr_ledger/a.py": 89.2,
                "src/dapr_ledger/new_low.py": 70.0,
            },
        )

    def test_baseline_file_integrity(self) -> None:
        data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data.get("metric"), "branch_and_line")
        suites = data.get("suites", {})
        self.assertIn("core", suites)
        self.assertIn("cli", suites)

        for suite_name, suite_cfg in suites.items():
            total_min = float(suite_cfg["total_min"])
            self.assertGreater(total_min, 0.0, f"{suite_name} total_min must be > 0")
            self.assertLessEqual(total_min, 100.0)
            files = suite_cfg["files"]
            self.assertGreater(len(files), 0, f"{suite_name} must list files")
            for rel_path, floor in files.items():
                self.assertTrue(
                    (REPO_ROOT / rel_path).is_file(),
                    f"{suite_name} baseline lists missing file: {rel_path}",
                )
                self.assertGreaterEqual(float(floor), 0.0)
                self.assertLessEqual(float(floor), 100.0)


if __name__ == "__main__":
    unittest.main()
