#!/usr/bin/env python3
"""Run unit tests under branch+line coverage and enforce the coverage ratchet."""

from __future__ import annotations

import argparse
import copy
import json
import math
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE_PATH = Path(__file__).resolve().with_name("coverage_ratchet.json")
DEFAULT_MIN_NEW_FILE_PERCENT = 80.0


@dataclass(frozen=True)
class SuiteResult:
    """Measured branch+line coverage for one test suite."""

    name: str
    total_percent: float
    files: dict[str, float]


@dataclass
class RatchetReport:
    """Ratchet evaluation output for one test suite."""

    failures: list[str] = field(default_factory=list)
    opportunities: list[str] = field(default_factory=list)


def floor_percent(value: float) -> float:
    """Round a coverage percentage down to the nearest 0.1%."""
    return math.floor(value * 10.0 + 1e-9) / 10.0


def normalize_cov_path(raw_path: str, repo_root: Path = REPO_ROOT) -> str:
    """Normalize a coverage JSON file path to a repo-relative POSIX path."""
    path = Path(raw_path)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(repo_root.resolve())
        except ValueError:
            return path.as_posix()
    return path.as_posix()


def evaluate_suite_ratchet(
    suite_name: str,
    baseline_suite: dict[str, Any],
    actual: SuiteResult,
    *,
    min_new_file_percent: float = DEFAULT_MIN_NEW_FILE_PERCENT,
) -> RatchetReport:
    """Compare measured coverage against the suite's baseline ratchet floors."""
    report = RatchetReport()
    total_min = float(baseline_suite["total_min"])
    baseline_files: dict[str, float] = {
        k: float(v) for k, v in baseline_suite.get("files", {}).items()
    }

    if actual.total_percent + 1e-9 < total_min:
        delta = actual.total_percent - total_min
        report.failures.append(
            f"[{suite_name}] TOTAL coverage regressed: "
            f"{actual.total_percent:.2f}% < floor {total_min:.1f}% ({delta:+.2f}%)"
        )
    elif floor_percent(actual.total_percent) > total_min + 1e-9:
        report.opportunities.append(
            f"[{suite_name}] TOTAL coverage can ratchet up: "
            f"{total_min:.1f}% -> {floor_percent(actual.total_percent):.1f}% "
            f"(actual {actual.total_percent:.2f}%)"
        )

    stale = sorted(set(baseline_files) - set(actual.files))
    if stale:
        report.failures.append(
            f"[{suite_name}] Removed module(s) still in coverage baseline: "
            f"{', '.join(stale)}. Run `python scripts/check_coverage.py --update` to remove them."
        )

    unbaselined = sorted(set(actual.files) - set(baseline_files))
    if unbaselined:
        for file_path in unbaselined:
            pct = actual.files[file_path]
            if pct + 1e-9 < min_new_file_percent:
                report.failures.append(
                    f"[{suite_name}] New module {file_path} coverage {pct:.2f}% "
                    f"is below new-file minimum {min_new_file_percent:.1f}%"
                )
        report.failures.append(
            f"[{suite_name}] Unbaselined module(s): {', '.join(unbaselined)}. "
            "Run `python scripts/check_coverage.py --update` to register them."
        )

    for file_path in sorted(set(baseline_files) & set(actual.files)):
        floor_pct = baseline_files[file_path]
        actual_pct = actual.files[file_path]
        if actual_pct + 1e-9 < floor_pct:
            delta = actual_pct - floor_pct
            report.failures.append(
                f"[{suite_name}] {file_path} coverage regressed: "
                f"{actual_pct:.2f}% < floor {floor_pct:.1f}% ({delta:+.2f}%)"
            )
        elif floor_percent(actual_pct) > floor_pct + 1e-9:
            report.opportunities.append(
                f"[{suite_name}] {file_path} can ratchet up: "
                f"{floor_pct:.1f}% -> {floor_percent(actual_pct):.1f}% "
                f"(actual {actual_pct:.2f}%)"
            )

    return report


def compute_updated_baseline(
    baseline: dict[str, Any],
    results: dict[str, SuiteResult],
    *,
    allow_lower: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Compute an updated coverage baseline dictionary without lowering floors unless allowed."""
    updated = copy.deepcopy(baseline)
    min_new_file_percent = float(updated.get("min_new_file_percent", DEFAULT_MIN_NEW_FILE_PERCENT))
    errors: list[str] = []

    suites = updated.get("suites", {})
    for suite_name, actual in results.items():
        if suite_name not in suites:
            errors.append(f"Unknown suite {suite_name!r} not present in baseline.")
            continue

        suite_cfg = suites[suite_name]
        old_total = float(suite_cfg["total_min"])
        new_total = floor_percent(actual.total_percent)
        if not allow_lower and new_total + 1e-9 < old_total:
            errors.append(
                f"[{suite_name}] Refusing to lower total_min from "
                f"{old_total:.1f}% to {new_total:.1f}% (pass --allow-lower to override)."
            )
        else:
            suite_cfg["total_min"] = new_total if allow_lower else max(old_total, new_total)

        old_files = {k: float(v) for k, v in suite_cfg.get("files", {}).items()}
        new_files: dict[str, float] = {}
        for file_path in sorted(actual.files):
            actual_pct = actual.files[file_path]
            new_floor = floor_percent(actual_pct)
            if file_path in old_files:
                old_floor = old_files[file_path]
                if not allow_lower and new_floor + 1e-9 < old_floor:
                    errors.append(
                        f"[{suite_name}] Refusing to lower {file_path} from "
                        f"{old_floor:.1f}% to {new_floor:.1f}% (pass --allow-lower to override)."
                    )
                else:
                    new_files[file_path] = new_floor if allow_lower else max(old_floor, new_floor)
            else:
                if not allow_lower and actual_pct + 1e-9 < min_new_file_percent:
                    errors.append(
                        f"[{suite_name}] Refusing to add {file_path} at {actual_pct:.2f}% "
                        f"(< {min_new_file_percent:.1f}% new-file minimum; "
                        "pass --allow-lower to override)."
                    )
                else:
                    new_files[file_path] = new_floor

        suite_cfg["files"] = new_files

    return updated, errors


def run_suite_coverage(
    suite_name: str,
    suite_cfg: dict[str, Any],
    *,
    verbose: bool = True,
) -> SuiteResult | int:
    """Run unittest discovery for a suite under coverage and return parsed coverage metrics."""
    source = str(suite_cfg["source"])
    test_dir = str(suite_cfg["test_dir"])

    with tempfile.TemporaryDirectory(prefix="dapr-ledger-cov-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        cov_file = tmp_path / f".coverage.{suite_name}"
        json_path = tmp_path / f"{suite_name}.json"

        env = os.environ.copy()
        env["COVERAGE_FILE"] = str(cov_file)

        run_cmd = [
            sys.executable,
            "-m",
            "coverage",
            "run",
            f"--source={source}",
            "-m",
            "unittest",
            "discover",
            "-s",
            test_dir,
            *(["-v"] if verbose else []),
        ]
        print(f"==> Running {suite_name} suite with branch+line coverage ({test_dir})")
        run_proc = subprocess.run(run_cmd, cwd=REPO_ROOT, env=env, check=False)  # noqa: S603
        if run_proc.returncode != 0:
            return run_proc.returncode

        report_cmd = [sys.executable, "-m", "coverage", "report"]
        report_proc = subprocess.run(report_cmd, cwd=REPO_ROOT, env=env, check=False)  # noqa: S603
        if report_proc.returncode != 0:
            return report_proc.returncode

        json_cmd = [sys.executable, "-m", "coverage", "json", "-o", str(json_path)]
        json_proc = subprocess.run(json_cmd, cwd=REPO_ROOT, env=env, check=False)  # noqa: S603
        if json_proc.returncode != 0:
            return json_proc.returncode

        payload = json.loads(json_path.read_text(encoding="utf-8"))

    total_percent = float(payload["totals"]["percent_covered"])
    files = {
        normalize_cov_path(raw_path): float(data["summary"]["percent_covered"])
        for raw_path, data in payload.get("files", {}).items()
    }
    return SuiteResult(name=suite_name, total_percent=total_percent, files=files)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run test suites with branch+line coverage and enforce the coverage ratchet."
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=DEFAULT_BASELINE_PATH,
        help="Path to the coverage ratchet JSON baseline file.",
    )
    parser.add_argument(
        "--suite",
        choices=("all", "core", "cli"),
        default="all",
        help="Which test suite(s) to measure and check.",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Ratchet the baseline file upward (or prune removed modules) from measured coverage.",
    )
    parser.add_argument(
        "--allow-lower",
        action="store_true",
        help="Allow lowering floors or adding new files below minimum when used with --update.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Pass non-verbose flags to unittest discovery.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for checking or updating the test coverage ratchet."""
    args = _build_parser().parse_args(argv)
    if args.allow_lower and not args.update:
        print("ERROR: --allow-lower requires --update", file=sys.stderr)
        return 2

    baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
    all_suites: dict[str, Any] = baseline.get("suites", {})
    selected_names = list(all_suites.keys()) if args.suite == "all" else [args.suite]

    results: dict[str, SuiteResult] = {}
    for suite_name in selected_names:
        if suite_name not in all_suites:
            print(f"ERROR: suite {suite_name!r} not found in {args.baseline}", file=sys.stderr)
            return 2
        outcome = run_suite_coverage(suite_name, all_suites[suite_name], verbose=not args.quiet)
        if isinstance(outcome, int):
            return outcome
        results[suite_name] = outcome

    if args.update:
        updated, errors = compute_updated_baseline(
            baseline,
            results,
            allow_lower=args.allow_lower,
        )
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        args.baseline.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
        print(f"Updated coverage ratchet baseline at {args.baseline}")
        return 0

    min_new_file_percent = float(baseline.get("min_new_file_percent", DEFAULT_MIN_NEW_FILE_PERCENT))
    all_failures: list[str] = []
    all_opportunities: list[str] = []

    for suite_name in selected_names:
        report = evaluate_suite_ratchet(
            suite_name,
            all_suites[suite_name],
            results[suite_name],
            min_new_file_percent=min_new_file_percent,
        )
        all_failures.extend(report.failures)
        all_opportunities.extend(report.opportunities)

    if all_opportunities:
        print("\nCoverage ratchet-up opportunities (run --update to lock in):")
        for item in all_opportunities:
            print(f"  {item}")

    if all_failures:
        print("\nCoverage ratchet check FAILED:", file=sys.stderr)
        for item in all_failures:
            print(f"  {item}", file=sys.stderr)
        return 1

    summary = ", ".join(
        f"{name}={results[name].total_percent:.2f}% "
        f"(floor {float(all_suites[name]['total_min']):.1f}%)"
        for name in selected_names
    )
    print(f"\nCoverage ratchet check PASSED ({summary}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
