from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_pr_diff_size.py"


def _load_module():
    module_name = "check_pr_diff_size"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {SCRIPT_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


ds = _load_module()


class TestPrDiffSize(unittest.TestCase):
    def test_count_sloc_source_excludes_docstrings_comments_and_blanks(self) -> None:
        sample = (
            '"""Header doc.\n'
            "Line 2.\n"
            '"""\n'
            "\n"
            "# comment\n"
            "A = 1  # inline\n"
            "def f() -> int:\n"
            '    """Fn doc."""\n'
            "    return A\n"
        )
        self.assertEqual(ds.count_sloc_source(sample), 3)
        self.assertEqual(ds.count_sloc_source("   \n\n"), 0)

    def test_classify_python_path(self) -> None:
        self.assertEqual(ds.classify_python_path("src/dapr_ledger/ledger.py"), "src")
        self.assertEqual(ds.classify_python_path("tools/ledger-cli/ledger_cli/cli.py"), "src")
        self.assertEqual(ds.classify_python_path("tests/test_ledger.py"), "tests")
        self.assertEqual(ds.classify_python_path("tools/ledger-cli/tests/test_cli.py"), "tests")
        self.assertEqual(ds.classify_python_path("playground/benchmark/bare_append.py"), "other")
        self.assertEqual(ds.classify_python_path("scripts/check_pr_diff_size.py"), "other")

    def test_detect_ceiling_raises_flags_increases_and_allows_ratchets_down(self) -> None:
        base = (
            "MAX_CORE_SLOC = 8800\n"
            "MAX_ADAPTER_SLOC = 11200\n"
            "MAX_FILE_SLOC = 800\n"
            "GRANDFATHERED_LARGE_FILES: dict[str, int] = {\n"
            '    "reconcile.py": 1444,\n'
            '    "worm.py": 1123,\n'
            "}\n"
        )
        ratcheted_down = (
            "MAX_CORE_SLOC = 8500\n"
            "MAX_ADAPTER_SLOC = 11200\n"
            "MAX_FILE_SLOC = 800\n"
            "GRANDFATHERED_LARGE_FILES: dict[str, int] = {\n"
            '    "reconcile.py": 1300,\n'
            "}\n"
        )
        self.assertEqual(ds.detect_ceiling_raises(base, ratcheted_down), [])

        raised = (
            "MAX_CORE_SLOC = 9200\n"
            "MAX_ADAPTER_SLOC = 11200\n"
            "MAX_FILE_SLOC = 800\n"
            "GRANDFATHERED_LARGE_FILES: dict[str, int] = {\n"
            '    "reconcile.py": 1500,\n'
            '    "worm.py": 1123,\n'
            '    "ledger.py": 850,\n'
            "}\n"
        )
        raises = ds.detect_ceiling_raises(base, raised)
        self.assertEqual(
            raises,
            [
                "MAX_CORE_SLOC: 8800 -> 9200",
                "GRANDFATHERED_LARGE_FILES['ledger.py'] added (850)",
                "GRANDFATHERED_LARGE_FILES['reconcile.py']: 1444 -> 1500",
            ],
        )

    def test_evaluate_diff_size_limits_and_approval_override(self) -> None:
        deltas = [
            ds.FileDelta("src/dapr_ledger/a.py", "src", before=100, after=500),
            ds.FileDelta("src/dapr_ledger/b.py", "src", before=100, after=80),
            ds.FileDelta("tests/test_a.py", "tests", before=10, after=60),
        ]
        # Net src delta = +380 > 350
        failed = ds.evaluate_diff_size(deltas)
        self.assertFalse(failed.ok)
        self.assertEqual(failed.bucket_deltas["src"], 380)
        self.assertIn("Net src SLOC delta +380 exceeds limit +350", failed.violations)

        approved = ds.evaluate_diff_size(deltas, approved=True)
        self.assertTrue(approved.ok)
        summary = ds.format_markdown_summary(approved)
        self.assertIn("PASSED (override label applied)", summary)

    def test_parse_label_names(self) -> None:
        labels = ds.parse_label_names(
            labels_csv="bug, docs",
            labels_json='[{"name": "large-change-approved"}, {"name": "ci"}]',
        )
        self.assertEqual(labels, {"bug", "docs", "large-change-approved", "ci"})

    def test_collect_git_diff_report_end_to_end(self) -> None:
        import shutil

        git = shutil.which("git")
        self.assertIsNotNone(git)
        assert git is not None
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
            subprocess.run([git, "init", "-q"], cwd=repo, check=True)  # noqa: S603
            (repo / "src" / "dapr_ledger").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "src" / "dapr_ledger" / "mod.py").write_text("X = 1\n", encoding="utf-8")
            (repo / "tests" / "test_sloc.py").write_text("MAX_CORE_SLOC = 100\n", encoding="utf-8")
            subprocess.run([git, "add", "."], cwd=repo, check=True)  # noqa: S603
            subprocess.run([git, "commit", "-q", "-m", "base"], cwd=repo, env=env, check=True)  # noqa: S603
            base_sha = subprocess.check_output(  # noqa: S603
                [git, "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()

            (repo / "src" / "dapr_ledger" / "mod.py").write_text(
                "X = 1\nY = 2\nZ = 3\n", encoding="utf-8"
            )
            (repo / "tests" / "test_sloc.py").write_text("MAX_CORE_SLOC = 200\n", encoding="utf-8")
            subprocess.run([git, "add", "."], cwd=repo, check=True)  # noqa: S603
            subprocess.run([git, "commit", "-q", "-m", "head"], cwd=repo, env=env, check=True)  # noqa: S603
            head_sha = subprocess.check_output(  # noqa: S603
                [git, "rev-parse", "HEAD"], cwd=repo, text=True
            ).strip()

            report = ds.collect_git_diff_report(
                repo,
                base_ref=base_sha,
                head_ref=head_sha,
                limits={"src": 10, "tests": 10, "other": 10},
            )
            self.assertEqual(report.bucket_deltas["src"], 2)
            self.assertEqual(report.ceiling_raises, ("MAX_CORE_SLOC: 100 -> 200",))
            self.assertFalse(report.ok)


if __name__ == "__main__":
    unittest.main()
