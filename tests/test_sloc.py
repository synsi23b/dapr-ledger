from __future__ import annotations

import ast
import tempfile
import tokenize
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "dapr_ledger"

# Core protocol, crypto, state-machine, and runtime kernel.
# Neither any individual core file nor the total core SLOC may exceed these caps.
CORE_SLOC_BUDGET: dict[str, int] = {
    "__init__.py": 139,
    "_internal.py": 237,
    "allowlist.py": 229,
    "attestation.py": 315,
    "dapr_http.py": 454,
    "checkpoint.py": 476,
    "errors.py": 16,
    "incidents.py": 307,
    "jcs.py": 102,
    "ledger.py": 592,
    "models.py": 254,
    "outbox.py": 242,
    "policy.py": 240,
    "publisher.py": 59,
    "receiver_policy.py": 126,
    "registry.py": 722,
    "schema.py": 142,
    "signing.py": 264,
    "storage.py": 652,
    "stream_verifier.py": 760,
    "verification.py": 744,
    "version.py": 2,
    "worm_state.py": 715,
}
MAX_CORE_SLOC = 7789

# Backend/storage adapters, consumer/framework adapters, tools, and test doubles.
# Capped per-file so existing adapters do not bloat; adding a new backend only
# requires registering its own per-file entry here without raising MAX_CORE_SLOC.
ADAPTER_SLOC_BUDGET: dict[str, int] = {
    "_reconcile_eval.py": 697,
    "azure.py": 642,
    "config.py": 269,
    "dapr_state.py": 655,
    "fastapi.py": 128,
    "file_storage.py": 488,
    "mongo.py": 484,
    "postgres.py": 550,
    "receiver_client.py": 316,
    "reconcile.py": 1444,
    "reconcile_io.py": 1036,
    "subscriber.py": 179,
    "testing.py": 276,
    "watermark.py": 548,
    "worm.py": 962,
    "worm_publisher.py": 273,
    "worm_readers.py": 715,
}

_IGNORED_TOKENS = frozenset(
    {
        tokenize.ENCODING,
        tokenize.ENDMARKER,
        tokenize.NEWLINE,
        tokenize.NL,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.COMMENT,
    }
)


def count_sloc(path: Path) -> int:
    """Count physical lines of Python code, excluding blank lines, comments, and docstrings."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    docstring_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                ds = node.body[0]
                if ds.lineno is not None and ds.end_lineno is not None:
                    docstring_lines.update(range(ds.lineno, ds.end_lineno + 1))

    code_lines: set[int] = set()
    with path.open("rb") as fh:
        for tok in tokenize.tokenize(fh.readline):
            if tok.type in _IGNORED_TOKENS:
                continue
            for lineno in range(tok.start[0], tok.end[0] + 1):
                if lineno not in docstring_lines:
                    code_lines.add(lineno)
    return len(code_lines)


class TestSlocBudget(unittest.TestCase):
    def test_count_sloc_excludes_blanks_comments_and_docstrings(self) -> None:
        sample = (
            '"""Module docstring.\n'
            "Second docstring line.\n"
            '"""\n'
            "\n"
            "# standalone comment\n"
            "X = 1  # inline comment still counts as code\n"
            "\n"
            "def f() -> str:\n"
            '    """Function docstring."""\n'
            '    return "hello"\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.py"
            p.write_text(sample, encoding="utf-8")
            # Code lines: X = 1, def f() -> str:, return "hello"
            self.assertEqual(count_sloc(p), 3)

    def test_budget_tables_are_disjoint_and_cover_all_top_level_modules(self) -> None:
        overlap = set(CORE_SLOC_BUDGET) & set(ADAPTER_SLOC_BUDGET)
        self.assertEqual(overlap, set(), f"Files listed in both budgets: {sorted(overlap)}")
        self.assertEqual(sum(CORE_SLOC_BUDGET.values()), MAX_CORE_SLOC)

        actual_files = {p.name for p in SRC_DIR.glob("*.py")}
        budgeted_files = set(CORE_SLOC_BUDGET) | set(ADAPTER_SLOC_BUDGET)

        unbudgeted = sorted(actual_files - budgeted_files)
        if unbudgeted:
            details = ", ".join(
                f"{name} ({count_sloc(SRC_DIR / name)} SLOC)" for name in unbudgeted
            )
            self.fail(
                f"Unbudgeted top-level module(s) in src/dapr_ledger: {details}. "
                "Register new backends in ADAPTER_SLOC_BUDGET (without raising MAX_CORE_SLOC), "
                "or add core modules to CORE_SLOC_BUDGET while keeping total <= MAX_CORE_SLOC."
            )

        stale = sorted(budgeted_files - actual_files)
        if stale:
            self.fail(
                f"Removed module(s) still listed in SLOC budget: {', '.join(stale)}. "
                "Remove them from tests/test_sloc.py and ratchet MAX_CORE_SLOC down."
            )

    def test_core_sloc_does_not_increase(self) -> None:
        over: list[str] = []
        total = 0
        for name, budget in sorted(CORE_SLOC_BUDGET.items()):
            actual = count_sloc(SRC_DIR / name)
            total += actual
            if actual > budget:
                over.append(f"  {name}: {actual} SLOC > budget {budget} (+{actual - budget})")

        if over or total > MAX_CORE_SLOC:
            lines = ["Core SLOC budget exceeded:"]
            lines.extend(over)
            if total > MAX_CORE_SLOC:
                lines.append(
                    f"  TOTAL CORE: {total} SLOC > MAX_CORE_SLOC {MAX_CORE_SLOC} "
                    f"(+{total - MAX_CORE_SLOC})"
                )
            self.fail("\n".join(lines))

    def test_adapter_sloc_does_not_increase(self) -> None:
        over: list[str] = []
        for name, budget in sorted(ADAPTER_SLOC_BUDGET.items()):
            actual = count_sloc(SRC_DIR / name)
            if actual > budget:
                over.append(f"  {name}: {actual} SLOC > budget {budget} (+{actual - budget})")

        if over:
            self.fail("Adapter SLOC budget exceeded:\n" + "\n".join(over))


if __name__ == "__main__":
    unittest.main()
