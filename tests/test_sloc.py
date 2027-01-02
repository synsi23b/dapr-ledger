from __future__ import annotations

import ast
import tempfile
import tokenize
import unittest
from pathlib import Path

try:
    from tests.test_imports import ADAPTER_MODULES, CORE_MODULES
except ImportError:
    from test_imports import ADAPTER_MODULES, CORE_MODULES

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "dapr_ledger"
REFERENCE_DIR = SRC_DIR / "reference"
OPS_DIR = SRC_DIR / "ops"

# Coarse architectural tier budgets (~10-15% headroom above current size).
# Re-baseline deliberately on releases rather than bumping on every commit.
MAX_CORE_SLOC = 10500
MAX_ADAPTER_SLOC = 14500
MAX_REFERENCE_SLOC = 2000
MAX_OPS_SLOC = 6800

# Uniform per-file SLOC ceiling for all modules under src/dapr_ledger/.
# Keeps individual modules focused and encourages splitting instead of piling on.
MAX_FILE_SLOC = 800

# Legacy files currently above MAX_FILE_SLOC (relative POSIX paths under src/dapr_ledger/).
# These ceilings are ratchet-only: never raise them, and remove entries once a file
# drops at or below MAX_FILE_SLOC.
GRANDFATHERED_LARGE_FILES: dict[str, int] = {
    "reconcile.py": 1444,
    "reconcile_io.py": 1078,
    "worm.py": 1123,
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


def _iter_package_python_files() -> list[Path]:
    return sorted(p for p in SRC_DIR.rglob("*.py") if "__pycache__" not in p.parts)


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

    def test_tier_sloc_budgets(self) -> None:
        core_total = sum(count_sloc(SRC_DIR / name) for name in CORE_MODULES)
        adapter_total = sum(count_sloc(SRC_DIR / name) for name in ADAPTER_MODULES)
        reference_files = sorted(
            p for p in REFERENCE_DIR.rglob("*.py") if "__pycache__" not in p.parts
        )
        reference_total = sum(count_sloc(p) for p in reference_files)
        ops_files = (
            sorted(p for p in OPS_DIR.rglob("*.py") if "__pycache__" not in p.parts)
            if OPS_DIR.is_dir()
            else []
        )
        ops_total = sum(count_sloc(p) for p in ops_files)

        over: list[str] = []
        if core_total > MAX_CORE_SLOC:
            over.append(
                f"  CORE: {core_total} SLOC > MAX_CORE_SLOC {MAX_CORE_SLOC} "
                f"(+{core_total - MAX_CORE_SLOC})"
            )
        if adapter_total > MAX_ADAPTER_SLOC:
            over.append(
                f"  ADAPTER: {adapter_total} SLOC > MAX_ADAPTER_SLOC {MAX_ADAPTER_SLOC} "
                f"(+{adapter_total - MAX_ADAPTER_SLOC})"
            )
        if reference_total > MAX_REFERENCE_SLOC:
            over.append(
                f"  REFERENCE: {reference_total} SLOC > MAX_REFERENCE_SLOC {MAX_REFERENCE_SLOC} "
                f"(+{reference_total - MAX_REFERENCE_SLOC})"
            )
        if ops_total > MAX_OPS_SLOC:
            over.append(
                f"  OPS: {ops_total} SLOC > MAX_OPS_SLOC {MAX_OPS_SLOC} "
                f"(+{ops_total - MAX_OPS_SLOC})"
            )

        if over:
            self.fail("Tier SLOC budget exceeded:\n" + "\n".join(over))

    def test_per_file_sloc_ceiling(self) -> None:
        actual_files = {p.relative_to(SRC_DIR).as_posix(): p for p in _iter_package_python_files()}

        stale = sorted(set(GRANDFATHERED_LARGE_FILES) - set(actual_files))
        if stale:
            self.fail(
                f"Removed module(s) still listed in GRANDFATHERED_LARGE_FILES: {', '.join(stale)}."
            )

        over: list[str] = []
        ratchet_ready: list[str] = []
        for rel_path, path in sorted(actual_files.items()):
            actual = count_sloc(path)
            if rel_path in GRANDFATHERED_LARGE_FILES:
                ceiling = GRANDFATHERED_LARGE_FILES[rel_path]
                if ceiling <= MAX_FILE_SLOC:
                    ratchet_ready.append(
                        f"  {rel_path}: ceiling {ceiling} <= MAX_FILE_SLOC {MAX_FILE_SLOC}"
                    )
                elif actual <= MAX_FILE_SLOC:
                    ratchet_ready.append(
                        f"  {rel_path}: {actual} SLOC <= MAX_FILE_SLOC {MAX_FILE_SLOC} "
                        "(remove from GRANDFATHERED_LARGE_FILES)"
                    )
                elif actual > ceiling:
                    over.append(
                        f"  {rel_path}: {actual} SLOC > grandfathered ceiling {ceiling} "
                        f"(+{actual - ceiling})"
                    )
            elif actual > MAX_FILE_SLOC:
                over.append(
                    f"  {rel_path}: {actual} SLOC > MAX_FILE_SLOC {MAX_FILE_SLOC} "
                    f"(+{actual - MAX_FILE_SLOC})"
                )

        if over:
            self.fail("Per-file SLOC ceiling exceeded:\n" + "\n".join(over))
        if ratchet_ready:
            self.fail(
                "Grandfathered file(s) now fit within MAX_FILE_SLOC; remove them from "
                "GRANDFATHERED_LARGE_FILES:\n" + "\n".join(ratchet_ready)
            )


if __name__ == "__main__":
    unittest.main()
