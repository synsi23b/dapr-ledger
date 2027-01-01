#!/usr/bin/env python3
"""PR diff-size gate: bound net Python SLOC growth and guard SLOC ceiling raises."""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import subprocess
import sys
import tokenize
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_LIMITS: dict[str, int] = {
    "src": 350,
    "tests": 1000,
    "other": 500,
}
DEFAULT_APPROVAL_LABEL = "large-change-approved"
SLOC_TEST_PATH = "tests/test_sloc.py"
_BUDGET_SCALAR_NAMES = frozenset(
    {"MAX_CORE_SLOC", "MAX_ADAPTER_SLOC", "MAX_REFERENCE_SLOC", "MAX_FILE_SLOC"}
)
_BUDGET_DICT_NAMES = frozenset({"GRANDFATHERED_LARGE_FILES"})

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


@dataclass(frozen=True)
class FileDelta:
    """Net SLOC change for a single Python file."""

    path: str
    bucket: str
    before: int
    after: int

    @property
    def delta(self) -> int:
        return self.after - self.before


@dataclass(frozen=True)
class DiffSizeReport:
    """Evaluation output for one PR diff."""

    bucket_deltas: dict[str, int]
    file_deltas: tuple[FileDelta, ...]
    ceiling_raises: tuple[str, ...]
    violations: tuple[str, ...] = field(default_factory=tuple)
    approved: bool = False

    @property
    def ok(self) -> bool:
        return self.approved or not self.violations


def count_sloc_source(source: str, *, filename: str = "<string>") -> int:
    """Count physical Python SLOC excluding blanks, comments, and docstrings."""
    if not source.strip():
        return 0
    tree = ast.parse(source, filename=filename)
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
    buf = io.BytesIO(source.encode("utf-8"))
    for tok in tokenize.tokenize(buf.readline):
        if tok.type in _IGNORED_TOKENS:
            continue
        for lineno in range(tok.start[0], tok.end[0] + 1):
            if lineno not in docstring_lines:
                code_lines.add(lineno)
    return len(code_lines)


def classify_python_path(rel_path: str) -> str:
    """Classify a repo-relative POSIX Python path into src, tests, or other."""
    normalized = rel_path.lstrip("./")
    if normalized.startswith(("src/", "tools/ledger-cli/ledger_cli/")):
        return "src"
    if normalized.startswith(("tests/", "tools/ledger-cli/tests/")):
        return "tests"
    return "other"


def extract_sloc_ceilings(source: str) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    """Parse top-level SLOC scalar and dict ceilings from tests/test_sloc.py."""
    scalars: dict[str, int] = {}
    dicts: dict[str, dict[str, int]] = {}
    if not source.strip():
        return scalars, dicts
    tree = ast.parse(source, filename=SLOC_TEST_PATH)
    for stmt in tree.body:
        target_name: str | None = None
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            if isinstance(stmt.targets[0], ast.Name):
                target_name = stmt.targets[0].id
                value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value = stmt.value
        if target_name is None or value is None:
            continue
        if target_name in _BUDGET_SCALAR_NAMES:
            if isinstance(value, ast.Constant) and isinstance(value.value, int):
                scalars[target_name] = value.value
        elif target_name in _BUDGET_DICT_NAMES and isinstance(value, ast.Dict):
            parsed: dict[str, int] = {}
            for k_node, v_node in zip(value.keys, value.values, strict=True):
                if (
                    isinstance(k_node, ast.Constant)
                    and isinstance(k_node.value, str)
                    and isinstance(v_node, ast.Constant)
                    and isinstance(v_node.value, int)
                ):
                    parsed[k_node.value] = v_node.value
            dicts[target_name] = parsed
    return scalars, dicts


def _is_strict_int(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    )


def _check_head_ceiling_literals(head_tree: ast.Module) -> list[str]:
    issues: list[str] = []
    for stmt in head_tree.body:
        target_name: str | None = None
        value: ast.expr | None = None
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            target_name, value = stmt.targets[0].id, stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name, value = stmt.target.id, stmt.value
        if target_name in _BUDGET_SCALAR_NAMES and value is not None and not _is_strict_int(value):
            issues.append(f"{target_name}: non-literal ceiling expression")
        elif target_name in _BUDGET_DICT_NAMES and value is not None:
            if not isinstance(value, ast.Dict):
                issues.append(f"{target_name}: non-literal ceiling dict")
            else:
                for k_node, v_node in zip(value.keys, value.values, strict=True):
                    if (
                        k_node is None
                        or not isinstance(k_node, ast.Constant)
                        or not _is_strict_int(v_node)
                    ):
                        issues.append(f"{target_name}: non-literal ceiling entry")
                        break
    return issues


def detect_ceiling_raises(base_source: str | None, head_source: str | None) -> list[str]:
    """Return human-readable descriptions of any SLOC budget ceiling raised in the PR."""
    if not base_source:
        return []
    if not head_source:
        return [f"{SLOC_TEST_PATH} deleted or emptied"]
    base_scalars, base_dicts = extract_sloc_ceilings(base_source)
    try:
        head_tree = ast.parse(head_source, filename=SLOC_TEST_PATH)
    except SyntaxError as exc:
        return [f"{SLOC_TEST_PATH} failed to parse: {exc}"]
    head_scalars, head_dicts = extract_sloc_ceilings(head_source)
    raises: list[str] = _check_head_ceiling_literals(head_tree)
    for name in sorted(_BUDGET_SCALAR_NAMES):
        if name in base_scalars and name not in head_scalars:
            raises.append(f"{name}: removed from {SLOC_TEST_PATH}")
        elif (
            name in base_scalars
            and name in head_scalars
            and head_scalars[name] > base_scalars[name]
        ):
            raises.append(f"{name}: {base_scalars[name]} -> {head_scalars[name]}")
    for dict_name in sorted(_BUDGET_DICT_NAMES):
        if dict_name in base_dicts and dict_name not in head_dicts:
            raises.append(f"{dict_name}: removed from {SLOC_TEST_PATH}")
            continue
        base_map = base_dicts.get(dict_name, {})
        head_map = head_dicts.get(dict_name, {})
        for key, new_val in sorted(head_map.items()):
            if key not in base_map:
                raises.append(f"{dict_name}[{key!r}] added ({new_val})")
            elif new_val > base_map[key]:
                raises.append(f"{dict_name}[{key!r}]: {base_map[key]} -> {new_val}")
    return list(dict.fromkeys(raises))


def evaluate_diff_size(
    file_deltas: Sequence[FileDelta],
    *,
    limits: Mapping[str, int] = DEFAULT_LIMITS,
    ceiling_raises: Sequence[str] = (),
    approved: bool = False,
) -> DiffSizeReport:
    """Evaluate bucket SLOC deltas and SLOC ceiling raises against configured limits."""
    bucket_deltas: dict[str, int] = dict.fromkeys(limits, 0)
    for item in file_deltas:
        bucket_deltas[item.bucket] = bucket_deltas.get(item.bucket, 0) + item.delta

    violations: list[str] = []
    for bucket, limit in limits.items():
        net = bucket_deltas.get(bucket, 0)
        if net > limit:
            violations.append(f"Net {bucket} SLOC delta +{net} exceeds limit +{limit}")
    for desc in ceiling_raises:
        violations.append(f"SLOC budget ceiling raised without approval: {desc}")

    return DiffSizeReport(
        bucket_deltas=bucket_deltas,
        file_deltas=tuple(file_deltas),
        ceiling_raises=tuple(ceiling_raises),
        violations=tuple(violations),
        approved=approved,
    )


def _git_stdout(repo_root: Path, args: Sequence[str]) -> bytes:
    proc = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=repo_root,
        check=True,
        capture_output=True,
    )
    return proc.stdout


def _git_show_text(repo_root: Path, ref: str, rel_path: str) -> str | None:
    proc = subprocess.run(  # noqa: S603
        ["git", "show", f"{ref}:{rel_path}"],  # noqa: S607
        cwd=repo_root,
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def parse_name_status_z(raw: bytes) -> list[tuple[str, str | None, str | None]]:
    """Parse `git diff --name-status -z` into (status_code, old_path, new_path) tuples."""
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00") if t]
    out: list[tuple[str, str | None, str | None]] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        code = status[0]
        if code in ("R", "C"):
            old_path, new_path = tokens[idx], tokens[idx + 1]
            idx += 2
            out.append((code, old_path, new_path))
        elif code == "A":
            new_path = tokens[idx]
            idx += 1
            out.append((code, None, new_path))
        elif code == "D":
            old_path = tokens[idx]
            idx += 1
            out.append((code, old_path, None))
        else:
            path = tokens[idx]
            idx += 1
            out.append((code, path, path))
    return out


def _sloc_at(repo_root: Path, ref: str, path: str) -> int:
    src = _git_show_text(repo_root, ref, path)
    return count_sloc_source(src, filename=path) if src else 0


def _collect_entry_deltas(
    repo_root: Path,
    merge_base: str,
    head_ref: str,
    code: str,
    old_path: str | None,
    new_path: str | None,
) -> list[FileDelta]:
    if code in ("R", "C") and old_path and new_path and old_path != new_path:
        old_bucket = classify_python_path(old_path) if old_path.endswith(".py") else None
        new_bucket = classify_python_path(new_path) if new_path.endswith(".py") else None
        if old_bucket == new_bucket and old_bucket is not None:
            return [
                FileDelta(
                    path=new_path,
                    bucket=new_bucket,
                    before=_sloc_at(repo_root, merge_base, old_path),
                    after=_sloc_at(repo_root, head_ref, new_path),
                )
            ]
        out: list[FileDelta] = []
        if code == "R" and old_bucket is not None:
            out.append(
                FileDelta(
                    path=old_path,
                    bucket=old_bucket,
                    before=_sloc_at(repo_root, merge_base, old_path),
                    after=0,
                )
            )
        if new_bucket is not None:
            out.append(
                FileDelta(
                    path=new_path,
                    bucket=new_bucket,
                    before=0,
                    after=_sloc_at(repo_root, head_ref, new_path),
                )
            )
        return out
    display_path = new_path or old_path or ""
    if not display_path.endswith(".py"):
        return []
    return [
        FileDelta(
            path=display_path,
            bucket=classify_python_path(display_path),
            before=_sloc_at(repo_root, merge_base, old_path) if old_path else 0,
            after=_sloc_at(repo_root, head_ref, new_path) if new_path else 0,
        )
    ]


def collect_git_diff_report(
    repo_root: Path,
    *,
    base_ref: str,
    head_ref: str,
    limits: Mapping[str, int] = DEFAULT_LIMITS,
    approved: bool = False,
) -> DiffSizeReport:
    """Compute a DiffSizeReport for `base_ref...head_ref` in a git repository."""
    merge_base = _git_stdout(repo_root, ["merge-base", base_ref, head_ref]).decode("utf-8").strip()
    raw_status = _git_stdout(repo_root, ["diff", "--name-status", "-z", merge_base, head_ref])
    changes = parse_name_status_z(raw_status)

    file_deltas: list[FileDelta] = []
    sloc_file_touched = False
    for code, old_path, new_path in changes:
        if old_path == SLOC_TEST_PATH or new_path == SLOC_TEST_PATH:
            sloc_file_touched = True
        file_deltas.extend(
            _collect_entry_deltas(repo_root, merge_base, head_ref, code, old_path, new_path)
        )

    ceiling_raises: list[str] = []
    if sloc_file_touched:
        base_sloc_src = _git_show_text(repo_root, merge_base, SLOC_TEST_PATH)
        head_sloc_src = _git_show_text(repo_root, head_ref, SLOC_TEST_PATH)
        ceiling_raises = detect_ceiling_raises(base_sloc_src, head_sloc_src)

    return evaluate_diff_size(
        file_deltas,
        limits=limits,
        ceiling_raises=ceiling_raises,
        approved=approved,
    )


def parse_label_names(*, labels_csv: str | None = None, labels_json: str | None = None) -> set[str]:
    """Parse PR label names from comma-separated text or GitHub's labels JSON."""
    names: set[str] = set()
    if labels_csv:
        names.update(item.strip() for item in labels_csv.split(",") if item.strip())
    if labels_json and labels_json.strip():
        parsed = json.loads(labels_json)
        if isinstance(parsed, list):
            for entry in parsed:
                if isinstance(entry, str) and entry.strip():
                    names.add(entry.strip())
                elif isinstance(entry, dict) and isinstance(entry.get("name"), str):
                    names.add(entry["name"].strip())
    return names


def format_markdown_summary(
    report: DiffSizeReport,
    *,
    limits: Mapping[str, int] = DEFAULT_LIMITS,
    approval_label: str = DEFAULT_APPROVAL_LABEL,
) -> str:
    """Format a concise Markdown report suitable for stdout or GITHUB_STEP_SUMMARY."""
    status = (
        "PASSED (override label applied)"
        if (report.approved and report.violations)
        else ("PASSED" if report.ok else "FAILED")
    )
    lines = [
        f"## PR Diff Size Check: {status}",
        "",
        "| Bucket | Net SLOC | Limit | Status |",
        "| --- | ---: | ---: | --- |",
    ]
    for bucket, limit in limits.items():
        net = report.bucket_deltas.get(bucket, 0)
        mark = "OVER" if net > limit else "ok"
        lines.append(f"| `{bucket}` | `{net:+d}` | `+{limit}` | {mark} |")

    top_files = sorted(
        (f for f in report.file_deltas if f.delta != 0),
        key=lambda f: (-f.delta, f.path),
    )[:10]
    if top_files:
        lines.extend(["", "### Largest Python SLOC Changes", ""])
        for item in top_files:
            lines.append(
                f"- `{item.path}` ({item.bucket}): `{item.before}` -> `{item.after}` "
                f"(`{item.delta:+d}`)"
            )

    if report.violations:
        lines.extend(["", "### Violations", ""])
        for msg in report.violations:
            lines.append(f"- {msg}")
        if not report.approved:
            lines.extend(
                [
                    "",
                    f"Simplify/split the change or apply the `{approval_label}` PR label "
                    "for intentional large changes or release re-baselining.",
                ]
            )
    return "\n".join(lines) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Base git ref or commit SHA")
    parser.add_argument("--head", default="HEAD", help="Head git ref or commit SHA (default: HEAD)")
    parser.add_argument(
        "--max-src-sloc",
        type=int,
        default=DEFAULT_LIMITS["src"],
        help=f"Max net SLOC delta for src/ (default: {DEFAULT_LIMITS['src']})",
    )
    parser.add_argument(
        "--max-tests-sloc",
        type=int,
        default=DEFAULT_LIMITS["tests"],
        help=f"Max net SLOC delta for tests/ (default: {DEFAULT_LIMITS['tests']})",
    )
    parser.add_argument(
        "--max-other-sloc",
        type=int,
        default=DEFAULT_LIMITS["other"],
        help=(
            f"Max net SLOC delta for scripts/playground/other (default: {DEFAULT_LIMITS['other']})"
        ),
    )
    parser.add_argument(
        "--approval-label",
        default=DEFAULT_APPROVAL_LABEL,
        help=f"PR label that approves exceeding limits (default: {DEFAULT_APPROVAL_LABEL})",
    )
    parser.add_argument("--labels", default=None, help="Comma-separated PR label names")
    parser.add_argument(
        "--labels-json",
        default=None,
        help="GitHub pull_request.labels JSON (or set PR_LABELS_JSON env var)",
    )
    parser.add_argument(
        "--approved",
        action="store_true",
        help="Explicitly approve exceeding diff-size limits",
    )
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    limits = {
        "src": args.max_src_sloc,
        "tests": args.max_tests_sloc,
        "other": args.max_other_sloc,
    }
    labels_json = (
        args.labels_json if args.labels_json is not None else os.environ.get("PR_LABELS_JSON")
    )
    labels = parse_label_names(labels_csv=args.labels, labels_json=labels_json)
    approved = bool(args.approved or args.approval_label in labels)

    repo_root = Path(__file__).resolve().parents[1]
    report = collect_git_diff_report(
        repo_root,
        base_ref=args.base,
        head_ref=args.head,
        limits=limits,
        approved=approved,
    )
    summary = format_markdown_summary(report, limits=limits, approval_label=args.approval_label)
    sys.stdout.write(summary)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with Path(step_summary).open("a", encoding="utf-8") as fh:
            fh.write(summary)

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
