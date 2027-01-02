from __future__ import annotations

import ast
import tempfile
import unittest
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "dapr_ledger"
PACKAGE_NAME = "dapr_ledger"

# Architectural layer classification for top-level modules in src/dapr_ledger/.
# Core modules contain the protocol, crypto, state-machine, and runtime kernel and
# must not import adapter or reference modules.
CORE_MODULES: frozenset[str] = frozenset(
    {
        "__init__.py",
        "_internal.py",
        "allowlist.py",
        "attestation.py",
        "checkpoint.py",
        "dapr_http.py",
        "errors.py",
        "incidents.py",
        "jcs.py",
        "ledger.py",
        "models.py",
        "outbox.py",
        "policy.py",
        "_privacy_codec.py",
        "privacy.py",
        "privacy_cache.py",
        "publisher.py",
        "receiver_policy.py",
        "registry.py",
        "schema.py",
        "signing.py",
        "storage.py",
        "stream_verifier.py",
        "verification.py",
        "version.py",
        "worm_state.py",
    }
)

# Backend/storage adapters, consumer/framework adapters, reconciler/WORM tooling,
# and test doubles. Adapter modules may import core modules, never reference/.
ADAPTER_MODULES: frozenset[str] = frozenset(
    {
        "_privacy_dapr.py",
        "_reconcile_eval.py",
        "azure.py",
        "azure_blob.py",
        "config.py",
        "dapr_state.py",
        "fastapi.py",
        "file_storage.py",
        "mongo.py",
        "postgres.py",
        "privacy_admin.py",
        "privacy_stores.py",
        "receiver_client.py",
        "reconcile.py",
        "reconcile_io.py",
        "reconcile_reports.py",
        "storage_ops.py",
        "subscriber.py",
        "testing.py",
        "watermark.py",
        "worm.py",
        "worm_publisher.py",
        "worm_readers.py",
    }
)

ImportKind = Literal["top_level", "type_checking", "local"]


@dataclass(frozen=True, slots=True)
class ImportEdge:
    """Directed internal import edge discovered via AST inspection."""

    source: str
    target: str
    lineno: int
    kind: ImportKind


def discover_modules(package_dir: Path, package_name: str) -> dict[str, Path]:
    """Return mapping of dotted module name to file path for all Python modules in package_dir."""
    modules: dict[str, Path] = {}
    for path in sorted(package_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(package_dir)
        parts = list(rel.parts)
        if parts[-1] == "__init__.py":
            mod_parts = [package_name, *parts[:-1]]
        else:
            mod_parts = [package_name, *parts[:-1], path.stem]
        modules[".".join(mod_parts)] = path
    return modules


def _resolve_known_module(candidate: str, known_modules: set[str]) -> str | None:
    """Return the longest dot-separated prefix of candidate present in known_modules."""
    parts = candidate.split(".")
    for idx in range(len(parts), 0, -1):
        prefix = ".".join(parts[:idx])
        if prefix in known_modules:
            return prefix
    return None


def _resolve_import_from_base(source: str, is_package: bool, node: ast.ImportFrom) -> str:
    """Resolve the target module string of an `ImportFrom` node."""
    if node.level > 0:
        pkg_parts = source.split(".") if is_package else source.split(".")[:-1]
        up = node.level - 1
        if up > len(pkg_parts):
            return ""
        anchor = pkg_parts[: len(pkg_parts) - up]
        if node.module:
            anchor.extend(node.module.split("."))
        return ".".join(anchor)
    return node.module or ""


def _collect_exported_names(tree: ast.Module) -> set[str]:
    """Return top-level symbols defined or explicitly re-exported (PEP 484) in a module."""
    names: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(stmt.name)
        elif hasattr(ast, "TypeAlias") and isinstance(stmt, ast.TypeAlias):
            if isinstance(stmt.name, ast.Name):
                names.add(stmt.name.id)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
                    if target.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                        for elt in stmt.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                names.add(elt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            names.add(stmt.target.id)
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                if alias.asname == alias.name:
                    names.add(alias.name)
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname == alias.name:
                    names.add(alias.asname)
    return names


def find_transitive_internal_imports(package_dir: Path, package_name: str) -> list[str]:
    """Find non-root imports of symbols not defined or explicitly re-exported by target module."""
    modules = discover_modules(package_dir, package_name)
    known_modules = set(modules)
    trees: dict[str, ast.Module] = {}
    exported: dict[str, set[str]] = {}
    for mod_name, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        trees[mod_name] = tree
        exported[mod_name] = _collect_exported_names(tree)

    violations: list[str] = []
    for mod_name, path in modules.items():
        if mod_name == package_name:
            continue
        is_pkg = path.name == "__init__.py"
        for node in ast.walk(trees[mod_name]):
            if not isinstance(node, ast.ImportFrom):
                continue
            target_mod = _resolve_import_from_base(mod_name, is_pkg, node)
            if not target_mod or target_mod == package_name or target_mod not in known_modules:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                if f"{target_mod}.{alias.name}" in known_modules:
                    continue
                if alias.name not in exported[target_mod]:
                    violations.append(
                        f"{mod_name}:L{node.lineno} imports {alias.name!r} from {target_mod} "
                        "(not defined or re-exported there)"
                    )
    return sorted(violations)


def _is_type_checking_guard(test: ast.expr) -> bool:
    """Return True when an `if` condition guards a `TYPE_CHECKING` block."""
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    if isinstance(test, ast.Attribute):
        return test.attr == "TYPE_CHECKING"
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_is_type_checking_guard(val) for val in test.values)
    return False


class _ImportCollector(ast.NodeVisitor):
    """AST visitor classifying internal imports as top_level, type_checking, or local."""

    def __init__(
        self,
        *,
        source: str,
        is_package: bool,
        known_modules: set[str],
    ) -> None:
        self._source = source
        self._is_package = is_package
        self._known_modules = known_modules
        self._in_function = False
        self._in_type_checking = False
        self.edges: list[ImportEdge] = []

    def _current_kind(self) -> ImportKind:
        if self._in_type_checking:
            return "type_checking"
        if self._in_function:
            return "local"
        return "top_level"

    def _record(self, target: str | None, lineno: int) -> None:
        if target is not None:
            self.edges.append(
                ImportEdge(
                    source=self._source,
                    target=target,
                    lineno=lineno,
                    kind=self._current_kind(),
                )
            )

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        self.visit(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        for type_param in getattr(node, "type_params", ()):
            self.visit(type_param)

        prev = self._in_function
        self._in_function = True
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._in_function = prev

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_If(self, node: ast.If) -> None:
        if _is_type_checking_guard(node.test):
            self.visit(node.test)
            prev = self._in_type_checking
            self._in_type_checking = True
            try:
                for stmt in node.body:
                    self.visit(stmt)
            finally:
                self._in_type_checking = prev
            for stmt in node.orelse:
                self.visit(stmt)
            return

        if (
            isinstance(node.test, ast.UnaryOp)
            and isinstance(node.test.op, ast.Not)
            and _is_type_checking_guard(node.test.operand)
        ):
            self.visit(node.test)
            for stmt in node.body:
                self.visit(stmt)
            prev = self._in_type_checking
            self._in_type_checking = True
            try:
                for stmt in node.orelse:
                    self.visit(stmt)
            finally:
                self._in_type_checking = prev
            return

        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            target = _resolve_known_module(alias.name, self._known_modules)
            self._record(target, node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = _resolve_import_from_base(self._source, self._is_package, node)
        if not base:
            return

        for alias in node.names:
            candidate = base if alias.name == "*" else f"{base}.{alias.name}"
            target = _resolve_known_module(candidate, self._known_modules)
            self._record(target, node.lineno)


def collect_package_imports(
    package_dir: Path, package_name: str
) -> tuple[dict[str, Path], list[ImportEdge]]:
    """Parse all modules under package_dir and return discovered modules and sorted import edges."""
    modules = discover_modules(package_dir, package_name)
    known_modules = set(modules)
    edge_set: set[ImportEdge] = set()

    for mod_name, path in modules.items():
        source_text = path.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(path))
        collector = _ImportCollector(
            source=mod_name,
            is_package=(path.name == "__init__.py"),
            known_modules=known_modules,
        )
        collector.visit(tree)
        edge_set.update(collector.edges)

    edges = sorted(edge_set, key=lambda e: (e.source, e.lineno, e.target, e.kind))
    return modules, edges


def find_import_cycles(
    edges: Sequence[ImportEdge], *, kinds: Collection[ImportKind] | None = None
) -> list[list[str]]:
    """Return normalized, deduplicated directed import cycles across edges matching kinds."""
    adj: dict[str, set[str]] = {}
    for edge in edges:
        if kinds is not None and edge.kind not in kinds:
            continue
        adj.setdefault(edge.source, set()).add(edge.target)
        adj.setdefault(edge.target, set())

    color: dict[str, int] = dict.fromkeys(adj, 0)  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        color[node] = 1
        stack.append(node)
        for nxt in sorted(adj[node]):
            state = color[nxt]
            if state == 1:
                raw_cycle = stack[stack.index(nxt) :]
                min_idx = min(range(len(raw_cycle)), key=raw_cycle.__getitem__)
                rotated = raw_cycle[min_idx:] + raw_cycle[:min_idx]
                cycles.add((*rotated, rotated[0]))
            elif state == 0:
                dfs(nxt)
        stack.pop()
        color[node] = 2

    for start in sorted(adj):
        if color[start] == 0:
            dfs(start)

    return [list(c) for c in sorted(cycles)]


def format_cycles(
    cycles: Sequence[Sequence[str]],
    edges: Sequence[ImportEdge],
    *,
    kinds: Collection[ImportKind] | None = None,
) -> str:
    """Format detected import cycles with line numbers and import kinds for failure messages."""
    by_pair: dict[tuple[str, str], list[ImportEdge]] = {}
    for edge in edges:
        if kinds is not None and edge.kind not in kinds:
            continue
        by_pair.setdefault((edge.source, edge.target), []).append(edge)

    lines: list[str] = []
    for cycle in cycles:
        hops = []
        for src, dst in zip(cycle, cycle[1:], strict=True):
            hits = by_pair.get((src, dst), [])
            loc = ", ".join(f"L{e.lineno}:{e.kind}" for e in hits)
            hops.append(f"{src} -> {dst} ({loc})")
        lines.append("  " + " | ".join(hops))
    return "\n".join(lines)


def _write_temp_package(tmp_dir: Path, package_name: str, files: dict[str, str]) -> Path:
    pkg_dir = tmp_dir / package_name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    for rel_path, content in files.items():
        target = pkg_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return pkg_dir


class TestImportAnalyzer(unittest.TestCase):
    def test_detects_direct_and_transitive_top_level_cycles(self) -> None:
        scenarios = [
            (
                "two_node",
                {
                    "__init__.py": "",
                    "a.py": "from pkg import b\n",
                    "b.py": "import pkg.a\n",
                },
                [["pkg.a", "pkg.b", "pkg.a"]],
            ),
            (
                "three_node",
                {
                    "__init__.py": "",
                    "a.py": "from pkg.b import X\n",
                    "b.py": "from pkg.c import Y\n",
                    "c.py": "from pkg.a import Z\n",
                },
                [["pkg.a", "pkg.b", "pkg.c", "pkg.a"]],
            ),
            (
                "self_import",
                {
                    "__init__.py": "",
                    "a.py": "import pkg.a\n",
                },
                [["pkg.a", "pkg.a"]],
            ),
        ]
        for label, files, expected in scenarios:
            with self.subTest(scenario=label), tempfile.TemporaryDirectory() as tmp:
                pkg_dir = _write_temp_package(Path(tmp), "pkg", files)
                _, edges = collect_package_imports(pkg_dir, "pkg")
                cycles = find_import_cycles(edges, kinds={"top_level"})
                self.assertEqual(cycles, expected)

    def test_detects_relative_and_package_init_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = _write_temp_package(
                Path(tmp),
                "pkg",
                {
                    "__init__.py": "from .a import VALUE\n",
                    "a.py": "from . import b\nVALUE = 1\n",
                    "b.py": "from pkg import VALUE\n",
                },
            )
            _, edges = collect_package_imports(pkg_dir, "pkg")
            cycles = find_import_cycles(edges, kinds={"top_level"})
            self.assertEqual(cycles, [["pkg", "pkg.a", "pkg.b", "pkg"]])

    def test_distinguishes_top_level_type_checking_and_local_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = _write_temp_package(
                Path(tmp),
                "pkg",
                {
                    "__init__.py": "",
                    "a.py": (
                        "from typing import TYPE_CHECKING\n"
                        "if TYPE_CHECKING:\n"
                        "    from pkg import b\n"
                        "else:\n"
                        "    import pkg.c\n"
                        "class Holder:\n"
                        "    import pkg.d\n"
                        "def helper() -> None:\n"
                        "    from pkg import e\n"
                    ),
                    "b.py": "from pkg import a\n",
                    "c.py": "from pkg import a\n",
                    "d.py": "from pkg import a\n",
                    "e.py": "from pkg import a\n",
                },
            )
            _, edges = collect_package_imports(pkg_dir, "pkg")
            edge_kinds = {(e.source, e.target): e.kind for e in edges}
            self.assertEqual(edge_kinds[("pkg.a", "pkg.b")], "type_checking")
            self.assertEqual(edge_kinds[("pkg.a", "pkg.c")], "top_level")
            self.assertEqual(edge_kinds[("pkg.a", "pkg.d")], "top_level")
            self.assertEqual(edge_kinds[("pkg.a", "pkg.e")], "local")

            top_cycles = find_import_cycles(edges, kinds={"top_level"})
            self.assertEqual(
                top_cycles,
                [["pkg.a", "pkg.c", "pkg.a"], ["pkg.a", "pkg.d", "pkg.a"]],
            )

            all_cycles = find_import_cycles(edges)
            self.assertEqual(
                all_cycles,
                [
                    ["pkg.a", "pkg.b", "pkg.a"],
                    ["pkg.a", "pkg.c", "pkg.a"],
                    ["pkg.a", "pkg.d", "pkg.a"],
                    ["pkg.a", "pkg.e", "pkg.a"],
                ],
            )

    def test_acyclic_diamond_dag_reports_no_cycles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = _write_temp_package(
                Path(tmp),
                "pkg",
                {
                    "__init__.py": "",
                    "a.py": "from pkg import b, c\n",
                    "b.py": "from pkg import d\n",
                    "c.py": "from pkg import d\n",
                    "d.py": "X = 1\n",
                },
            )
            _, edges = collect_package_imports(pkg_dir, "pkg")
            self.assertEqual(find_import_cycles(edges), [])

    def test_detects_accidental_transitive_imports_but_allows_explicit_reexports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pkg_dir = _write_temp_package(
                Path(tmp),
                "pkg",
                {
                    "__init__.py": "",
                    "leaf.py": "X = 1\nY = 2\n",
                    "mid.py": "from pkg.leaf import X\nfrom pkg.leaf import Y as Y\n",
                    "bad.py": "from pkg.mid import X\n",
                    "good.py": "from pkg.mid import Y\n",
                },
            )
            self.assertEqual(
                find_transitive_internal_imports(pkg_dir, "pkg"),
                [
                    "pkg.bad:L1 imports 'X' from pkg.mid (not defined or re-exported there)",
                ],
            )


class TestPackageImports(unittest.TestCase):
    modules: dict[str, Path]
    edges: list[ImportEdge]

    @classmethod
    def setUpClass(cls) -> None:
        cls.modules, cls.edges = collect_package_imports(SRC_DIR, PACKAGE_NAME)

    def test_no_top_level_circular_imports(self) -> None:
        cycles = find_import_cycles(self.edges, kinds={"top_level"})
        if cycles:
            details = format_cycles(cycles, self.edges, kinds={"top_level"})
            self.fail(f"Top-level circular imports detected in {PACKAGE_NAME}:\n{details}")

    def test_no_circular_imports_including_type_checking_and_local(self) -> None:
        cycles = find_import_cycles(self.edges)
        if cycles:
            details = format_cycles(cycles, self.edges)
            self.fail(
                "Circular imports (including TYPE_CHECKING / local imports) detected in "
                f"{PACKAGE_NAME}:\n{details}"
            )

    def test_module_classification_is_disjoint_and_complete(self) -> None:
        overlap = CORE_MODULES & ADAPTER_MODULES
        self.assertEqual(overlap, set(), f"Modules listed in both layers: {sorted(overlap)}")

        actual_files = {p.name for p in SRC_DIR.glob("*.py")}
        classified = CORE_MODULES | ADAPTER_MODULES

        unclassified = sorted(actual_files - classified)
        if unclassified:
            self.fail(
                f"Unclassified top-level module(s) in src/dapr_ledger: {', '.join(unclassified)}. "
                "Register each new top-level module in CORE_MODULES or ADAPTER_MODULES in "
                "tests/test_imports.py."
            )

        stale = sorted(classified - actual_files)
        if stale:
            self.fail(
                f"Removed module(s) still listed in CORE_MODULES/ADAPTER_MODULES: "
                f"{', '.join(stale)}. Remove them from tests/test_imports.py."
            )

    def test_core_modules_do_not_import_adapters_or_reference(self) -> None:
        core_modules = {
            f"{PACKAGE_NAME}.{name[:-3]}" for name in CORE_MODULES if name != "__init__.py"
        }
        adapter_modules = {f"{PACKAGE_NAME}.{name[:-3]}" for name in ADAPTER_MODULES}
        reference_modules = {
            m
            for m in self.modules
            if m == f"{PACKAGE_NAME}.reference" or m.startswith(f"{PACKAGE_NAME}.reference.")
        }
        forbidden_targets = adapter_modules | reference_modules
        violations = [
            e for e in self.edges if e.source in core_modules and e.target in forbidden_targets
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(
                "Core modules must not import adapter or reference modules "
                f"(except __init__.py):\n{details}"
            )

    def test_adapter_modules_do_not_import_reference(self) -> None:
        adapter_modules = {f"{PACKAGE_NAME}.{name[:-3]}" for name in ADAPTER_MODULES}
        reference_modules = {
            m
            for m in self.modules
            if m == f"{PACKAGE_NAME}.reference" or m.startswith(f"{PACKAGE_NAME}.reference.")
        }
        violations = [
            e for e in self.edges if e.source in adapter_modules and e.target in reference_modules
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(f"Adapter modules must not import reference modules:\n{details}")

    def test_submodules_do_not_import_package_facade(self) -> None:
        violations = [
            e for e in self.edges if e.source != PACKAGE_NAME and e.target == PACKAGE_NAME
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(f"Submodules must not import package facade {PACKAGE_NAME!r}:\n{details}")

    def test_storage_only_imports_leaf_core_modules(self) -> None:
        allowed_targets = {
            f"{PACKAGE_NAME}._internal",
            f"{PACKAGE_NAME}.errors",
            f"{PACKAGE_NAME}.models",
        }
        violations = [
            e
            for e in self.edges
            if e.source == f"{PACKAGE_NAME}.storage" and e.target not in allowed_targets
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(
                "storage.py must only import leaf core modules (_internal, errors, models):\n"
                f"{details}"
            )

    def test_no_unintended_transitive_internal_imports(self) -> None:
        violations = find_transitive_internal_imports(SRC_DIR, PACKAGE_NAME)
        if violations:
            self.fail(
                "Unintended transitive internal imports detected:\n"
                + "\n".join(f"  {v}" for v in violations)
            )

    def test_incidents_does_not_import_worm_state(self) -> None:
        incidents_mod = f"{PACKAGE_NAME}.incidents"
        worm_state_mod = f"{PACKAGE_NAME}.worm_state"
        violations = [
            e for e in self.edges if e.source == incidents_mod and e.target == worm_state_mod
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(f"incidents.py must not import worm_state.py:\n{details}")

    def test_producer_policy_is_isolated_from_receiver_modules(self) -> None:
        policy_mod = f"{PACKAGE_NAME}.policy"
        forbidden = {
            f"{PACKAGE_NAME}.worm_state",
            f"{PACKAGE_NAME}.receiver_policy",
        }
        violations = [
            e
            for e in self.edges
            if e.source == policy_mod
            and (
                e.target in forbidden
                or (e.target == f"{PACKAGE_NAME}.allowlist" and e.kind != "type_checking")
            )
        ]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(f"policy.py must remain isolated from receiver modules:\n{details}")

    def test_non_ops_modules_do_not_import_ops(self) -> None:
        core_modules = {
            PACKAGE_NAME if name == "__init__.py" else f"{PACKAGE_NAME}.{name[:-3]}"
            for name in CORE_MODULES
        }
        adapter_modules = {f"{PACKAGE_NAME}.{name[:-3]}" for name in ADAPTER_MODULES}
        reference_modules = {
            m
            for m in self.modules
            if m == f"{PACKAGE_NAME}.reference" or m.startswith(f"{PACKAGE_NAME}.reference.")
        }
        ops_modules = {
            m
            for m in self.modules
            if m == f"{PACKAGE_NAME}.ops" or m.startswith(f"{PACKAGE_NAME}.ops.")
        }
        non_ops = core_modules | adapter_modules | reference_modules
        violations = [e for e in self.edges if e.source in non_ops and e.target in ops_modules]
        if violations:
            details = "\n".join(
                f"  {e.source}:L{e.lineno} ({e.kind}) -> {e.target}" for e in violations
            )
            self.fail(
                f"Core, adapter, and reference modules must not import dapr_ledger.ops:\n{details}"
            )


if __name__ == "__main__":
    unittest.main()
