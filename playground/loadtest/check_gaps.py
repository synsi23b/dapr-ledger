"""Gap checker for the load test: compares MongoDB producer DB with Azurite WORM checkpoints.

For every `prod-*` stream in the load-test ledger, this tool checks:

- DB: versions are contiguous (no gaps, no duplicates) and the hash chain and ES256 signatures
  verify against Lowkey Vault (`AzureKeyVaultKeyResolver`).
- WORM: Azurite checkpoint blobs are contiguous and verify offline (`verify_worm_azure_blob`).
- DB vs WORM: `Reconciler.inspect()` finds no missing, forked, or mismatched versions.
- Producer view: every append the coordinator reported in `summary.json` is in the DB, and the
  payload `seq` numbers of that run have no gaps or duplicates.
- Receiver: no halted streams and no security incidents for the ledger.

The WORM can trail the DB for a few seconds while the outbox and RabbitMQ publish. With `--wait N`,
the checker polls lightweight DB heads vs receiver cursors until WORM catches up or N seconds pass,
then runs the full cryptographic verification once. Exit code 0 means PASS.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pymongo import AsyncMongoClient

from dapr_ledger import (
    AllowlistPolicy,
    LedgerRuntime,
    LedgerTamperedError,
    NullPublisher,
    Reconciler,
    verify_worm_azure_blob,
)
from dapr_ledger.azure import AzureBlobCheckpointStorage, AzureKeyVaultKeyResolver
from dapr_ledger.models import SecurityIncident, StoredLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.worm import AzureBlobWormReader


class _ReadOnlySigner:
    """Read-only Signer stub for LedgerRuntime verification (never signs)."""

    key_id = "read-only"
    algorithm = "ES256"

    async def sign(self, digest: bytes) -> bytes:
        raise RuntimeError("Read-only checker cannot sign")


@dataclass
class StreamResult:
    stream: str
    db_head: int | None = None
    db_count: int = 0
    db_missing: list[int] = field(default_factory=list)
    db_duplicates: list[int] = field(default_factory=list)
    db_tampered: list[str] = field(default_factory=list)
    worm_head: int | None = None
    worm_count: int = 0
    worm_missing: list[int] = field(default_factory=list)
    worm_issues: list[str] = field(default_factory=list)
    classification: str | None = None
    missing_in_worm: list[int] = field(default_factory=list)
    missing_in_db: list[int] = field(default_factory=list)
    forked: list[int] = field(default_factory=list)
    cursor_status: str | None = None
    run_appended: int | None = None
    run_seq_count: int = 0
    run_seq_missing: list[int] = field(default_factory=list)
    run_seq_duplicates: list[int] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    lagging: bool = False

    @property
    def status(self) -> str:
        if self.problems:
            return "FAIL"
        return "LAG" if self.lagging else "OK"

    def to_json(self) -> dict[str, Any]:
        data = {k: v for k, v in self.__dict__.items() if v not in (None, [], 0) or k == "stream"}
        data["status"] = self.status
        return data


@dataclass
class Report:
    app_id: str
    ledger_id: str
    run_id: str | None
    streams: list[StreamResult]
    unpublished: int
    worm_total_records: int
    worm_corrupted_records: int
    worm_global_issues: list[str]
    incidents: dict[str, int]
    halted: list[str]
    global_problems: list[str]
    summary_found: bool
    ramp_steps: list[dict[str, Any]] = field(default_factory=list)

    @property
    def lagging(self) -> bool:
        return self.unpublished > 0 or any(s.lagging for s in self.streams)

    @property
    def passed(self) -> bool:
        return (
            not self.global_problems
            and not self.lagging
            and all(s.status == "OK" for s in self.streams)
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "result": "PASS" if self.passed else "FAIL",
            "app_id": self.app_id,
            "ledger_id": self.ledger_id,
            "run_id": self.run_id,
            "summary_found": self.summary_found,
            "ramp_steps": self.ramp_steps,
            "stream_count": len(self.streams),
            "db_entries": sum(s.db_count for s in self.streams),
            "worm_records": self.worm_total_records,
            "unpublished_outbox": self.unpublished,
            "worm_corrupted_records": self.worm_corrupted_records,
            "worm_global_issues": self.worm_global_issues,
            "incidents_by_reason": self.incidents,
            "halted_streams": self.halted,
            "global_problems": self.global_problems,
            "streams": [s.to_json() for s in self.streams],
        }


def missing_and_duplicates(values: list[int], start: int, end: int) -> tuple[list[int], list[int]]:
    counts = Counter(values)
    missing = [v for v in range(start, end + 1) if v not in counts]
    duplicates = sorted(v for v, n in counts.items() if n > 1)
    return missing, duplicates


def short(values: list[int], limit: int = 8) -> str:
    if len(values) <= limit:
        return ",".join(map(str, values))
    return ",".join(map(str, values[:limit])) + f",...(+{len(values) - limit})"


def _split_csv(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


class GapChecker:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.app_id: str = args.app_id
        self.ledger_id: str = args.ledger_id
        if not args.azure_connection_string:
            raise ValueError(
                "AZURE_STORAGE_CONNECTION_STRING (or --azure-connection-string) is required"
            )

        self.mongo_client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(args.mongo_uri)
        self.storage = MongoLedgerStorage(
            self.mongo_client[args.mongo_db], auto_create_indexes=False
        )
        hosts = _split_csv(args.key_vault_allowed_hosts)
        key_names = _split_csv(args.key_vault_allowed_key_names) or None
        self.key_resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=hosts, allowed_key_names=key_names
        )
        self.policy = (
            AllowlistPolicy.from_env({"ALLOWLIST_PATH": args.allowlist_path})
            if args.allowlist_path and Path(args.allowlist_path).is_file()
            else None
        )
        self.blob_storage = AzureBlobCheckpointStorage(
            connection_string=args.azure_connection_string,
            checkpoints_container=args.checkpoints_container,
            incidents_container=args.incidents_container,
            state_container=args.state_container,
        )
        self.runtime = LedgerRuntime.create(
            app_id=self.app_id,
            storage=self.storage,
            signer=_ReadOnlySigner(),
            publisher=NullPublisher(),
            key_resolver=self.key_resolver,
            background_worker=False,
        )
        self.ledger = self.runtime.get_ledger(self.ledger_id, stream_key="stream")
        self.summary = self._load_summary(Path(args.summary)) if args.summary else None
        self.run_id: str | None = args.run_id or (self.summary or {}).get("run_id")
        if self.summary and self.summary.get("run_id") != self.run_id:
            self.summary = None

    @staticmethod
    def _load_summary(path: Path) -> dict[str, Any] | None:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self.runtime.close()
        with contextlib.suppress(Exception):
            await self.blob_storage.close()
        with contextlib.suppress(Exception):
            await self.key_resolver.close()
        with contextlib.suppress(Exception):
            await self.mongo_client.close()

    async def wait_until_caught_up(self, wait_seconds: float) -> None:
        """Poll lightweight DB heads vs Azurite cursors until WORM catches up."""
        if wait_seconds <= 0:
            return
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            db_streams = [
                s
                for s in await self.storage.list_stream_keys(self.ledger_id)
                if s.startswith(self.args.prefix)
            ]
            unpublished = len(
                await self.storage.list_unpublished(self.ledger_id, stream_keys=db_streams)
            )
            lagging_streams = 0
            for stream in db_streams:
                latest = await self.storage.get_latest(self.ledger_id, stream)
                db_ver = (
                    latest.version
                    if isinstance(latest, StoredLedgerEntry)
                    else (latest.get("version") if isinstance(latest, dict) else None)
                )
                if isinstance(db_ver, bool) or not isinstance(db_ver, int):
                    continue
                cursor, _ = await self.blob_storage.get_cursor(self.app_id, self.ledger_id, stream)
                worm_ver = cursor.last_version if cursor is not None else 0
                if worm_ver < db_ver:
                    lagging_streams += 1
            if unpublished == 0 and lagging_streams == 0:
                return
            print(
                f"waiting: {lagging_streams} stream(s) behind WORM, {unpublished} in outbox ...",
                file=sys.stderr,
            )
            await asyncio.sleep(2.0)

    async def check_once(self) -> Report:
        global_problems: list[str] = []
        db_streams = sorted(
            s
            for s in await self.storage.list_stream_keys(self.ledger_id)
            if s.startswith(self.args.prefix)
        )
        unpublished = len(
            await self.storage.list_unpublished(self.ledger_id, stream_keys=db_streams)
        )
        if not db_streams:
            global_problems.append(f"no DB streams found matching prefix {self.args.prefix!r}")

        worm = await verify_worm_azure_blob(
            connection_string=self.args.azure_connection_string,
            checkpoints_container=self.args.checkpoints_container,
            key_resolver=self.key_resolver,
            policy=self.policy,
            app_id=self.app_id,
            ledger_id=self.ledger_id,
        )
        worm_total, worm_corrupted = worm.total_records, worm.corrupted_records
        worm_global = [f"{i.source}: {','.join(i.reasons)}" for i in worm.global_issues]
        worm_by_stream = {
            s.stream_key: s for s in worm.streams if s.stream_key.startswith(self.args.prefix)
        }
        if worm_corrupted:
            global_problems.append(f"{worm_corrupted} corrupted WORM record(s)")
        if worm_global:
            global_problems.extend(f"WORM global issue: {issue}" for issue in worm_global)
        elif not worm.valid:
            global_problems.append("WORM verification failed")
        for orphan in sorted(set(worm_by_stream) - set(db_streams)):
            global_problems.append(f"stream {orphan} is in WORM but not in the DB")

        all_incidents: list[SecurityIncident] = [
            inc
            for inc in await self.blob_storage.list_incidents(limit=1000)
            if inc.app_id in (None, self.app_id) and inc.ledger_id in (None, self.ledger_id)
        ]
        all_halts = [
            inc
            for inc in await self.blob_storage.list_halts()
            if inc.app_id in (None, self.app_id) and inc.ledger_id in (None, self.ledger_id)
        ]
        halted = sorted(
            {i.stream_key or "?" for i in all_incidents if i.halted}
            | {i.stream_key or "?" for i in all_halts if i.halted}
        )
        incident_counts = dict(Counter(i.reason.split(":", 1)[0] for i in all_incidents))
        if halted:
            global_problems.append(f"halted stream(s): {', '.join(halted)}")
        if incident_counts:
            summary_inc = ", ".join(f"{k}={v}" for k, v in sorted(incident_counts.items()))
            global_problems.append(f"security incident(s) recorded: {summary_inc}")

        per_producer = {
            p["stream"]: p for p in (self.summary or {}).get("per_producer", []) if "stream" in p
        }
        async with AzureBlobWormReader(
            connection_string=self.args.azure_connection_string,
            checkpoints_container=self.args.checkpoints_container,
            incidents_container=self.args.incidents_container,
        ) as reader:
            results = [
                await self._check_stream(s, worm_by_stream.get(s), reader, per_producer.get(s))
                for s in db_streams
            ]
        for name, p in sorted(per_producer.items()):
            if p.get("errors"):
                global_problems.append(f"producer stream {name} reported errors: {p['errors']}")
        for name in sorted(set(per_producer) - set(db_streams)):
            if per_producer[name].get("appended"):
                global_problems.append(
                    f"producer stream {name} reported appends but has no DB data"
                )

        return Report(
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            run_id=self.run_id,
            streams=results,
            unpublished=unpublished,
            worm_total_records=worm_total,
            worm_corrupted_records=worm_corrupted,
            worm_global_issues=worm_global,
            incidents=incident_counts,
            halted=halted,
            global_problems=global_problems,
            summary_found=self.summary is not None,
            ramp_steps=list((self.summary or {}).get("ramp_steps") or []),
        )

    async def _check_stream(
        self,
        stream: str,
        worm_stream: Any,
        reader: AzureBlobWormReader,
        produced: dict[str, Any] | None,
    ) -> StreamResult:
        res = StreamResult(stream=stream)

        # --- DB: version contiguity, chain, signatures --------------------------------
        docs = await self.storage.get_history(self.ledger_id, stream)
        versions: list[int] = []
        payloads: list[dict[str, Any]] = []
        for doc in docs:
            data = doc.model_dump(mode="json") if isinstance(doc, StoredLedgerEntry) else doc
            ver = data.get("version")
            if isinstance(ver, int) and not isinstance(ver, bool):
                versions.append(ver)
            payload = data.get("payload")
            if isinstance(payload, dict):
                payloads.append(payload)
        res.db_count = len(versions)
        if versions:
            res.db_head = max(versions)
            res.db_missing, res.db_duplicates = missing_and_duplicates(
                versions, min(versions), res.db_head
            )
            if min(versions) != 1:
                res.problems.append(f"DB stream starts at v{min(versions)}, not v1")
        if res.db_missing:
            res.problems.append(f"DB version gap: missing v{short(res.db_missing)}")
        if res.db_duplicates:
            res.problems.append(f"DB duplicate version: v{short(res.db_duplicates)}")
        verified = await self.ledger.verify_stream(stream)
        for v in verified:
            if v.status != "valid":
                ver = v.entry.version if hasattr(v.entry, "version") else v.entry.get("version")
                res.db_tampered.append(f"v{ver}:{','.join(v.tamper_reasons)}")
        if res.db_tampered:
            res.problems.append(f"DB chain/signature check failed: {res.db_tampered[:3]}")

        # --- WORM: offline verification ---------------------------------------------
        if worm_stream is not None:
            res.worm_head = worm_stream.last_version
            res.worm_count = worm_stream.record_count
            res.worm_issues = [f"v{i.version}:{','.join(i.reasons)}" for i in worm_stream.issues]
            if worm_stream.start_version is not None and worm_stream.last_version is not None:
                expected = worm_stream.last_version - worm_stream.start_version + 1
                if worm_stream.record_count != expected:
                    res.problems.append(
                        f"WORM has {worm_stream.record_count} records for "
                        f"v{worm_stream.start_version}..v{worm_stream.last_version}"
                    )
            if res.worm_issues:
                res.problems.append(f"WORM verification failed: {res.worm_issues[:3]}")

        # --- DB vs WORM ---------------------------------------------------------------
        result = None
        try:
            reconciler = Reconciler(
                app_id=self.app_id,
                producer_storage=self.storage,
                worm_reader=reader,
                key_resolver=self.key_resolver,
                policy=self.policy,
            )
            result = await reconciler.inspect(self.ledger_id, stream)
        except LedgerTamperedError as exc:
            res.problems.append(f"WORM log unreadable: {exc}")
        if result is not None:
            res.worm_missing = list(result.missing_worm_versions)
            if res.worm_missing:
                res.problems.append(f"WORM version gap: missing v{short(res.worm_missing)}")
            rec = result.report
            res.classification = rec.classification
            res.cursor_status = rec.cursor_status
            res.missing_in_worm = list(rec.missing_in_worm_versions)
            res.missing_in_db = list(rec.missing_in_producer_versions)
            res.forked = list(rec.forked_versions)
            worm_head = rec.worm_head_version or 0
            if rec.classification == "producer_ahead" and all(
                v > worm_head for v in res.missing_in_worm
            ):
                res.lagging = True
            elif rec.classification not in ("in_sync", "empty"):
                res.problems.append(
                    f"DB vs WORM: {rec.classification} (action: {rec.recommended_action})"
                )
            if res.missing_in_db:
                res.problems.append(f"in WORM but missing in DB: v{short(res.missing_in_db)}")
            if res.forked:
                res.problems.append(f"forked versions: v{short(res.forked)}")
            if res.cursor_status == "halted":
                res.problems.append("receiver cursor is halted")

        # --- producer view (this run's payload seq numbers) --------------------------
        if self.run_id:
            seqs = [
                p["seq"]
                for p in payloads
                if p.get("run_id") == self.run_id and isinstance(p.get("seq"), int)
            ]
            res.run_seq_count = len(seqs)
            if seqs:
                res.run_seq_missing, res.run_seq_duplicates = missing_and_duplicates(
                    seqs, 1, max(seqs)
                )
            if res.run_seq_missing:
                res.problems.append(f"run seq gap: missing #{short(res.run_seq_missing)}")
            if res.run_seq_duplicates:
                res.problems.append(f"run seq duplicate: #{short(res.run_seq_duplicates)}")
        if produced is not None:
            res.run_appended = int(produced.get("appended") or 0)
            restarts = int(produced.get("restarts") or 0)
            errors = int(produced.get("errors") or 0)
            if restarts == 0 and errors == 0:
                if res.run_appended != res.run_seq_count:
                    res.problems.append(
                        f"producer reported {res.run_appended} appends, DB has {res.run_seq_count}"
                    )
            elif res.run_seq_count < res.run_appended:
                res.problems.append(
                    f"producer reported {res.run_appended} appends, DB only has {res.run_seq_count}"
                )
            last_version = produced.get("last_version")
            if isinstance(last_version, int) and (res.db_head or 0) < last_version:
                res.problems.append(f"producer reported v{last_version}, DB head is v{res.db_head}")
        return res


def _print_table(rows: list[tuple[str, ...]]) -> None:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)))


def print_report(report: Report, *, verbose: bool) -> None:
    if report.ramp_steps:
        print("Ramp steps:")
        ramp_rows = [
            (
                "step",
                "target_rps",
                "achieved_rps",
                "producer_rps",
                "appended",
                "errors",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
                "status",
            )
        ]
        for st in report.ramp_steps:
            ramp_rows.append(
                (
                    str(st["step_index"]),
                    str(st["target_rps"]),
                    str(st["achieved_rps"]),
                    str(st.get("producer_rps", st.get("interval", "-"))),
                    str(st["appended"]),
                    str(st["errors"]),
                    str(st["p50_ms"]),
                    str(st["p95_ms"]),
                    str(st["p99_ms"]),
                    str(st["max_ms"]),
                    str(st["status"]),
                )
            )
        _print_table(ramp_rows)
        print()

    rows = [
        (
            "stream",
            "db_head",
            "db_gaps",
            "worm_head",
            "worm_gaps",
            "db_vs_worm",
            "run_appends",
            "status",
        )
    ]
    for s in report.streams:
        if not verbose and s.status == "OK" and len(report.streams) > 40:
            continue
        rows.append(
            (
                s.stream,
                str(s.db_head or 0),
                str(len(s.db_missing)),
                str(s.worm_head or 0),
                str(len(s.worm_missing)),
                s.classification or "-",
                (
                    f"{s.run_seq_count}/{s.run_appended}"
                    if s.run_appended is not None
                    else str(s.run_seq_count)
                ),
                s.status,
            )
        )
    _print_table(rows)
    print()
    for s in report.streams:
        for p in s.problems:
            print(f"  {s.stream}: {p}")
        if s.lagging and verbose:
            print(f"  {s.stream}: WORM trails DB by {len(s.missing_in_worm)} version(s)")
    for p in report.global_problems:
        print(f"  {p}")
    total_db = sum(s.db_count for s in report.streams)
    print(
        f"\nledger={report.app_id}/{report.ledger_id} run={report.run_id or '-'} "
        f"streams={len(report.streams)} db_entries={total_db} "
        f"worm_records={report.worm_total_records} outbox={report.unpublished}"
    )
    if report.incidents:
        print(f"incidents: {report.incidents}")
    if not report.summary_found:
        print("note: no matching coordinator summary.json; producer-count checks skipped")
    lag = [s.stream for s in report.streams if s.lagging]
    if lag or report.unpublished:
        print(f"lagging: {len(lag)} stream(s) behind WORM, {report.unpublished} in outbox")
    print("RESULT:", "PASS" if report.passed else "FAIL")


def build_parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    p.add_argument("--mongo-uri", default=env("MONGO_URI", "mongodb://mongo:27017"))
    p.add_argument("--mongo-db", default=env("MONGO_DB", "dapr_ledger_loadtest"))
    p.add_argument("--azure-connection-string", default=env("AZURE_STORAGE_CONNECTION_STRING", ""))
    p.add_argument("--checkpoints-container", default=env("CHECKPOINTS_CONTAINER", "checkpoints"))
    p.add_argument("--incidents-container", default=env("INCIDENTS_CONTAINER", "incidents"))
    p.add_argument("--state-container", default=env("RECEIVER_STATE_CONTAINER", "receiver-state"))
    p.add_argument(
        "--key-vault-allowed-hosts",
        default=env("KEY_VAULT_ALLOWED_HOSTS", "loadtest.vault.azure.net"),
    )
    p.add_argument(
        "--key-vault-allowed-key-names",
        default=env("KEY_VAULT_ALLOWED_KEY_NAMES", "loadtest-es256"),
    )
    p.add_argument("--app-id", default=env("DAPR_APP_ID", "loadtest-producer"))
    p.add_argument("--ledger-id", default=env("LEDGER_ID", "load_ledger"))
    p.add_argument("--prefix", default=env("LOADTEST_STREAM_PREFIX", "prod-"))
    p.add_argument("--allowlist-path", default=env("ALLOWLIST_PATH", "/data/config/allowlist.json"))
    p.add_argument(
        "--summary",
        default=env("LOADTEST_SUMMARY_PATH", "/data/results/summary.json"),
        help="Coordinator summary.json (empty string disables producer-count checks)",
    )
    p.add_argument("--run-id", help="Check payload seq numbers of this run (default: summary)")
    p.add_argument(
        "--wait",
        type=float,
        default=float(env("CHECK_WAIT_SECONDS", "60")),
        help="Seconds to wait for WORM to catch up with the DB (default: 60)",
    )
    p.add_argument("--json", action="store_true", help="Print a JSON report")
    p.add_argument("-v", "--verbose", action="store_true", help="Show every stream and lag")
    return p


async def run(args: argparse.Namespace) -> int:
    checker = GapChecker(args)
    try:
        await checker.wait_until_caught_up(args.wait)
        report = await checker.check_once()
    finally:
        await checker.close()
    if args.wait > 0:
        for s in report.streams:
            if s.lagging:
                s.lagging = False
                s.problems.append(
                    f"WORM still behind DB after {args.wait:g}s wait: "
                    f"missing v{short(s.missing_in_worm)}"
                )
    if args.json:
        print(json.dumps(report.to_json(), indent=2))
    else:
        print_report(report, verbose=args.verbose)
    return 0 if report.passed else 1


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    sys.exit(asyncio.run(run(build_parser().parse_args())))


if __name__ == "__main__":
    main()
