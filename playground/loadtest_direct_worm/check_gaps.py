"""Mode B Direct-to-WORM gap checker for the competing-replica load test.

Verifies every configured ledger and stream against Azurite or Azure Blob Storage without Key Vault
or Pub/Sub (``NoopKeyResolver`` + ``allow_unsigned=True``):

- MongoDB: contiguous versions (``1..N``), hash chain validity, and ``winner=<replica>`` in notes.
- WORM Blob: offline verification via ``verify_worm_azure_blob``.
- DB vs WORM: ``Reconciler.inspect()`` reports ``in_sync`` (or ``empty``) with no gaps or forks.
- Winning replica distribution across all entries per ledger.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from dapr_ledger import (
    AllowlistPolicy,
    LedgerRuntime,
    LedgerTamperedError,
    NoopKeyResolver,
    NoopSigner,
    NullPublisher,
    Reconciler,
    verify_worm_azure_blob,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, StoredLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.worm import AzureBlobWormReader

_WINNER_RE = re.compile(r"\bwinner=([^\s]+)")
_ATTEMPTS_RE = re.compile(r"\battempts=(\d+)")


def _split_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def parse_winner(notes: str | None) -> str | None:
    if not notes:
        return None
    m = _WINNER_RE.search(notes)
    return m.group(1) if m else None


def parse_attempts(notes: str | None, payload: dict[str, Any] | None = None) -> int | None:
    if isinstance(payload, dict):
        raw = payload.get("attempts_to_win")
        if isinstance(raw, int) and not isinstance(raw, bool):
            return raw
    if not notes:
        return None
    m = _ATTEMPTS_RE.search(notes)
    return int(m.group(1)) if m else None


def missing_and_duplicates(values: list[int], start: int, end: int) -> tuple[list[int], list[int]]:
    counts = Counter(values)
    missing = [v for v in range(start, end + 1) if v not in counts]
    duplicates = sorted(v for v, n in counts.items() if n > 1)
    return missing, duplicates


def short(values: list[int], limit: int = 8) -> str:
    if len(values) <= limit:
        return ",".join(map(str, values))
    return ",".join(map(str, values[:limit])) + f",...(+{len(values) - limit})"


@dataclass
class StreamReport:
    ledger_id: str
    stream: str
    db_head: int = 0
    db_count: int = 0
    db_missing: list[int] = field(default_factory=list)
    db_duplicates: list[int] = field(default_factory=list)
    db_tampered: list[str] = field(default_factory=list)
    missing_winner_notes: int = 0
    worm_head: int = 0
    worm_count: int = 0
    worm_missing: list[int] = field(default_factory=list)
    worm_issues: list[str] = field(default_factory=list)
    classification: str | None = None
    missing_in_worm: list[int] = field(default_factory=list)
    missing_in_db: list[int] = field(default_factory=list)
    forked: list[int] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    lagging: bool = False

    @property
    def status(self) -> str:
        if self.problems:
            return "FAIL"
        return "LAG" if self.lagging else "OK"

    def to_json(self) -> dict[str, Any]:
        return {
            "ledger_id": self.ledger_id,
            "stream": self.stream,
            "db_head": self.db_head,
            "db_count": self.db_count,
            "worm_head": self.worm_head,
            "worm_count": self.worm_count,
            "classification": self.classification,
            "missing_winner_notes": self.missing_winner_notes,
            "problems": self.problems,
            "lagging": self.lagging,
            "status": self.status,
        }


@dataclass
class LedgerReport:
    ledger_id: str
    streams: list[StreamReport]
    unpublished: int
    worm_total_records: int
    worm_corrupted_records: int
    worm_global_issues: list[str]
    winner_counts: dict[str, int]
    global_problems: list[str]
    avg_attempts: float | None = None
    max_attempts: int | None = None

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
            "ledger_id": self.ledger_id,
            "result": "PASS" if self.passed else "FAIL",
            "stream_count": len(self.streams),
            "db_entries": sum(s.db_count for s in self.streams),
            "worm_records": self.worm_total_records,
            "unpublished_outbox": self.unpublished,
            "worm_corrupted_records": self.worm_corrupted_records,
            "worm_global_issues": self.worm_global_issues,
            "winner_counts": self.winner_counts,
            "avg_attempts": self.avg_attempts,
            "max_attempts": self.max_attempts,
            "global_problems": self.global_problems,
            "streams": [s.to_json() for s in self.streams],
        }


@dataclass
class FullReport:
    app_id: str
    ledgers: list[LedgerReport]

    @property
    def passed(self) -> bool:
        return bool(self.ledgers) and all(lr.passed for lr in self.ledgers)

    def to_json(self) -> dict[str, Any]:
        return {
            "result": "PASS" if self.passed else "FAIL",
            "app_id": self.app_id,
            "ledgers": [lr.to_json() for lr in self.ledgers],
        }


class DirectWormGapChecker:
    """Verifies MongoDB producer collections against Direct-to-WORM Azure Blob storage."""

    def __init__(
        self,
        *,
        app_id: str,
        ledger_ids: tuple[str, ...],
        mongo_uri: str | None = None,
        mongo_db: str | None = None,
        azure_connection_string: str | None = None,
        azure_account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        database: Any = None,
        blob_service_client: Any = None,
    ) -> None:
        self.app_id = app_id
        self.ledger_ids = ledger_ids
        self.azure_connection_string = azure_connection_string or None
        self.azure_account_url = azure_account_url or None
        self.checkpoints_container = checkpoints_container
        self.incidents_container = incidents_container
        self._blob_service_client = blob_service_client
        self._mongo_client: Any = None

        if database is not None:
            db = database
        else:
            from pymongo import AsyncMongoClient

            if not mongo_uri or not mongo_db:
                raise ValueError("MONGO_URI and MONGO_DB are required")
            self._mongo_client = AsyncMongoClient(mongo_uri)
            db = self._mongo_client[mongo_db]

        self.storage = MongoLedgerStorage(db, auto_create_indexes=False)
        self.key_resolver = NoopKeyResolver()
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    self.app_id: AppAllowlistEntry(
                        ledgers=list(self.ledger_ids),
                        allow_unsigned=True,
                    )
                }
            )
        )
        self.runtime = LedgerRuntime.create(
            app_id=self.app_id,
            storage=self.storage,
            signer=NoopSigner(),
            publisher=NullPublisher(),
            key_resolver=self.key_resolver,
            background_worker=False,
        )
        self.ledgers = {
            lid: self.runtime.get_ledger(lid, stream_key="stream") for lid in ledger_ids
        }

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self.runtime.close()
        if self._mongo_client is not None:
            with contextlib.suppress(Exception):
                await self._mongo_client.close()

    async def wait_until_drained(self, wait_seconds: float) -> None:
        if wait_seconds <= 0:
            return
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            pending = 0
            for lid in self.ledger_ids:
                streams = await self.storage.list_stream_keys(lid)
                if streams:
                    pending += len(await self.storage.list_unpublished(lid, stream_keys=streams))
            if pending == 0:
                return
            print(f"waiting: {pending} unpublished outbox entries remaining ...", file=sys.stderr)
            await asyncio.sleep(2.0)

    def _azure_kwargs(self) -> dict[str, Any]:
        if self._blob_service_client is not None:
            return {"blob_service_client": self._blob_service_client}
        kwargs: dict[str, Any] = {}
        if self.azure_connection_string:
            kwargs["connection_string"] = self.azure_connection_string
        elif self.azure_account_url:
            kwargs["account_url"] = self.azure_account_url
        else:
            raise ValueError(
                "AZURE_STORAGE_CONNECTION_STRING or AZURE_STORAGE_ACCOUNT_URL is required"
            )
        return kwargs

    async def check_all(self) -> FullReport:
        az_kwargs = self._azure_kwargs()
        reports: list[LedgerReport] = []
        async with AzureBlobWormReader(
            checkpoints_container=self.checkpoints_container,
            incidents_container=self.incidents_container,
            **az_kwargs,
        ) as reader:
            for lid in self.ledger_ids:
                reports.append(await self._check_ledger(lid, reader, az_kwargs))
        return FullReport(app_id=self.app_id, ledgers=reports)

    async def _check_ledger(
        self, ledger_id: str, reader: AzureBlobWormReader, az_kwargs: dict[str, Any]
    ) -> LedgerReport:
        global_problems: list[str] = []
        db_streams = sorted(await self.storage.list_stream_keys(ledger_id))
        unpublished = (
            len(await self.storage.list_unpublished(ledger_id, stream_keys=db_streams))
            if db_streams
            else 0
        )
        if not db_streams:
            global_problems.append(f"no streams found in DB for ledger {ledger_id}")

        worm = await verify_worm_azure_blob(
            checkpoints_container=self.checkpoints_container,
            key_resolver=self.key_resolver,
            policy=self.policy,
            app_id=self.app_id,
            ledger_id=ledger_id,
            **az_kwargs,
        )
        worm_global = [f"{i.source}: {','.join(i.reasons)}" for i in worm.global_issues]
        worm_by_stream = {s.stream_key: s for s in worm.streams}
        if worm.corrupted_records:
            global_problems.append(f"{worm.corrupted_records} corrupted WORM record(s)")
        if worm_global:
            global_problems.extend(f"WORM global issue: {issue}" for issue in worm_global)
        elif not worm.valid:
            global_problems.append("WORM verification failed")
        for orphan in sorted(set(worm_by_stream) - set(db_streams)):
            global_problems.append(f"stream {orphan} is in WORM but not in DB")

        winner_counts: Counter[str] = Counter()
        attempt_vals: list[int] = []
        stream_reports: list[StreamReport] = []
        reconciler = Reconciler(
            app_id=self.app_id,
            producer_storage=self.storage,
            worm_reader=reader,
            key_resolver=self.key_resolver,
            policy=self.policy,
        )
        for stream in db_streams:
            sr = await self._check_stream(
                ledger_id,
                stream,
                worm_by_stream.get(stream),
                reconciler,
                winner_counts,
                attempt_vals,
            )
            stream_reports.append(sr)

        return LedgerReport(
            ledger_id=ledger_id,
            streams=stream_reports,
            unpublished=unpublished,
            worm_total_records=worm.total_records,
            worm_corrupted_records=worm.corrupted_records,
            worm_global_issues=worm_global,
            winner_counts=dict(sorted(winner_counts.items())),
            avg_attempts=(
                round(sum(attempt_vals) / len(attempt_vals), 2) if attempt_vals else None
            ),
            max_attempts=max(attempt_vals) if attempt_vals else None,
            global_problems=global_problems,
        )

    async def _check_stream(
        self,
        ledger_id: str,
        stream: str,
        worm_stream: Any,
        reconciler: Reconciler,
        winner_counts: Counter[str],
        attempt_vals: list[int],
    ) -> StreamReport:
        res = StreamReport(ledger_id=ledger_id, stream=stream)
        docs = await self.storage.get_history(ledger_id, stream)
        versions: list[int] = []
        for doc in docs:
            data = doc.model_dump(mode="json") if isinstance(doc, StoredLedgerEntry) else doc
            ver = data.get("version")
            if isinstance(ver, int) and not isinstance(ver, bool):
                versions.append(ver)
            notes = str(data.get("notes") or "")
            winner = parse_winner(notes)
            if winner:
                winner_counts[winner] += 1
            else:
                res.missing_winner_notes += 1
            payload = data.get("payload") if isinstance(data.get("payload"), dict) else None
            attempts = parse_attempts(notes, payload)
            if attempts is not None:
                attempt_vals.append(attempts)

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
        if res.missing_winner_notes:
            res.problems.append(
                f"{res.missing_winner_notes} entry/entries missing winner=<replica> in notes"
            )

        verified = await self.ledgers[ledger_id].verify_stream(stream)
        for v in verified:
            if v.status != "valid":
                ver = v.entry.version if hasattr(v.entry, "version") else v.entry.get("version")
                res.db_tampered.append(f"v{ver}:{','.join(v.tamper_reasons)}")
        if res.db_tampered:
            res.problems.append(f"DB hash-chain check failed: {res.db_tampered[:3]}")

        if worm_stream is not None:
            res.worm_head = worm_stream.last_version or 0
            res.worm_count = worm_stream.record_count
            res.worm_issues = [f"v{i.version}:{','.join(i.reasons)}" for i in worm_stream.issues]
            if res.worm_issues:
                res.problems.append(f"WORM verification failed: {res.worm_issues[:3]}")

        try:
            rec_res = await reconciler.inspect(ledger_id, stream)
        except LedgerTamperedError as exc:
            res.problems.append(f"WORM unreadable: {exc}")
            return res

        res.worm_missing = list(rec_res.missing_worm_versions)
        if res.worm_missing:
            res.problems.append(f"WORM gap: missing v{short(res.worm_missing)}")
        rep = rec_res.report
        res.classification = rep.classification
        res.missing_in_worm = list(rep.missing_in_worm_versions)
        res.missing_in_db = list(rep.missing_in_producer_versions)
        res.forked = list(rep.forked_versions)
        worm_head = rep.worm_head_version or 0
        if rep.classification == "producer_ahead" and all(
            v > worm_head for v in res.missing_in_worm
        ):
            res.lagging = True
        elif rep.classification not in ("in_sync", "empty"):
            res.problems.append(f"DB vs WORM: {rep.classification}")
        if res.missing_in_db:
            res.problems.append(f"in WORM but missing in DB: v{short(res.missing_in_db)}")
        if res.forked:
            res.problems.append(f"forked versions: v{short(res.forked)}")
        return res


def _print_table(rows: list[tuple[str, ...]]) -> None:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)))


def print_report(report: FullReport, *, verbose: bool) -> None:
    for lr in report.ledgers:
        print(f"=== Ledger: {report.app_id}/{lr.ledger_id} ===")
        rows = [("stream", "db_head", "db_gaps", "worm_head", "worm_gaps", "db_vs_worm", "status")]
        for s in lr.streams:
            if not verbose and s.status == "OK" and len(lr.streams) > 40:
                continue
            rows.append(
                (
                    s.stream,
                    str(s.db_head),
                    str(len(s.db_missing)),
                    str(s.worm_head),
                    str(len(s.worm_missing)),
                    s.classification or "-",
                    s.status,
                )
            )
        _print_table(rows)
        if lr.winner_counts:
            winners = ", ".join(f"{k}={v}" for k, v in lr.winner_counts.items())
            print(f"winners: {winners}")
        if lr.avg_attempts is not None:
            print(f"attempts: avg={lr.avg_attempts} max={lr.max_attempts}")
        print(
            f"db_entries={sum(s.db_count for s in lr.streams)} "
            f"worm_records={lr.worm_total_records} outbox={lr.unpublished}"
        )
        for s in lr.streams:
            for p in s.problems:
                print(f"  {s.stream}: {p}")
        for p in lr.global_problems:
            print(f"  {p}")
        print()
    print("RESULT:", "PASS" if report.passed else "FAIL")


def build_parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    p.add_argument("--mongo-uri", default=env("MONGO_URI", "mongodb://mongo:27017"))
    p.add_argument("--mongo-db", default=env("MONGO_DB", "dapr_ledger_direct_worm"))
    p.add_argument("--azure-connection-string", default=env("AZURE_STORAGE_CONNECTION_STRING", ""))
    p.add_argument("--azure-account-url", default=env("AZURE_STORAGE_ACCOUNT_URL", ""))
    p.add_argument("--checkpoints-container", default=env("CHECKPOINTS_CONTAINER", "checkpoints"))
    p.add_argument("--incidents-container", default=env("INCIDENTS_CONTAINER", "incidents"))
    p.add_argument(
        "--app-id", default=env("APP_ID") or env("DAPR_APP_ID") or "direct-worm-loadtest"
    )
    p.add_argument("--ledger-ids", default=env("LOADTEST_LEDGER_IDS", "ledger_alpha,ledger_beta"))
    p.add_argument("--stress-ledger-id", default=env("LOADTEST_STRESS_LEDGER_ID", "stress_ledger"))
    p.add_argument("--stats-ledger-id", default=env("LOADTEST_STATS_LEDGER_ID", "latencystats"))
    p.add_argument("--wait", type=float, default=float(env("CHECK_WAIT_SECONDS", "60")))
    p.add_argument("--json", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


async def run(args: argparse.Namespace) -> int:
    seen: list[str] = []
    for lid in (*_split_csv(args.ledger_ids), args.stress_ledger_id, args.stats_ledger_id):
        cleaned = (lid or "").strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    ledger_ids = tuple(seen)
    checker = DirectWormGapChecker(
        app_id=args.app_id,
        ledger_ids=ledger_ids,
        mongo_uri=args.mongo_uri,
        mongo_db=args.mongo_db,
        azure_connection_string=args.azure_connection_string or None,
        azure_account_url=args.azure_account_url or None,
        checkpoints_container=args.checkpoints_container,
        incidents_container=args.incidents_container,
    )
    try:
        await checker.wait_until_drained(args.wait)
        report = await checker.check_all()
    finally:
        await checker.close()

    if args.wait > 0:
        for lr in report.ledgers:
            for s in lr.streams:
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
