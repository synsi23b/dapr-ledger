from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.ops.audit import OpsAuditTrail
from dapr_ledger.ops.config import ManagedLedgerConfig
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.privacy import SubjectRecord, parse_epoch_subject_id
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.reconcile_reports import StoredVerificationRun, VerificationReportStore
from dapr_ledger.storage_ops import StreamOutboxStatus, list_outbox_status
from dapr_ledger.watermark import VerificationWatermark

_OVERDUE_MULTIPLIER = 2.5
_SNAPSHOT_GAP_THRESHOLD = 100
_VALID_STATUS_FILTERS: frozenset[str] = frozenset(
    {"behind", "leased", "snapshot_gap", "no_watermark", "retired_epoch"}
)
_WATERMARK_PROBLEM_TOKENS: tuple[str, ...] = (
    "watermark_fork",
    "watermark_regression",
    "corrupted_watermark",
)

__all__ = [
    "AppHealthSummary",
    "DiagnosticsService",
    "FleetOverview",
    "LedgerStreamsPage",
    "StreamDiagnosticRow",
    "StreamForensicView",
]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _find_ledger_config(app: AppResources, ledger_id: str) -> ManagedLedgerConfig:
    for lcfg in app.config.ledgers:
        if lcfg.ledger_id == ledger_id:
            return lcfg
    raise KeyError(f"Ledger {ledger_id!r} is not configured for app {app.config.app_id!r}")


def _in_sync_hint(st: StreamOutboxStatus, wm: VerificationWatermark | None) -> str:
    if st.head_version == 0 and wm is None:
        return "empty"
    if st.unpublished_count > 0:
        return "behind"
    if wm is not None and st.head_version < wm.verified_version:
        return "rollback_suspected"
    if wm is not None and st.head_version == wm.verified_version:
        return "in_sync"
    if wm is None:
        return "no_watermark"
    return "ahead_of_watermark"


def _matches_status_filter(row: StreamDiagnosticRow, status_filter: str) -> bool:
    if status_filter == "behind":
        return row.unpublished_count > 0
    if status_filter == "leased":
        return row.lease_active
    if status_filter == "snapshot_gap":
        return row.snapshot_gap >= _SNAPSHOT_GAP_THRESHOLD
    if status_filter == "no_watermark":
        return row.watermark_version is None
    return row.epoch_label == "retired"


def _matches_search(row: StreamDiagnosticRow, needle: str) -> bool:
    return (
        needle in row.stream_key.lower()
        or (row.subject_id is not None and needle in row.subject_id.lower())
        or (row.external_id is not None and needle in row.external_id.lower())
    )


def _recommend_actions(
    status: str,
    problems: tuple[str, ...],
    *,
    is_halted: bool,
) -> tuple[dict[str, str], ...]:
    if status == "rollback_detected":
        if is_halted:
            return ({"action": "epoch_cutover", "label": "Start new stream epoch (halted)"},)
        return ({"action": "worm_restore", "label": "Restore missing entries from WORM"},)
    if status in ("fork_detected", "halted"):
        return ({"action": "epoch_cutover", "label": "Start new stream epoch"},)
    if status == "producer_ahead":
        return ({"action": "replay_ahead", "label": "Replay unpublished entries"},)
    if status == "tampered":
        actions: list[dict[str, str]] = [
            {"action": "investigate", "label": "Inspect tampering evidence"}
        ]
        if any(tok in p for p in problems for tok in _WATERMARK_PROBLEM_TOKENS):
            actions.append(
                {"action": "watermark_reset", "label": "Reset corrupted or forked watermark"}
            )
        return tuple(actions)
    return ()


class AppHealthSummary(BaseModel):
    """Fleet-level health snapshot for one managed application."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    display_name: str | None
    storage_backend: str
    worm_source: str
    privacy_enabled: bool
    ledger_count: int
    total_streams: int
    total_unpublished: int
    active_leases: int
    latest_run: StoredVerificationRun | None
    verify_age_seconds: float | None
    verify_overdue: bool
    ok: bool


class FleetOverview(BaseModel):
    """Aggregated health overview across all managed applications."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    generated_at: str
    healthy_apps: int
    degraded_apps: int
    total_unpublished: int
    apps: tuple[AppHealthSummary, ...]
    audit_enabled: bool
    audit_stream_count: int


class StreamDiagnosticRow(BaseModel):
    """Joined outbox, lease, watermark, snapshot, and subject epoch view for one stream."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stream_key: str
    head_version: int
    published_through: int
    unpublished_count: int
    lease_active: bool
    lease_owner: str | None
    watermark_version: int | None
    watermark_at: str | None
    latest_snapshot_version: int | None
    snapshot_gap: int
    subject_id: str | None = None
    external_id: str | None = None
    epoch_label: Literal["active", "retired"] | None = None
    in_sync_hint: str


class LedgerStreamsPage(BaseModel):
    """Paginated diagnostic rows for one managed ledger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    ledger_id: str
    items: tuple[StreamDiagnosticRow, ...]
    total: int
    limit: int
    offset: int
    has_more: bool
    total_unpublished: int


class StreamForensicView(BaseModel):
    """Detailed single-stream forensic report with contextual recovery recommendations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    ledger_id: str
    stream_key: str
    status: str
    ok: bool
    producer_head_version: int | None
    worm_head_version: int | None
    problems: tuple[str, ...]
    missing_worm_versions: tuple[int, ...]
    missing_producer_versions: tuple[int, ...]
    forked_versions: tuple[int, ...]
    diffs: tuple[dict[str, Any], ...]
    halt_incident: dict[str, Any] | None
    is_direct_records: bool
    recommended_actions: tuple[dict[str, str], ...]


class DiagnosticsService:
    """Read-only diagnostics combining outbox lag, watermarks, reports, and forensic checks."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        report_store: VerificationReportStore | None = None,
        audit_trail: OpsAuditTrail | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._registry = registry
        self._report_store = report_store
        self._audit_trail = audit_trail
        self._clock = _utc_now if clock is None else clock

    async def _summarize_app(
        self, app_id: str, app: AppResources, now: datetime
    ) -> AppHealthSummary:
        total_streams = 0
        total_unpublished = 0
        active_leases = 0
        for lcfg in app.config.ledgers:
            statuses = await list_outbox_status(app.storage, lcfg.ledger_id)
            total_streams += len(statuses)
            total_unpublished += sum(st.unpublished_count for st in statuses)
            active_leases += sum(1 for st in statuses if st.lease_active)
        latest = await self._report_store.latest_run(app_id) if self._report_store else None
        verify_age: float | None = None
        if latest is not None:
            finished = _to_utc(datetime.fromisoformat(latest.finished_at))
            verify_age = max(0.0, (now - finished).total_seconds())
        interval = app.config.verify_interval_seconds
        verify_overdue = interval is not None and (
            verify_age is None or verify_age > interval * _OVERDUE_MULTIPLIER
        )
        ok = (latest is None or latest.ok) and not verify_overdue
        return AppHealthSummary(
            app_id=app_id,
            display_name=app.config.display_name,
            storage_backend=app.config.storage_backend,
            worm_source=app.config.worm_source,
            privacy_enabled=app.config.privacy_enabled,
            ledger_count=len(app.config.ledgers),
            total_streams=total_streams,
            total_unpublished=total_unpublished,
            active_leases=active_leases,
            latest_run=latest,
            verify_age_seconds=verify_age,
            verify_overdue=verify_overdue,
            ok=ok,
        )

    async def get_fleet_overview(self) -> FleetOverview:
        """Summarize health, outbox lag, verification freshness, and audit status across apps."""
        now = _to_utc(self._clock())
        summaries = tuple(
            [
                await self._summarize_app(app_id, app, now)
                for app_id, app in self._registry.apps.items()
            ]
        )
        healthy = sum(1 for s in summaries if s.ok)
        degraded = len(summaries) - healthy
        audit_enabled = self._audit_trail is not None
        audit_stream_count = (
            await self._audit_trail.stream_count() if self._audit_trail is not None else 0
        )
        return FleetOverview(
            generated_at=now.isoformat(),
            healthy_apps=healthy,
            degraded_apps=degraded,
            total_unpublished=sum(s.total_unpublished for s in summaries),
            apps=summaries,
            audit_enabled=audit_enabled,
            audit_stream_count=audit_stream_count,
        )

    async def _load_subject_map(
        self,
        app: AppResources,
        lcfg: ManagedLedgerConfig,
        statuses: list[StreamOutboxStatus],
    ) -> tuple[dict[str, str], dict[str, SubjectRecord]]:
        if lcfg.privacy_policy != "user_ledger" or app.subject_store is None or not statuses:
            return {}, {}
        sid_by_sk = {st.stream_key: parse_epoch_subject_id(st.stream_key) for st in statuses}
        recs = await app.subject_store.get_many_by_subject_ids(set(sid_by_sk.values()))
        return sid_by_sk, recs

    async def get_ledger_streams(
        self,
        app_id: str,
        ledger_id: str,
        *,
        status_filter: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> LedgerStreamsPage:
        """Join outbox lag, watermarks, snapshots, and batched subject epoch metadata."""
        validate_pos_int("limit", limit)
        if isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be >= 0")
        if status_filter is not None and status_filter not in _VALID_STATUS_FILTERS:
            raise ValueError(
                f"Invalid status_filter {status_filter!r}; expected one of "
                f"{sorted(_VALID_STATUS_FILTERS)}"
            )
        app = self._registry.app(app_id)
        lcfg = _find_ledger_config(app, ledger_id)
        statuses = await list_outbox_status(app.storage, ledger_id)
        watermarks = (
            await app.watermark_store.list_watermarks(app_id, ledger_id)
            if app.watermark_store is not None
            else {}
        )
        sid_by_sk, recs = await self._load_subject_map(app, lcfg, statuses)
        rows: list[StreamDiagnosticRow] = []
        for st in statuses:
            wm = watermarks.get(st.stream_key)
            sid = sid_by_sk.get(st.stream_key)
            rec = recs.get(sid) if sid is not None else None
            epoch_label: Literal["active", "retired"] | None = None
            if rec is not None:
                epoch_label = (
                    "active" if rec.active_stream_key(ledger_id) == st.stream_key else "retired"
                )
            gap = (
                max(0, st.head_version - (st.latest_snapshot_version or 0))
                if st.head_version > 0
                else 0
            )
            row = StreamDiagnosticRow(
                stream_key=st.stream_key,
                head_version=st.head_version,
                published_through=st.published_through,
                unpublished_count=st.unpublished_count,
                lease_active=st.lease_active,
                lease_owner=st.lease_owner,
                watermark_version=wm.verified_version if wm is not None else None,
                watermark_at=wm.verified_at if wm is not None else None,
                latest_snapshot_version=st.latest_snapshot_version,
                snapshot_gap=gap,
                subject_id=sid,
                external_id=rec.external_id if rec is not None else None,
                epoch_label=epoch_label,
                in_sync_hint=_in_sync_hint(st, wm),
            )
            rows.append(row)
        filtered = rows
        if status_filter is not None:
            filtered = [r for r in filtered if _matches_status_filter(r, status_filter)]
        needle = search.strip().lower() if search and search.strip() else None
        if needle is not None:
            filtered = [r for r in filtered if _matches_search(r, needle)]
        total = len(filtered)
        page = tuple(filtered[offset : offset + limit])
        return LedgerStreamsPage(
            app_id=app_id,
            ledger_id=ledger_id,
            items=page,
            total=total,
            limit=limit,
            offset=offset,
            has_more=offset + len(page) < total,
            total_unpublished=sum(st.unpublished_count for st in statuses),
        )

    async def inspect_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
    ) -> StreamForensicView:
        """Run a side-effect-free Reconciler inspection and return recommended recovery actions."""
        app = self._registry.app(app_id)
        _find_ledger_config(app, ledger_id)
        reconciler = Reconciler(
            app_id=app_id,
            producer_storage=app.storage,
            worm_reader=app.worm_reader,
            key_resolver=app.key_resolver,
            publisher=app.publisher,
            topic_name=app.config.dapr_topic,
            policy=app.allowlist,
            watermark_store=app.watermark_store,
        )
        inspection = await reconciler.inspect(ledger_id, stream_key)
        rep = inspection.report
        problems = tuple(rep.problems)
        recommended = _recommend_actions(
            rep.status,
            problems,
            is_halted=inspection.halt_incident is not None,
        )
        return StreamForensicView(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            status=rep.status,
            ok=rep.ok,
            producer_head_version=rep.producer_head_version,
            worm_head_version=rep.worm_head_version,
            problems=problems,
            missing_worm_versions=tuple(rep.missing_worm_versions),
            missing_producer_versions=tuple(rep.missing_in_producer_versions),
            forked_versions=tuple(rep.forked_versions),
            diffs=tuple(d.model_dump(mode="json") for d in rep.diffs),
            halt_incident=(
                inspection.halt_incident.model_dump(mode="json")
                if inspection.halt_incident is not None
                else None
            ),
            is_direct_records=inspection.is_direct_records,
            recommended_actions=recommended,
        )
