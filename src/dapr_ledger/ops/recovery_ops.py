from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from dapr_ledger.errors import LedgerTamperedError
from dapr_ledger.ledger import Ledger
from dapr_ledger.ops.audit import OpsAuditPayload, OpsAuditTrail
from dapr_ledger.ops.config import CapabilityConfig, ManagedLedgerConfig
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.ops.tokens import ConfirmationTokenManager, TokenError, VerifiedPlanToken
from dapr_ledger.ops.tokens import compute_plan_digest as _digest
from dapr_ledger.privacy import resolve_cutover_stream_key
from dapr_ledger.privacy_admin import bump_cache_epoch
from dapr_ledger.publisher import NullPublisher
from dapr_ledger.reconcile import GateRunReport, Reconciler, StreamInspection
from dapr_ledger.reconcile_reports import VerificationReportStore, build_verification_run
from dapr_ledger.signing import NoopSigner
from dapr_ledger.storage_ops import check_producer_quiescence
from dapr_ledger.watermark import WatermarkStore

_A_RESTORE, _A_REPLAY, _A_CUTOVER, _A_WM = (
    "worm_restore",
    "replay_ahead",
    "epoch_cutover",
    "watermark_reset",
)
_CutoverPrep = tuple[
    StreamInspection | None,
    str | None,
    str | None,
    int | None,
    dict[str, Any],
    dict[str, Any],
    list[str],
    str,
]
__all__ = ["RecoveryExecuteResponse", "RecoveryOpsService", "RecoveryPlanResponse"]


class RecoveryPlanResponse(BaseModel):
    """Dry-run plan and optional single-use confirmation token for a recovery action."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    action: str
    app_id: str
    target: str
    plan: dict[str, Any]
    warnings: tuple[str, ...]
    blockers: tuple[str, ...] = ()
    confirm_token: str | None
    expires_at: str | None
    plan_digest: str


class RecoveryExecuteResponse(BaseModel):
    """Outcome returned after executing a confirmed, audited recovery operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    action: str
    app_id: str
    target_ref: str
    result: dict[str, Any]
    cache_epoch: int | None = None
    run_id: str | None = None
    audit_entry_hash: str | None = None


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _verify_digest(expected: str, actual: str) -> None:
    if not hmac.compare_digest(expected, actual):
        raise TokenError("Plan state changed since confirmation token was issued")


def _cap_target(raw: str) -> str:
    if len(raw) <= 256:
        return raw
    return f"{raw[:200]}...{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"


def _find_lcfg(app: AppResources, ledger_id: str) -> ManagedLedgerConfig:
    for lcfg in app.config.ledgers:
        if lcfg.ledger_id == ledger_id:
            return lcfg
    raise KeyError(f"Ledger {ledger_id!r} is not configured for app {app.config.app_id!r}")


def _target_ledgers(app: AppResources, ledger_ids: Sequence[str] | None) -> list[str]:
    if ledger_ids is None:
        return [c.ledger_id for c in app.config.ledgers]
    if not ledger_ids:
        raise ValueError("ledger_ids must not be empty")
    deduped = list(dict.fromkeys(ledger_ids))
    for lid in deduped:
        _find_lcfg(app, lid)
    return deduped


def _scope(ledgers: Sequence[str], streams: Sequence[str] | None) -> str:
    base = ",".join(sorted(ledgers))
    return _cap_target(f"{base}:{','.join(sorted(set(streams)))}" if streams else base)


def _blockers(report: GateRunReport) -> list[str]:
    return [
        f"{lr.ledger_id}/{st.stream_key}: {st.status} ({', '.join(st.reasons) or 'blocked'})"
        for lr in report.ledgers
        for st in lr.streams
        if not st.ok
    ]


def _planned(report: GateRunReport, attr: str) -> dict[str, dict[str, list[int]]]:
    return {
        lr.ledger_id: {st.stream_key: list(v) for st in lr.streams if (v := getattr(st, attr))}
        for lr in report.ledgers
    }


def _sorted_opt(streams: Sequence[str] | None) -> list[str] | None:
    return sorted(set(streams)) if streams else None


class RecoveryOpsService:
    """On-demand verification and guarded 2-step recovery workflows across managed apps."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        tokens: ConfirmationTokenManager,
        audit_trail: OpsAuditTrail | None = None,
        report_store: VerificationReportStore | None = None,
        capabilities: CapabilityConfig | None = None,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._registry, self._tokens = registry, tokens
        self._audit_trail, self._report_store = audit_trail, report_store
        self._capabilities = capabilities or CapabilityConfig()
        self._clock: Callable[[], datetime] = (
            (lambda: datetime.now(UTC)) if clock is None else clock
        )

    def _require_publisher(self, app: AppResources) -> None:
        if app.publisher is None or isinstance(app.publisher, NullPublisher):
            raise ValueError(f"App {app.config.app_id!r} has no configured WORM publisher")

    def _build_reconciler(self, app: AppResources) -> Reconciler:
        if app.worm_reader is None or app.key_resolver is None:
            raise ValueError(f"App {app.config.app_id!r} requires worm_reader and key_resolver")
        return Reconciler(
            app_id=app.config.app_id, producer_storage=app.storage, worm_reader=app.worm_reader,
            key_resolver=app.key_resolver, publisher=app.publisher, policy=app.allowlist,
            watermark_store=app.watermark_store, topic_name=app.config.dapr_topic,
        )  # fmt: skip

    def _build_ledger(
        self, app: AppResources, ledger_id: str, *, schema_version: int | None = None
    ) -> Ledger[Any]:
        lcfg = _find_lcfg(app, ledger_id)
        policy = lcfg.build_privacy_policy()
        return Ledger(
            app_id=app.config.app_id, ledger_id=ledger_id, stream_key=lcfg.stream_key_field,
            storage=app.storage, signer=app.signer or NoopSigner(),
            publisher=app.publisher or NullPublisher(),
            schema_version=lcfg.schema_version if schema_version is None else schema_version,
            topic_name=app.config.dapr_topic, key_resolver=app.key_resolver,
            on_tamper=lcfg.on_tamper, privacy=app.privacy if policy is not None else None,
            privacy_policy=policy,
        )  # fmt: skip

    def _require_exec(
        self, app_id: str, action: str, target: str, token: str, reason: str, actor: str,
        *, need_pub: bool = False,
    ) -> tuple[AppResources, str, VerifiedPlanToken]:  # fmt: skip
        app = self._registry.app(app_id)
        if not self._capabilities.enable_recovery_write:
            raise PermissionError("OPS_ENABLE_RECOVERY_WRITE is disabled")
        if not isinstance(reason, str) or not (clean_reason := reason.strip()):
            raise ValueError("reason must be a non-empty string")
        if need_pub:
            self._require_publisher(app)
        verified = self._tokens.consume(
            token, actor=actor, action=action, app_id=app_id, target=target
        )
        return app, clean_reason, verified

    def _plan_resp(
        self, action: str, app_id: str, target: str, plan: dict[str, Any],
        warnings: Sequence[str], blockers: Sequence[str], plan_digest: str, actor: str,
    ) -> RecoveryPlanResponse:  # fmt: skip
        if blockers:
            return RecoveryPlanResponse(
                action=action, app_id=app_id, target=target, plan=plan, warnings=tuple(warnings),
                blockers=tuple(blockers), confirm_token=None, expires_at=None,
                plan_digest=plan_digest,
            )  # fmt: skip
        tok = self._tokens.issue(
            actor=actor, action=action, app_id=app_id, target=target, plan_digest=plan_digest
        )
        return RecoveryPlanResponse(
            action=action, app_id=app_id, target=target, plan=plan, warnings=tuple(warnings),
            confirm_token=tok.token, expires_at=tok.expires_at, plan_digest=tok.plan_digest,
        )  # fmt: skip

    async def _save_run(
        self, app_id: str, trigger: Literal["cron", "scheduler", "manual"], actor: str,
        mode: Literal["verify", "restore"], full_verify: bool, started: datetime,
        report: GateRunReport, exit_code: int,
    ) -> str | None:  # fmt: skip
        if self._report_store is None:
            return None
        run = build_verification_run(
            app_id=app_id, trigger=trigger, triggered_by=actor, mode=mode,
            full_verify=full_verify, started_at=started, finished_at=_to_utc(self._clock()),
            report=report, exit_code=exit_code,
        )  # fmt: skip
        return await self._report_store.save_run(run)

    async def _audit(
        self, action: str, app_id: str, ledger_id: str | None, target_ref: str, actor: str,
        roles: Sequence[str], reason: str, plan_digest: str,
        outcome: Literal["succeeded", "failed", "partial"], summary: dict[str, Any],
    ) -> str | None:  # fmt: skip
        if self._audit_trail is None:
            return None
        payload = OpsAuditPayload(
            action=action, operator_actor=actor, operator_roles=tuple(roles),
            target_app_id=app_id, target_ledger_id=ledger_id, target_ref=_cap_target(target_ref),
            reason=reason, plan_digest=plan_digest, outcome=outcome, summary=summary,
        )  # fmt: skip
        return (await self._audit_trail.record(payload)).entry_hash

    async def _finish_gate(
        self, action: str, app_id: str, targets: list[str], target: str,
        mode: Literal["verify", "restore"], full_verify: bool, started: datetime,
        report: GateRunReport, attr: str, actor: str, roles: Sequence[str], reason: str,
        plan_digest: str,
    ) -> RecoveryExecuteResponse:  # fmt: skip
        run_id = await self._save_run(
            app_id, "manual", actor, mode, full_verify, started, report, 0 if report.ok else 2
        )
        key = "restored" if attr == "restored_versions" else "replayed"
        vers = _planned(report, attr)
        result = {"ok": report.ok, key: vers, "report": report.model_dump(mode="json")}
        lid = targets[0] if len(targets) == 1 else None
        outcome: Literal["succeeded", "partial"] = "succeeded" if report.ok else "partial"
        audit_hash = await self._audit(
            action, app_id, lid, target, actor, roles, reason, plan_digest, outcome,
            {"ok": report.ok, key: vers, "run_id": run_id},
        )  # fmt: skip
        return RecoveryExecuteResponse(
            action=action, app_id=app_id, target_ref=target, result=result,
            run_id=run_id, audit_entry_hash=audit_hash,
        )  # fmt: skip

    async def run_verify(
        self, app_id: str, *, ledger_ids: Sequence[str] | None = None,
        stream_keys: Sequence[str] | None = None, full_verify: bool = False,
        max_ahead_age_seconds: float | None = None, actor: str = "ops",
        trigger: Literal["cron", "scheduler", "manual"] = "manual",
    ) -> dict[str, Any]:  # fmt: skip
        """Run a read-only verification pass and persist the run report if configured."""
        app = self._registry.app(app_id)
        targets = _target_ledgers(app, ledger_ids)
        age = (
            app.config.max_ahead_age_seconds
            if max_ahead_age_seconds is None
            else max_ahead_age_seconds
        )
        started = _to_utc(self._clock())
        report = await self._build_reconciler(app).verify(
            targets, stream_keys=stream_keys, replay_ahead=False,
            full_verify=full_verify, max_ahead_age_seconds=age, now=self._clock,
        )  # fmt: skip
        exit_code = 0 if report.ok else 2
        run_id = await self._save_run(
            app_id, trigger, actor, "verify", full_verify, started, report, exit_code
        )
        return {
            "run_id": run_id,
            "ok": report.ok,
            "exit_code": exit_code,
            "report": report.model_dump(mode="json"),
        }

    async def _inspect_restore(
        self, app: AppResources, targets: list[str], stream_keys: Sequence[str] | None, probe: float
    ) -> tuple[dict[str, Any], list[str], list[str], str]:
        report = await self._build_reconciler(app).restore(
            targets, stream_keys=stream_keys, replay_ahead=False, dry_run=True
        )
        q = await check_producer_quiescence(app.storage, targets, probe_seconds=probe)
        warnings: list[str] = []
        if q.active_leases:
            warnings.append(
                f"Active publisher lease(s) ({len(q.active_leases)}); "
                "stop producers or pass force_ignore_leases=True."
            )
        if q.drifted_streams:
            warnings.append(
                f"Producer heads drifted during quiescence probe: {', '.join(q.drifted_streams)}"
            )
        planned = _planned(report, "restored_versions")
        digest = _digest(
            {
                "ledgers": sorted(targets),
                "streams": _sorted_opt(stream_keys),
                "head_snapshot": q.head_snapshot,
                "planned_restores": planned,
            }
        )
        plan = {
            "ledgers": targets, "stream_keys": list(stream_keys) if stream_keys else None,
            "planned_restores": planned, "head_snapshot": q.head_snapshot,
            "quiescent": q.quiescent, "active_leases": list(q.active_leases),
            "drifted_streams": list(q.drifted_streams), "checked_at": q.checked_at,
        }  # fmt: skip
        return plan, warnings, _blockers(report), digest

    async def plan_restore(
        self, app_id: str, *, ledger_ids: Sequence[str] | None = None,
        stream_keys: Sequence[str] | None = None, probe_seconds: float = 0.0, actor: str,
    ) -> RecoveryPlanResponse:  # fmt: skip
        """Dry-run WORM restore with quiescence check; omit token when blockers exist."""
        app = self._registry.app(app_id)
        targets = _target_ledgers(app, ledger_ids)
        plan, warnings, blockers, digest = await self._inspect_restore(
            app, targets, stream_keys, probe_seconds
        )
        return self._plan_resp(
            _A_RESTORE,
            app_id,
            _scope(targets, stream_keys),
            plan,
            warnings,
            blockers,
            digest,
            actor,
        )

    async def execute_restore(
        self, app_id: str, *, ledger_ids: Sequence[str] | None = None,
        stream_keys: Sequence[str] | None = None, confirm_token: str, reason: str,
        actor: str, roles: Sequence[str] = (), force_ignore_leases: bool = False,
    ) -> RecoveryExecuteResponse:  # fmt: skip
        """Execute a confirmed WORM restore after re-verifying head snapshot and quiescence."""
        targets = _target_ledgers(self._registry.app(app_id), ledger_ids)
        target = _scope(targets, stream_keys)
        app, clean_reason, ver = self._require_exec(
            app_id, _A_RESTORE, target, confirm_token, reason, actor
        )
        plan, _, blockers, digest = await self._inspect_restore(app, targets, stream_keys, 0.0)
        if blockers:
            raise ValueError(f"Restore blocked by integrity failures: {'; '.join(blockers)}")
        if plan["drifted_streams"]:
            raise ValueError(
                f"Producer heads drifted during quiescence check: {plan['drifted_streams']}"
            )
        _verify_digest(ver.plan_digest, digest)
        if plan["active_leases"] and not force_ignore_leases:
            raise ValueError(
                "Active publisher leases detected; pass force_ignore_leases=True to override"
            )
        started = _to_utc(self._clock())
        report = await self._build_reconciler(app).restore(
            targets, stream_keys=stream_keys, replay_ahead=False, dry_run=False
        )
        return await self._finish_gate(
            _A_RESTORE, app_id, targets, target, "restore", True, started,
            report, "restored_versions", actor, roles, clean_reason, ver.plan_digest,
        )  # fmt: skip

    async def _inspect_replay(
        self, app: AppResources, targets: list[str], stream_keys: Sequence[str] | None, full: bool
    ) -> tuple[dict[str, Any], list[str], str]:
        report = await self._build_reconciler(app).verify(
            targets, stream_keys=stream_keys, replay_ahead=True, dry_run=True, full_verify=full
        )
        planned = _planned(report, "replayed_versions")
        digest = _digest(
            {
                "ledgers": sorted(targets),
                "streams": _sorted_opt(stream_keys),
                "full_verify": full,
                "planned_replays": planned,
            }
        )
        plan = {
            "ledgers": targets,
            "stream_keys": list(stream_keys) if stream_keys else None,
            "full_verify": full,
            "planned_replays": planned,
        }
        return plan, _blockers(report), digest

    async def plan_replay_ahead(
        self, app_id: str, *, ledger_ids: Sequence[str] | None = None,
        stream_keys: Sequence[str] | None = None, full_verify: bool = False, actor: str,
    ) -> RecoveryPlanResponse:  # fmt: skip
        """Dry-run producer_ahead replay to WORM and issue a single-use confirmation token."""
        app = self._registry.app(app_id)
        self._require_publisher(app)
        targets = _target_ledgers(app, ledger_ids)
        plan, blockers, digest = await self._inspect_replay(app, targets, stream_keys, full_verify)
        return self._plan_resp(
            _A_REPLAY, app_id, _scope(targets, stream_keys), plan, (), blockers, digest, actor
        )

    async def execute_replay_ahead(
        self, app_id: str, *, ledger_ids: Sequence[str] | None = None,
        stream_keys: Sequence[str] | None = None, full_verify: bool = False,
        confirm_token: str, reason: str, actor: str, roles: Sequence[str] = (),
    ) -> RecoveryExecuteResponse:  # fmt: skip
        """Re-publish verified producer_ahead entries to WORM after confirming plan digest."""
        targets = _target_ledgers(self._registry.app(app_id), ledger_ids)
        target = _scope(targets, stream_keys)
        app, clean_reason, ver = self._require_exec(
            app_id, _A_REPLAY, target, confirm_token, reason, actor, need_pub=True
        )
        _, blockers, digest = await self._inspect_replay(app, targets, stream_keys, full_verify)
        if blockers:
            raise ValueError(f"Replay blocked by integrity failures: {'; '.join(blockers)}")
        _verify_digest(ver.plan_digest, digest)
        started = _to_utc(self._clock())
        report = await self._build_reconciler(app).verify(
            targets,
            stream_keys=stream_keys,
            replay_ahead=True,
            dry_run=False,
            full_verify=full_verify,
        )
        return await self._finish_gate(
            _A_REPLAY, app_id, targets, target, "verify", full_verify, started,
            report, "replayed_versions", actor, roles, clean_reason, ver.plan_digest,
        )  # fmt: skip

    async def _prefill_payload(
        self, app: AppResources, ledger: Ledger[Any], ledger_id: str, anchor: Any,
        extra: dict[str, Any] | None,
    ) -> dict[str, Any]:  # fmt: skip
        if extra is not None:
            prefilled = dict(extra)
        elif (
            ledger.privacy is not None
            and ledger.privacy_policy is not None
            and ledger.privacy_policy.transforms_payload
        ):
            unprot = await ledger.privacy.unprotect_entries(
                ledger.privacy_policy, app_id=app.config.app_id, ledger_id=ledger_id,
                stream_key_field=_find_lcfg(app, ledger_id).stream_key_field,
                docs=[anchor.entry.model_dump(mode="json")], tolerant=False,
                require_stream_key=True,
            )  # fmt: skip
            prefilled = dict(unprot[0].doc["payload"])
        else:
            prefilled = dict(anchor.entry.payload)
        prefilled.pop("epoch_cutover", None)
        return prefilled

    async def _prepare_cutover(
        self, app: AppResources, ledger_id: str, stream_key: str,
        new_stream_key: str | None, extra_payload: dict[str, Any] | None,
    ) -> _CutoverPrep:  # fmt: skip
        ledger = self._build_ledger(app, ledger_id)
        insp = await self._build_reconciler(app).inspect(ledger_id, stream_key)
        blockers: list[str] = []
        try:
            insp.require_intact_worm()
        except LedgerTamperedError as exc:
            blockers.extend(exc.reasons)
        if not insp.worm_records:
            blockers.append("worm_checkpoints_empty")
        if blockers:
            dig = _digest({"ledger_id": ledger_id, "stream_key": stream_key, "blockers": blockers})
            return None, None, None, None, {}, {"old_stream_key": stream_key}, blockers, dig
        new_clean, base_sid = await resolve_cutover_stream_key(
            ledger_id, stream_key, new_stream_key, ledger.privacy, ledger.privacy_policy
        )
        anchor = insp.worm_records[-1]
        prefilled = await self._prefill_payload(app, ledger, ledger_id, anchor, extra_payload)
        pl_digest = _digest(prefilled)
        sv = anchor.entry.schema_version
        dig = _digest({
            "old_stream_key": stream_key, "new_stream_key": new_clean,
            "anchored_version": anchor.entry.version, "anchored_entry_hash": anchor.entry_hash,
            "anchor_schema_version": sv, "payload_digest": pl_digest,
        })  # fmt: skip
        plan = {
            "old_stream_key": stream_key, "new_stream_key": new_clean, "base_subject_id": base_sid,
            "anchored_version": anchor.entry.version, "anchored_entry_hash": anchor.entry_hash,
            "anchored_checkpoint_hash": anchor.checkpoint_hash, "anchor_schema_version": sv,
            "payload_digest": pl_digest, "payload_keys": sorted(prefilled),
        }  # fmt: skip
        return insp, new_clean, base_sid, sv, prefilled, plan, [], dig

    async def plan_cutover(
        self, app_id: str, ledger_id: str, stream_key: str, *,
        new_stream_key: str | None = None, extra_payload: dict[str, Any] | None = None, actor: str,
    ) -> RecoveryPlanResponse:  # fmt: skip
        """Inspect WORM anchor, prefill schema-preserving payload, and issue cutover token."""
        app = self._registry.app(app_id)
        self._require_publisher(app)
        _, _, base_sid, _, _, plan, blockers, dig = await self._prepare_cutover(
            app, ledger_id, stream_key, new_stream_key, extra_payload
        )
        warnings = (
            ("Cutover advances stream_epochs via CAS and bumps cache_epoch.",) if base_sid else ()
        )
        return self._plan_resp(
            _A_CUTOVER,
            app_id,
            _cap_target(f"{ledger_id}/{stream_key}"),
            plan,
            warnings,
            blockers,
            dig,
            actor,
        )

    async def execute_cutover(
        self, app_id: str, ledger_id: str, stream_key: str, *,
        new_stream_key: str | None = None, extra_payload: dict[str, Any] | None = None,
        confirm_token: str, reason: str, actor: str, roles: Sequence[str] = (),
    ) -> RecoveryExecuteResponse:  # fmt: skip
        """Execute a confirmed epoch cutover, flush v1 to WORM, and write GDPR-safe audit entry."""
        target = _cap_target(f"{ledger_id}/{stream_key}")
        app, clean_reason, ver = self._require_exec(
            app_id, _A_CUTOVER, target, confirm_token, reason, actor, need_pub=True
        )
        insp, new_clean, base_sid, sv, prefilled, plan, blockers, dig = await self._prepare_cutover(
            app, ledger_id, stream_key, new_stream_key, extra_payload
        )
        if blockers or insp is None or new_clean is None:
            raise ValueError(f"Cutover blocked by WORM integrity failures: {'; '.join(blockers)}")
        _verify_digest(ver.plan_digest, dig)
        ledger = self._build_ledger(app, ledger_id, schema_version=sv)
        res = await insp.cutover(
            ledger=ledger, new_stream_key=new_stream_key, actor=actor,
            notes=clean_reason, extra_payload=prefilled,
        )  # fmt: skip
        epoch = (
            await bump_cache_epoch(app.subject_store) if base_sid and app.subject_store else None
        )
        target_ref = base_sid if base_sid is not None else stream_key
        summary = {
            "old_stream_key": res.old_stream_key, "new_stream_key": res.new_stream_key,
            "anchored_version": res.anchored_from_version,
            "anchored_entry_hash": res.anchored_from_entry_hash,
            "anchor_schema_version": plan["anchor_schema_version"],
            "genesis_version": res.genesis_version, "genesis_entry_hash": res.genesis_entry_hash,
            "cache_epoch": epoch,
        }  # fmt: skip
        audit_hash = await self._audit(
            _A_CUTOVER, app_id, ledger_id, target_ref, actor, roles, clean_reason,
            ver.plan_digest, "succeeded", summary,
        )  # fmt: skip
        return RecoveryExecuteResponse(
            action=_A_CUTOVER, app_id=app_id, target_ref=target_ref,
            result=res.model_dump(mode="json"), cache_epoch=epoch, audit_entry_hash=audit_hash,
        )  # fmt: skip

    async def _collect_watermarks(
        self, app: AppResources, ledger_id: str | None, stream_key: str | None
    ) -> tuple[WatermarkStore, list[str], list[dict[str, Any]], str, str]:
        wm_store = app.watermark_store
        if wm_store is None:
            raise ValueError(f"App {app.config.app_id!r} has no watermark_store configured")
        if stream_key is not None and ledger_id is None:
            raise ValueError("stream_key requires ledger_id")
        app_id = app.config.app_id
        if stream_key is not None and ledger_id is not None:
            _find_lcfg(app, ledger_id)
            wm = await wm_store.get_watermark(app_id, ledger_id, stream_key)
            entries = (
                [
                    {
                        "ledger_id": ledger_id,
                        "stream_key": stream_key,
                        "verified_version": wm.verified_version,
                    }
                ]
                if wm
                else []
            )
            target = _cap_target(f"{ledger_id}/{stream_key}")
            targets = [ledger_id]
        else:
            targets = _target_ledgers(app, [ledger_id] if ledger_id is not None else None)
            entries = []
            for lid in targets:
                wms = await wm_store.list_watermarks(app_id, lid)
                for sk in sorted(wms):
                    entries.append(
                        {
                            "ledger_id": lid,
                            "stream_key": sk,
                            "verified_version": wms[sk].verified_version,
                        }
                    )
            target = _cap_target(ledger_id if ledger_id is not None else "*")
        dig = _digest({"ledger_id": ledger_id, "stream_key": stream_key, "entries": entries})
        return wm_store, targets, entries, target, dig

    async def plan_watermark_reset(
        self,
        app_id: str,
        *,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        actor: str,
    ) -> RecoveryPlanResponse:
        """Preview verification watermark entries to delete and issue a confirmation token."""
        _, targets, entries, target, dig = await self._collect_watermarks(
            self._registry.app(app_id), ledger_id, stream_key
        )
        warnings = (
            "Resetting watermarks drops anchors; follow up with replay_ahead and "
            "full_verify on a new WORM generation.",
        )
        plan = {
            "ledgers": targets,
            "stream_key": stream_key,
            "entries": entries,
            "delete_count": len(entries),
        }
        return self._plan_resp(_A_WM, app_id, target, plan, warnings, (), dig, actor)

    async def execute_watermark_reset(
        self, app_id: str, *, ledger_id: str | None = None, stream_key: str | None = None,
        confirm_token: str, reason: str, actor: str, roles: Sequence[str] = (),
    ) -> RecoveryExecuteResponse:  # fmt: skip
        """Delete confirmed verification watermarks and audit the reset."""
        wm_store, targets, _, target, dig = await self._collect_watermarks(
            self._registry.app(app_id), ledger_id, stream_key
        )
        _, clean_reason, ver = self._require_exec(
            app_id, _A_WM, target, confirm_token, reason, actor
        )
        _verify_digest(ver.plan_digest, dig)
        if stream_key is not None and ledger_id is not None:
            deleted = 1 if await wm_store.delete_watermark(app_id, ledger_id, stream_key) else 0
        else:
            deleted = 0
            for lid in targets:
                deleted += await wm_store.clear_watermarks(app_id, lid)
        result = {"deleted_count": deleted, "ledgers": targets, "stream_key": stream_key}
        audit_hash = await self._audit(
            _A_WM,
            app_id,
            ledger_id,
            target,
            actor,
            roles,
            clean_reason,
            ver.plan_digest,
            "succeeded",
            result,
        )
        return RecoveryExecuteResponse(
            action=_A_WM,
            app_id=app_id,
            target_ref=target,
            result=result,
            audit_entry_hash=audit_hash,
        )
