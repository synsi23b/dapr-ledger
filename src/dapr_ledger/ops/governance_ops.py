from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict

from dapr_ledger.ledger import Ledger
from dapr_ledger.ops.audit import OpsAuditPayload, OpsAuditTrail
from dapr_ledger.ops.config import CapabilityConfig, ManagedLedgerConfig
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.policy import ProducerChainResetInspector
from dapr_ledger.publisher import NullPublisher
from dapr_ledger.signing import NoopSigner
from dapr_ledger.storage_ops import list_outbox_status

__all__ = ["ChainResetPolicyView", "GovernanceOpsService", "SnapshotStatusRow"]


class ChainResetPolicyView(BaseModel):
    """Chain-reset seal state, historical reset hashes, and allowlist snippet for one ledger."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    app_id: str
    ledger_id: str
    policy_state: str
    allows_chain_reset: bool
    tamper_reasons: tuple[str, ...]
    historical_reset_hashes: tuple[str, ...]
    reset_events: tuple[dict[str, Any], ...]
    allowlist_snippet: dict[str, Any]


class SnapshotStatusRow(BaseModel):
    """Snapshot coverage and version lag for one stream."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    stream_key: str
    head_version: int
    latest_snapshot_version: int | None
    snapshot_gap: int


def _find_lcfg(app: AppResources, ledger_id: str) -> ManagedLedgerConfig:
    for lcfg in app.config.ledgers:
        if lcfg.ledger_id == ledger_id:
            return lcfg
    raise KeyError(f"Ledger {ledger_id!r} is not configured for app {app.config.app_id!r}")


class GovernanceOpsService:
    """Chain-reset policy inspection, allowlist snippet generation, and snapshot management."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        audit_trail: OpsAuditTrail | None = None,
        capabilities: CapabilityConfig | None = None,
    ) -> None:
        self._registry = registry
        self._audit_trail = audit_trail
        self._capabilities = capabilities or CapabilityConfig()

    async def inspect_chain_reset_policy(self, app_id: str, ledger_id: str) -> ChainResetPolicyView:
        """Inspect producer chain-reset seal state and collect historical WORM reset hashes."""
        app = self._registry.app(app_id)
        _find_lcfg(app, ledger_id)
        status = await ProducerChainResetInspector(
            app.storage, app_id=app_id, key_resolver=app.key_resolver, allowlist=app.allowlist
        ).inspect(ledger_id)
        hashes: set[str] = set()
        events: list[dict[str, Any]] = []
        if app.worm_reader is not None:
            for sk in (await app.worm_reader.discover_streams(app_id, ledger_id)).stream_keys:
                loaded = await app.worm_reader.load_stream(app_id, ledger_id, sk)
                for rec in loaded.records:
                    e = rec.entry
                    if e.allow_chain_reset and e.prev_hash is None and e.version >= 2:
                        hashes.add(rec.entry_hash)
                        events.append(
                            {
                                "stream_key": sk,
                                "version": e.version,
                                "entry_hash": rec.entry_hash,
                                "key_id": rec.key_id,
                                "timestamp": e.timestamp,
                            }
                        )
        sorted_hashes = tuple(sorted(hashes))
        sorted_events = tuple(
            sorted(events, key=lambda item: (item["stream_key"], item["version"]))
        )
        ledgers = sorted(c.ledger_id for c in app.config.ledgers)
        snippet = {
            "apps": {app_id: {"ledgers": ledgers, "historical_reset_hashes": list(sorted_hashes)}}
        }
        return ChainResetPolicyView(
            app_id=app_id, ledger_id=ledger_id, policy_state=status.state,
            allows_chain_reset=status.allows_chain_reset, tamper_reasons=status.tamper_reasons,
            historical_reset_hashes=sorted_hashes, reset_events=sorted_events,
            allowlist_snippet=snippet,
        )  # fmt: skip

    async def list_snapshots(self, app_id: str, ledger_id: str) -> list[SnapshotStatusRow]:
        """List head version, latest snapshot version, and snapshot gap for each stream."""
        app = self._registry.app(app_id)
        _find_lcfg(app, ledger_id)
        return [
            SnapshotStatusRow(
                stream_key=st.stream_key,
                head_version=st.head_version,
                latest_snapshot_version=st.latest_snapshot_version,
                snapshot_gap=max(0, st.head_version - (st.latest_snapshot_version or 0))
                if st.head_version > 0
                else 0,
            )  # fmt: skip
            for st in await list_outbox_status(app.storage, ledger_id)
        ]

    async def create_snapshots(
        self, app_id: str, ledger_id: str, *, stream_keys: Sequence[str] | None = None,
        min_gap: int = 100, actor: str, roles: Sequence[str] = (),
    ) -> dict[str, Any]:  # fmt: skip
        """Create signed tail snapshots for explicit streams or those exceeding min_gap."""
        if not self._capabilities.enable_recovery_write:
            raise PermissionError("OPS_ENABLE_RECOVERY_WRITE is disabled")
        if isinstance(min_gap, bool) or not isinstance(min_gap, int) or min_gap < 0:
            raise ValueError("min_gap must be an integer >= 0")
        app = self._registry.app(app_id)
        lcfg = _find_lcfg(app, ledger_id)
        if stream_keys is not None:
            targets = list(dict.fromkeys(stream_keys))
        else:
            rows = await self.list_snapshots(app_id, ledger_id)
            targets = [
                r.stream_key for r in rows if r.head_version > 0 and r.snapshot_gap >= min_gap
            ]
        policy = lcfg.build_privacy_policy()
        is_pseudo = policy is not None and policy.pseudonymize_stream_key
        ledger: Ledger[Any] = Ledger(
            app_id=app_id, ledger_id=ledger_id, stream_key=lcfg.stream_key_field,
            storage=app.storage, signer=app.signer or NoopSigner(),
            publisher=app.publisher or NullPublisher(), schema_version=lcfg.schema_version,
            topic_name=app.config.dapr_topic, key_resolver=app.key_resolver,
            on_tamper=lcfg.on_tamper, privacy=app.privacy if policy is not None else None,
            privacy_policy=policy if app.privacy is not None else None,
        )  # fmt: skip
        created: list[dict[str, Any]] = []
        skipped: list[str] = []
        for sk in targets:
            snap = await ledger.create_snapshot(sk, by_subject_id=is_pseudo)
            if snap is None:
                skipped.append(sk)
            else:
                created.append(
                    {
                        "stream_key": sk,
                        "version": snap.snapshot.version,
                        "entry_hash": snap.snapshot.entry_hash,
                    }
                )
        audit_hash: str | None = None
        if self._audit_trail is not None:
            payload = OpsAuditPayload(
                action="create_snapshot", operator_actor=actor, operator_roles=tuple(roles),
                target_app_id=app_id, target_ledger_id=ledger_id, target_ref=ledger_id,
                reason=f"create_snapshots min_gap={min_gap}", outcome="succeeded",
                summary={"created_count": len(created), "skipped_count": len(skipped)},
            )  # fmt: skip
            audit_hash = (await self._audit_trail.record(payload)).entry_hash
        return {
            "app_id": app_id,
            "ledger_id": ledger_id,
            "created": created,
            "skipped": skipped,
            "audit_entry_hash": audit_hash,
        }
