from __future__ import annotations

import logging

from dapr_ledger._internal import KeyedAsyncLock, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.models import (
    AllowlistConfig,
    LedgerEntryData,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
)
from dapr_ledger.policy import PersistedPolicyState, step_chain_reset_policy
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.worm_state import resolve_authoritative_cursors, resolve_worm_stream

logger = logging.getLogger(__name__)


class ReceiverChainResetSeal:
    """Enforces the monotonic receiver-side WORM Chain Reset Seal ratchet across Ledgers."""

    def __init__(self, storage: CheckpointStorage, allowlist: AllowlistPolicy) -> None:
        self._storage = storage
        self._allowlist = allowlist
        self._locks: KeyedAsyncLock[tuple[str, str]] = KeyedAsyncLock()
        self._sealed: set[tuple[str, str]] = set()
        self._warned: set[tuple[str, str]] = set()
        self._last_synced_cfg: AllowlistConfig | None = None

    def _warn_once(self, pair: tuple[str, str], msg: str) -> None:
        if pair not in self._warned:
            self._warned.add(pair)
            logger.error(msg, pair[0], pair[1])

    async def _put_marker(self, app_id: str, ledger_id: str, marker: LedgerPolicyMarker) -> None:
        await self._storage.put_ledger_policy_if_absent(
            LedgerPolicyRecord(
                app_id=app_id, ledger_id=ledger_id, marker=marker, recorded_at=utc_now_iso()
            )
        )

    async def _seal_worm(self, app_id: str, ledger_id: str) -> None:
        if (pair := (app_id, ledger_id)) not in self._sealed:
            await self._put_marker(app_id, ledger_id, "sealed")
            self._sealed.add(pair)

    async def sync_seals(self) -> None:
        """Persist WORM seals for every strict Ledger declared in the active Allowlist."""
        if (cfg := self._allowlist.active_config()) is self._last_synced_cfg:
            return
        for app_id, entry in cfg.apps.items():
            reset_allowed = set(entry.chain_reset_ledgers)
            for ledger_id in entry.ledgers:
                if ledger_id not in reset_allowed:
                    async with self._locks.acquire((app_id, ledger_id)):
                        await self._seal_worm(app_id, ledger_id)
        self._last_synced_cfg = cfg

    async def allows_entry_chain_reset(
        self, entry: LedgerEntryData, *, is_empty_stream: bool = False
    ) -> bool:
        """Evaluate and ratchet WORM policy for one verified Entry."""
        return await self._resolve(
            entry.app_id,
            entry.ledger_id,
            entry_allows=entry.allow_chain_reset,
            is_empty_stream_v1=(is_empty_stream and entry.version == 1),
        )

    async def allows_chain_reset(self, app_id: str, ledger_id: str) -> bool:
        """Evaluate and ratchet WORM policy for a Ledger without an Entry."""
        return await self._resolve(app_id, ledger_id, entry_allows=None, is_empty_stream_v1=False)

    async def _resolve(
        self, app_id: str, ledger_id: str, *, entry_allows: bool | None, is_empty_stream_v1: bool
    ) -> bool:
        await self.sync_seals()
        pair = (app_id, ledger_id)
        async with self._locks.acquire(pair):
            if not (
                self._allowlist.allows_chain_reset(app_id, ledger_id) and entry_allows is not False
            ):
                await self._seal_worm(app_id, ledger_id)
                if entry_allows is True:
                    self._warn_once(
                        pair,
                        "Producer sent allow_chain_reset=True for strict/sealed ledger "
                        "%s/%s; sealing WORM policy",
                    )
                return False
            if pair in self._sealed:
                current: PersistedPolicyState = "sealed"
            else:
                markers = await self._storage.get_ledger_policy(app_id, ledger_id)
                current = (
                    "sealed"
                    if "sealed" in markers
                    else ("opt_in" if "opt_in" in markers else "unset")
                )
                if current == "sealed":
                    self._sealed.add(pair)
            eligible = current == "unset" and is_empty_stream_v1
            if eligible:
                for c in await resolve_authoritative_cursors(
                    self._storage, app_id=app_id, ledger_id=ledger_id
                ):
                    if c.status == "halted":
                        eligible = False
                        break
                    st = await resolve_worm_stream(
                        self._storage,
                        app_id,
                        ledger_id,
                        c.stream_key,
                        probe_versions=(1, c.start_version, c.last_version),
                        known_cursor=c,
                        known_halt=None,
                    )
                    if st.status != "empty":
                        eligible = False
                        break
            allow, marker, rejection = step_chain_reset_policy(
                current, want_reset=True, eligible=eligible, seal_on_strict=True
            )
            if rejection == "sealed":
                self._warn_once(
                    pair,
                    "chain_reset_ledgers ignored for WORM-sealed ledger "
                    "%s/%s; enforcing strict mode",
                )
                return False
            if rejection == "ineligible":
                await self._seal_worm(app_id, ledger_id)
                self._warn_once(
                    pair,
                    "chain_reset_ledgers rejected for non-empty or non-genesis ledger "
                    "%s/%s; sealed WORM policy",
                )
                return False
            if marker == "opt_in":
                await self._put_marker(app_id, ledger_id, "opt_in")
                if "sealed" in await self._storage.get_ledger_policy(app_id, ledger_id):
                    self._sealed.add(pair)
                    self._warn_once(
                        pair,
                        "chain_reset_ledgers ignored for WORM-sealed ledger "
                        "%s/%s; enforcing strict mode",
                    )
                    return False
            return allow
