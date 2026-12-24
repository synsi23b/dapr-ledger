from __future__ import annotations

import asyncio
import base64
import logging
from collections.abc import Collection
from dataclasses import dataclass
from typing import Literal

from dapr_ledger._internal import KeyedAsyncLock, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import LedgerPolicyError, LedgerTamperedError
from dapr_ledger.models import (
    POLICY_OPT_IN_HASH,
    POLICY_SEALED_HASH,
    POLICY_STREAM_KEY,
    AllowlistConfig,
    LedgerEntryData,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    StreamSnapshot,
    StreamSnapshotData,
)
from dapr_ledger.signing import KeyResolver, Signer, is_supported_algorithm
from dapr_ledger.storage import CheckpointStorage, LedgerStorage, inspect_stored_entry
from dapr_ledger.verification import (
    canonical_snapshot_digest,
    verify_chain,
    verify_stream_snapshot,
)
from dapr_ledger.version import __version__
from dapr_ledger.worm_state import resolve_authoritative_cursors, resolve_worm_stream

logger = logging.getLogger(__name__)

ProducerPolicyState = Literal["unset", "opt_in", "sealed", "tampered"]
_PersistedState = Literal["unset", "opt_in", "sealed"]
_Rejection = Literal["sealed", "ineligible"]


@dataclass(frozen=True, slots=True)
class ProducerPolicyStatus:
    """Verified read-only view of a producer Ledger's Chain Reset Seal state."""

    state: ProducerPolicyState
    allows_chain_reset: bool
    tamper_reasons: tuple[str, ...] = ()


def _step_policy(
    current: _PersistedState,
    *,
    want_reset: bool,
    eligible: bool = False,
    seal_on_strict: bool = False,
) -> tuple[bool, LedgerPolicyMarker | None, _Rejection | None]:
    if want_reset:
        if current == "sealed":
            return False, None, "sealed"
        if current == "opt_in":
            return True, None, None
        return (
            (True, "opt_in", None)
            if eligible
            else (False, "sealed" if seal_on_strict else None, "ineligible")
        )
    return (
        (False, "sealed", None)
        if (current == "opt_in" or (current == "unset" and seal_on_strict))
        else (False, None, None)
    )


async def _read_producer_policy_state(
    storage: LedgerStorage,
    app_id: str,
    ledger_id: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
    allowlist: AllowlistPolicy | None = None,
) -> _PersistedState:
    snap = await storage.get_latest_snapshot(ledger_id, POLICY_STREAM_KEY)
    if snap is None:
        return "unset"
    check = await verify_stream_snapshot(
        snap,
        key_resolver=key_resolver,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=POLICY_STREAM_KEY,
        allowed_key_ids=allowed_key_ids,
    )
    reasons = list(check.tamper_reasons)
    if allowlist is not None and not (
        dec := allowlist.is_authorized(app_id, ledger_id, snap.key_id)
    ):
        reasons.append(dec.detail or "unauthorized_producer")
    if reasons:
        raise LedgerTamperedError(POLICY_STREAM_KEY, [f"policy:{r}" for r in reasons])
    pair = (snap.snapshot.version, snap.snapshot.entry_hash)
    if pair == (1, POLICY_OPT_IN_HASH):
        return "opt_in"
    if pair == (2, POLICY_SEALED_HASH):
        return "sealed"
    raise LedgerTamperedError(POLICY_STREAM_KEY, ["policy:invalid_policy_state"])


class ProducerChainResetInspector:
    """Read-only verifier for producer Chain Reset Seal Stream Snapshots."""

    def __init__(
        self,
        storage: LedgerStorage,
        *,
        app_id: str,
        key_resolver: KeyResolver,
        allowed_key_ids: Collection[str] | None = None,
        allowlist: AllowlistPolicy | None = None,
        _cache: dict[str, ProducerPolicyStatus] | None = None,
    ) -> None:
        self._storage = storage
        self._app_id = app_id
        self._key_resolver = key_resolver
        self._allowed_key_ids = allowed_key_ids
        self._allowlist = allowlist
        self._cache = _cache

    def cached(self) -> ProducerChainResetInspector:
        """Return a fresh sibling inspector caching results per Ledger for one pass."""
        return ProducerChainResetInspector(
            self._storage,
            app_id=self._app_id,
            key_resolver=self._key_resolver,
            allowed_key_ids=self._allowed_key_ids,
            allowlist=self._allowlist,
            _cache={},
        )

    async def inspect(self, ledger_id: str) -> ProducerPolicyStatus:
        """Read and verify the producer policy Stream Snapshot combined with optional Allowlist."""
        if self._cache is not None and ledger_id in self._cache:
            return self._cache[ledger_id]
        try:
            state = await _read_producer_policy_state(
                self._storage,
                self._app_id,
                ledger_id,
                self._key_resolver,
                self._allowed_key_ids,
                self._allowlist,
            )
            allows = state == "opt_in" and (
                self._allowlist is None
                or self._allowlist.allows_chain_reset(self._app_id, ledger_id)
            )
            status = ProducerPolicyStatus(state, allows)
        except LedgerTamperedError as exc:
            status = ProducerPolicyStatus("tampered", False, tuple(exc.reasons))
        if self._cache is not None:
            self._cache[ledger_id] = status
        return status


class ProducerChainResetSeal:
    """Enforces the monotonic producer-side Chain Reset Seal ratchet for one Ledger."""

    def __init__(
        self,
        storage: LedgerStorage,
        *,
        app_id: str,
        ledger_id: str,
        signer: Signer,
        key_resolver: KeyResolver,
        on_tamper: Literal["halt", "continue"],
        allowed_key_ids: Collection[str] | None = None,
        ledger_module_version: str = __version__,
    ) -> None:
        self._storage = storage
        self._app_id = app_id
        self._ledger_id = ledger_id
        self._signer = signer
        self._key_resolver = key_resolver
        self._on_tamper = on_tamper
        self._allowed_key_ids = allowed_key_ids
        self._ledger_module_version = ledger_module_version
        self._lock = asyncio.Lock()
        self._checked = False
        self._can_reset = False

    def _signer_authorized(self) -> bool:
        return (
            self._allowed_key_ids is None or self._signer.key_id in self._allowed_key_ids
        ) and is_supported_algorithm(self._signer.algorithm, self._key_resolver)

    async def _read_state(self) -> _PersistedState:
        return await _read_producer_policy_state(
            self._storage, self._app_id, self._ledger_id, self._key_resolver, self._allowed_key_ids
        )

    async def _write_policy(self, version: int, entry_hash: str) -> None:
        data = StreamSnapshotData(
            app_id=self._app_id,
            ledger_id=self._ledger_id,
            ledger_module_version=self._ledger_module_version,
            stream_key=POLICY_STREAM_KEY,
            version=version,
            entry_hash=entry_hash,
            created_at=utc_now_iso(),
        )
        digest = canonical_snapshot_digest(data)
        sig = base64.b64encode(await self._signer.sign(digest)).decode("ascii")
        snap = StreamSnapshot(
            snapshot=data,
            snapshot_hash=digest.hex(),
            key_id=self._signer.key_id,
            algorithm=self._signer.algorithm,
            signature=sig,
        )
        await self._storage.put_snapshot(self._ledger_id, snap)

    async def _verify_existing_streams_allow_reset(self) -> None:
        for sk in await self._storage.list_stream_keys(self._ledger_id):
            raw = await self._storage.get_latest(self._ledger_id, sk)
            ver = inspect_stored_entry(raw).version if raw is not None else None
            if raw is None or not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
                raise LedgerPolicyError(
                    "on_tamper='continue' is only allowed on new ledgers; "
                    f"{self._ledger_id!r} has existing streams"
                )
            checked = await verify_chain(
                [raw],
                key_resolver=self._key_resolver,
                expected_start_version=ver,
                expected_app_id=self._app_id,
                expected_ledger_id=self._ledger_id,
                expected_stream_key=sk,
                allowed_key_ids=self._allowed_key_ids,
                allow_chain_reset=True,
            )
            if checked[0].tamper_reasons or checked[0].doc.get("allow_chain_reset") is not True:
                raise LedgerPolicyError(
                    "on_tamper='continue' is only allowed on new ledgers; "
                    f"{self._ledger_id!r} already has strict streams"
                )

    async def enforce(self) -> bool:
        """Enforce the one-way ratchet once and return whether Chain Reset is permitted."""
        async with self._lock:
            if self._checked:
                return self._can_reset
            state = await self._read_state()
            if self._on_tamper == "continue":
                if state == "sealed":
                    raise LedgerPolicyError(
                        "on_tamper='continue' cannot be enabled on sealed ledger "
                        f"{self._ledger_id!r}"
                    )
                if not self._signer_authorized():
                    raise LedgerPolicyError(
                        "on_tamper='continue' requires an authorized ES256 signer for ledger "
                        f"{self._ledger_id!r}"
                    )
                if state == "unset":
                    await self._verify_existing_streams_allow_reset()
                    await self._write_policy(1, POLICY_OPT_IN_HASH)
                    if await self._read_state() != "opt_in":
                        raise LedgerPolicyError(
                            "Concurrent policy seal prevented on_tamper='continue' for "
                            f"{self._ledger_id!r}"
                        )
                self._can_reset = True
                self._checked = True
                return True
            _, marker, _ = _step_policy(state, want_reset=False)
            if marker == "sealed":
                if not self._signer_authorized():
                    raise LedgerPolicyError(
                        f"Cannot seal opt-in ledger {self._ledger_id!r} "
                        "without an authorized ES256 signer"
                    )
                await self._write_policy(2, POLICY_SEALED_HASH)
            self._can_reset = False
            self._checked = True
            return False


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
                current: _PersistedState = "sealed"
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
                for c in await resolve_authoritative_cursors(self._storage):
                    if c.app_id == app_id and c.ledger_id == ledger_id:
                        st = await resolve_worm_stream(
                            self._storage,
                            app_id,
                            ledger_id,
                            c.stream_key,
                            probe_versions=(1, c.start_version, c.last_version),
                            known_cursor=c,
                        )
                        if st.status != "empty":
                            eligible = False
                            break
            allow, marker, rejection = _step_policy(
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
