from __future__ import annotations

import asyncio
from collections.abc import Collection
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from dapr_ledger.errors import LedgerPolicyError, LedgerTamperedError
from dapr_ledger.models import (
    POLICY_OPT_IN_HASH,
    POLICY_SEALED_HASH,
    POLICY_STREAM_KEY,
    LedgerPolicyMarker,
)
from dapr_ledger.signing import KeyResolver, Signer, is_authorized_signer
from dapr_ledger.storage import LedgerStorage, inspect_stored_entry
from dapr_ledger.verification import (
    sign_stream_snapshot,
    verify_chain,
    verify_stream_snapshot,
)
from dapr_ledger.version import __version__

if TYPE_CHECKING:
    from dapr_ledger.allowlist import AllowlistPolicy

ProducerPolicyState = Literal["unset", "opt_in", "sealed", "tampered"]
PersistedPolicyState = Literal["unset", "opt_in", "sealed"]
PolicyRejection = Literal["sealed", "ineligible"]


@dataclass(frozen=True, slots=True)
class ProducerPolicyStatus:
    """Verified read-only view of a producer Ledger's Chain Reset Seal state."""

    state: ProducerPolicyState
    allows_chain_reset: bool
    tamper_reasons: tuple[str, ...] = ()


def step_chain_reset_policy(
    current: PersistedPolicyState,
    *,
    want_reset: bool,
    eligible: bool = False,
    seal_on_strict: bool = False,
) -> tuple[bool, LedgerPolicyMarker | None, PolicyRejection | None]:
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
) -> PersistedPolicyState:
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
        return is_authorized_signer(
            self._signer.key_id,
            self._signer.algorithm,
            self._key_resolver,
            allowed_key_ids=self._allowed_key_ids,
        )

    async def _read_state(self) -> PersistedPolicyState:
        return await _read_producer_policy_state(
            self._storage, self._app_id, self._ledger_id, self._key_resolver, self._allowed_key_ids
        )

    async def _write_policy(self, version: int, entry_hash: str) -> None:
        snap = await sign_stream_snapshot(
            self._signer,
            app_id=self._app_id,
            ledger_id=self._ledger_id,
            stream_key=POLICY_STREAM_KEY,
            version=version,
            entry_hash=entry_hash,
            ledger_module_version=self._ledger_module_version,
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
                        "on_tamper='continue' requires an authorized signer for ledger "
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
            _, marker, _ = step_chain_reset_policy(state, want_reset=False)
            if marker == "sealed":
                if not self._signer_authorized():
                    raise LedgerPolicyError(
                        f"Cannot seal opt-in ledger {self._ledger_id!r} "
                        "without an authorized signer"
                    )
                await self._write_policy(2, POLICY_SEALED_HASH)
            self._can_reset = False
            self._checked = True
            return False
