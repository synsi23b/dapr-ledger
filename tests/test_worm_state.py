from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger.allowlist import AllowlistPolicy  # noqa: E402
from dapr_ledger.attestation import evaluate_rollback_skew  # noqa: E402
from dapr_ledger.checkpoint import CheckpointReceiver  # noqa: E402
from dapr_ledger.errors import PreconditionFailedError, StorageUnavailableError  # noqa: E402
from dapr_ledger.incidents import IncidentTracker  # noqa: E402
from dapr_ledger.ledger import Ledger  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
)
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner  # noqa: E402
from dapr_ledger.storage import (  # noqa: E402
    checkpoint_to_stored_entry,
    extract_stored_head,
    inspect_stored_entry,
    iter_chain_reset_candidates,
    stored_entry_to_dict,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import compute_checkpoint_hash  # noqa: E402
from dapr_ledger.worm_state import (  # noqa: E402
    ActiveStream,
    EmptyStream,
    HaltedStream,
    WormStreamCoordinator,
    WormStreamView,
    _active_cursor,
    _advance_cursor_to_checkpoint,
    _scan_worm_tip,
)


def _make_cp(
    version: int,
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    start_version: int = 1,
    prev_cp_hash: str | None = None,
) -> CheckpointRecord:
    entry = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version="0.3.0",
        stream_key=stream_key,
        version=version,
        schema_version=0,
        allow_chain_reset=False,
        actor="svc",
        notes=f"n{version}",
        timestamp="2026-12-21T00:00:00Z",
        prev_hash=None if version == 1 else f"{version - 1:064x}",
        payload={"v": version},
    )
    entry_hash = f"{version:064x}"
    cp_hash = compute_checkpoint_hash(
        entry_hash=entry_hash,
        prev_checkpoint_hash=prev_cp_hash,
        start_version=start_version,
        key_id="kid-1",
        algorithm="ES256",
        signature="sig",
        chain_reset=False,
    )
    return CheckpointRecord(
        entry=entry,
        entry_hash=entry_hash,
        checkpoint_hash=cp_hash,
        prev_checkpoint_hash=prev_cp_hash,
        start_version=start_version,
        key_id="kid-1",
        algorithm="ES256",
        signature="sig",
        accepted_at="2026-12-21T00:00:01Z",
    )


def _make_halt(
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    version: int | None = 2,
    reason: str = "fork_detected:v2",
    halted: bool = True,
) -> SecurityIncident:
    return SecurityIncident(
        incident_id="inc-1",
        detected_at="2026-12-21T00:00:05Z",
        reason=reason,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        halted=halted,
        raw_event={},
    )


class _CountingCpStorage(InMemoryCheckpointStorage):
    def __init__(self) -> None:
        super().__init__()
        self.get_cp_calls = 0
        self.put_cursor_calls = 0
        self.put_cursor_errors: list[Exception] = []
        self.on_get_checkpoint: Any = None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        self.get_cp_calls += 1
        if self.on_get_checkpoint is not None:
            return await self.on_get_checkpoint(app_id, ledger_id, stream_key, version)
        return await super().get_checkpoint(app_id, ledger_id, stream_key, version)

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        self.put_cursor_calls += 1
        if self.put_cursor_errors:
            raise self.put_cursor_errors.pop(0)
        await super().put_cursor(cursor, etag)


class TestEntryStorageCodec(unittest.TestCase):
    def test_inspect_head_reset_and_dict_conversion(self) -> None:
        cp = _make_cp(1)
        stored = checkpoint_to_stored_entry(cp)
        self.assertIsInstance(stored, StoredLedgerEntry)
        self.assertEqual(stored.entry_hash, cp.entry_hash)

        meta = inspect_stored_entry(stored)
        self.assertEqual((meta.version, meta.entry_hash), (1, cp.entry_hash))
        self.assertTrue(meta.has_null_prev_hash)
        self.assertFalse(meta.is_chain_reset())
        self.assertEqual(extract_stored_head(stored), (1, cp.entry_hash))
        self.assertEqual(stored_entry_to_dict(stored)["entry_hash"], cp.entry_hash)
        self.assertEqual(stored_entry_to_dict(cp.entry)["version"], 1)
        self.assertEqual(stored_entry_to_dict({"bad": 1}), {"bad": 1})

        # Corrupted dicts never raise during inspect and enforce strict null prev_hash
        bad_bool = {"version": True, "entry_hash": "abc", "prev_hash": None}
        bad_meta = inspect_stored_entry(bad_bool)
        self.assertIsNone(bad_meta.version)
        self.assertIsNone(extract_stored_head(None))
        with self.assertRaisesRegex(ValueError, "version"):
            extract_stored_head(bad_bool)
        with self.assertRaisesRegex(ValueError, "entry_hash"):
            extract_stored_head({"version": 1, "entry_hash": ""})

        # Empty or non-string prev_hash must NEVER count as Chain Reset
        self.assertFalse(
            inspect_stored_entry(
                {"version": 2, "entry_hash": "h", "prev_hash": "", "allow_chain_reset": True}
            ).is_chain_reset()
        )
        self.assertFalse(
            inspect_stored_entry(
                {"version": 2, "entry_hash": "h", "prev_hash": 123, "allow_chain_reset": True}
            ).is_chain_reset()
        )
        self.assertFalse(
            inspect_stored_entry(
                {"version": 2, "entry_hash": "h", "prev_hash": "abc", "allow_chain_reset": True}
            ).is_chain_reset()
        )
        self.assertTrue(
            inspect_stored_entry(
                {"version": 2, "entry_hash": "h", "prev_hash": None, "allow_chain_reset": True}
            ).is_chain_reset()
        )
        self.assertIsNone(inspect_stored_entry({"version": 1, "entry_hash": 42}).entry_hash)

        # Reverse Chain Reset candidate scan
        docs = [
            {"version": 1, "entry_hash": "h1", "prev_hash": None, "allow_chain_reset": True},
            {"version": 2, "entry_hash": "h2", "prev_hash": None, "allow_chain_reset": True},
            {"version": 3, "entry_hash": "h3", "prev_hash": "h2", "allow_chain_reset": True},
            {"version": 4, "entry_hash": "h4", "prev_hash": None, "allow_chain_reset": True},
        ]
        found = [(idx, ver) for idx, ver, _ in iter_chain_reset_candidates(docs)]
        self.assertEqual(found, [(3, 4), (1, 2)])


class TestWormState(unittest.IsolatedAsyncioTestCase):
    async def test_from_records_and_scan_worm_tip_logarithmic(self) -> None:
        empty = WormStreamView.from_records("app1", "orders", "s1")
        self.assertIsInstance(empty, EmptyStream)
        self.assertIsNone(empty.cursor)

        cp1 = _make_cp(1)
        active_state = WormStreamView.from_records("app1", "orders", "s1", tip=cp1)
        self.assertIsInstance(active_state, ActiveStream)
        assert isinstance(active_state, ActiveStream)
        self.assertEqual(
            (active_state.cursor.status, active_state.cursor.last_version), ("active", 1)
        )

        halt = _make_halt()
        halted_empty = WormStreamView.from_records("app1", "orders", "s1", halt=halt)
        self.assertIsInstance(halted_empty, HaltedStream)
        assert isinstance(halted_empty, HaltedStream)
        self.assertEqual(
            (halted_empty.cursor.status, halted_empty.cursor.last_version), ("halted", 0)
        )

        halted_over = WormStreamView.from_records("app1", "orders", "s1", tip=cp1, halt=halt)
        self.assertIsInstance(halted_over, HaltedStream)
        assert isinstance(halted_over, HaltedStream)
        self.assertEqual(
            (halted_over.cursor.status, halted_over.cursor.last_version), ("halted", 1)
        )

        # Single-checkpoint tip scan
        storage = _CountingCpStorage()
        await storage.put_checkpoint_if_absent(cp1)
        self.assertEqual((await _scan_worm_tip(storage, cp1)).entry.version, 1)

        # O(log N) scan across 10,000 checkpoints
        max_ver = 10_000
        storage.get_cp_calls = 0

        async def _serve(_a: str, _l: str, _s: str, v: int) -> CheckpointRecord | None:
            if not 1 <= v <= max_ver:
                return None
            prev = cp1.checkpoint_hash if v == 2 else f"{v - 1:064x}"
            return _make_cp(v, prev_cp_hash=prev).model_copy(
                update={"checkpoint_hash": f"{v:064x}"}
            )

        storage.on_get_checkpoint = _serve
        tip = await _scan_worm_tip(storage, cp1)
        self.assertEqual(tip.entry.version, max_ver)
        self.assertLess(storage.get_cp_calls, 40)

    async def test_missing_cursor_rejects_incompatible_worm_history(self) -> None:
        first = _make_cp(1)
        second = _make_cp(2, prev_cp_hash=first.checkpoint_hash)
        for records in (
            [second],
            [first.model_copy(update={"prev_checkpoint_hash": "0" * 64})],
            [first, second, _make_cp(3, start_version=3)],
        ):
            storage = InMemoryCheckpointStorage()
            for record in records:
                await storage.put_checkpoint_if_absent(record)
            with self.assertRaises(StorageUnavailableError):
                await WormStreamCoordinator(storage).heal("app1", "orders", "s1", hint=1)
            self.assertEqual(await storage.list_cursors(), [])

    async def test_resolve_readonly_vs_heal_and_error_paths(self) -> None:
        storage = _CountingCpStorage()
        view = WormStreamView(storage)
        coord = WormStreamCoordinator(storage)
        cp1 = _make_cp(1)
        cp2 = _make_cp(2, prev_cp_hash=cp1.checkpoint_hash)
        cp3 = _make_cp(3, prev_cp_hash=cp2.checkpoint_hash)
        for cp in (cp1, cp2, cp3):
            await storage.put_checkpoint_if_absent(cp)

        # Missing mutable cursor with no probes -> empty (no list_blobs/latest probe)
        empty = await view.inspect("app1", "orders", "missing", fast_forward=True)
        self.assertIsInstance(empty, EmptyStream)
        self.assertEqual(storage.put_cursor_calls, 0)

        # Lagging active cursor -> read-only fast-forward never writes cursor
        lag = _active_cursor(cp1)
        await storage.put_cursor(lag, None)
        storage.put_cursor_calls = 0
        ro_state = await view.inspect("app1", "orders", "s1", fast_forward=True)
        self.assertIsInstance(ro_state, ActiveStream)
        assert isinstance(ro_state, ActiveStream)
        self.assertEqual(ro_state.cursor.last_version, 3)
        self.assertEqual(storage.put_cursor_calls, 0)
        raw_cur, _ = await storage.get_cursor("app1", "orders", "s1")
        assert raw_cur is not None
        self.assertEqual(raw_cur.last_version, 1)

        # Healing fast-forward advances mutable cursor and sets cursor_advanced=True
        healed = await coord.heal("app1", "orders", "s1")
        self.assertIsInstance(healed, ActiveStream)
        assert isinstance(healed, ActiveStream)
        self.assertTrue(healed.cursor_advanced)
        self.assertEqual(healed.cursor.last_version, 3)
        raw_cur, _ = await storage.get_cursor("app1", "orders", "s1")
        assert raw_cur is not None
        self.assertEqual(raw_cur.last_version, 3)

        # Halt Marker precedence (read-only overlays without writing)
        halt = _make_halt()
        await storage.put_incident(halt)
        storage.put_cursor_calls = 0
        ro_halted = await view.inspect("app1", "orders", "s1")
        self.assertIsInstance(ro_halted, HaltedStream)
        assert isinstance(ro_halted, HaltedStream)
        self.assertTrue(ro_halted.healed_halt)
        self.assertEqual(storage.put_cursor_calls, 0)
        self.assertEqual(ro_halted.cursor.status, "halted")

        # Healing persists the halted cursor
        healed_halted = await coord.heal("app1", "orders", "s1")
        self.assertIsInstance(healed_halted, HaltedStream)
        assert isinstance(healed_halted, HaltedStream)
        self.assertTrue(healed_halted.healed_halt)
        self.assertGreater(storage.put_cursor_calls, 0)

        # Spoofed halted cursor with no Halt Marker recovers read-only & via heal
        spoof_storage = _CountingCpStorage()
        await spoof_storage.put_checkpoint_if_absent(cp1)
        spoof_cur = lag.model_copy(
            update={
                "status": "halted",
                "halted_reason": "spoof",
                "halted_at": "2026-12-21T00:00:00Z",
            }
        )
        await spoof_storage.put_cursor(spoof_cur, None)
        spoof_storage.put_cursor_calls = 0
        unspoofed = await WormStreamView(spoof_storage).inspect("app1", "orders", "s1")
        self.assertEqual(unspoofed.status, "active")
        self.assertEqual(spoof_storage.put_cursor_calls, 0)

        # Corrupted active cursor referencing missing version recovers to WORM tip
        bad_cur = lag.model_copy(update={"last_version": 99, "last_entry_hash": "deadbeef"})
        _, spoof_etag = await spoof_storage.get_cursor("app1", "orders", "s1")
        await spoof_storage.put_cursor(bad_cur, spoof_etag)
        recovered = await WormStreamView(spoof_storage).inspect("app1", "orders", "s1")
        self.assertIsInstance(recovered, ActiveStream)
        assert isinstance(recovered, ActiveStream)
        self.assertEqual(recovered.cursor.last_version, 1)

        # _advance_cursor_to_checkpoint swallows PreconditionFailedError
        spoof_storage.put_cursor_errors = [PreconditionFailedError("race")]
        _, _, adv = await _advance_cursor_to_checkpoint(spoof_storage, cp1, None)
        self.assertFalse(adv)

        # Vanished checkpoint during healing fast-forward raises StorageUnavailableError
        vanish_storage = _CountingCpStorage()
        await vanish_storage.put_checkpoint_if_absent(cp1)
        await vanish_storage.put_checkpoint_if_absent(cp2)
        await vanish_storage.put_cursor(lag, None)
        orig_get = InMemoryCheckpointStorage.get_checkpoint

        async def _vanish_on_refresh(
            app: str, lid: str, sk: str, v: int
        ) -> CheckpointRecord | None:
            if v == 2 and vanish_storage.put_cursor_calls >= 1:
                return None
            return await orig_get(vanish_storage, app, lid, sk, v)

        vanish_storage.put_cursor_calls = 0
        vanish_storage.on_get_checkpoint = _vanish_on_refresh
        with self.assertRaises(StorageUnavailableError):
            await WormStreamCoordinator(vanish_storage).heal("app1", "orders", "s1")

        # halt_stream retries halted cursor CAS, raises on exhaustion, and clears gap in finally
        retry_storage = _CountingCpStorage()
        retry_tracker = IncidentTracker(retry_storage)
        retry_coord = WormStreamCoordinator(retry_storage, incidents=retry_tracker)
        retry_storage.put_cursor_errors = [
            PreconditionFailedError("1"),
            PreconditionFailedError("2"),
            PreconditionFailedError("3"),
        ]
        retry_tracker._gap_states[("app1", "orders", "s-retry")] = retry_tracker._gap_states.get(
            ("app1", "orders", "s-retry")
        ) or __import__("dapr_ledger.incidents", fromlist=["GapState"]).GapState(1, 0.0)
        with self.assertRaises(PreconditionFailedError):
            await retry_coord.halt_stream(
                reason="r",
                raw_event={},
                entry=cp1.entry.model_copy(update={"stream_key": "s-retry"}),
            )
        self.assertEqual(retry_storage.put_cursor_calls, 3)
        self.assertNotIn(("app1", "orders", "s-retry"), retry_tracker.pending_gaps)

    async def test_coordinator_and_view_edge_cases(self) -> None:
        from dapr_ledger.models import LedgerEntryAppendedEvent

        storage = _CountingCpStorage()
        cp1 = _make_cp(1)
        cp2 = _make_cp(2, prev_cp_hash=cp1.checkpoint_hash)
        await storage.put_checkpoint_if_absent(cp1)
        await storage.put_checkpoint_if_absent(cp2)

        # refresh_cursors: validation, halted pass-through, active refresh, stale fallback
        view = WormStreamView(storage)
        for bad in (0, -1, True):
            with self.assertRaises(ValueError):
                await view.refresh_cursors([], concurrency=bad)  # type: ignore[arg-type]

        cur_halted = _active_cursor(cp1).model_copy(
            update={"stream_key": "h", "status": "halted", "halted_reason": "r"}
        )
        cur_active = _active_cursor(cp1)
        cur_phantom = _active_cursor(cp1).model_copy(
            update={"stream_key": "phantom", "last_version": 99, "last_entry_hash": "bad"}
        )
        cur_server_halted = _active_cursor(cp1).model_copy(
            update={"stream_key": "srv-h", "last_version": 99, "last_entry_hash": "bad"}
        )
        cur_server_active = _active_cursor(cp1).model_copy(
            update={"stream_key": "srv-a", "last_version": 99, "last_entry_hash": "bad"}
        )
        await storage.put_cursor(cur_server_halted.model_copy(update={"status": "halted"}), None)
        await storage.put_cursor(cur_server_active.model_copy(update={"stream_key": "srv-a"}), None)
        await storage.put_checkpoint_if_absent(_make_cp(1, stream_key="srv-a"))

        refreshed = await view.refresh_cursors(
            [cur_halted, cur_active, cur_phantom, cur_server_halted, cur_server_active]
        )
        by_sk = {c.stream_key: c for c in refreshed}
        self.assertEqual(by_sk["h"].status, "halted")
        self.assertEqual(by_sk["s1"].last_version, 2)
        self.assertNotIn("phantom", by_sk)
        self.assertEqual(by_sk["srv-h"].status, "halted")
        self.assertEqual((by_sk["srv-a"].status, by_sk["srv-a"].last_version), ("active", 1))

        # Coordinator validation errors
        no_inc = WormStreamCoordinator(storage)
        with self.assertRaises(ValueError):
            await no_inc.heal("app1", "orders", "s1", for_version=2, hint=1)
        with self.assertRaises(RuntimeError):
            await no_inc.halt_stream(reason="r", raw_event={}, entry=cp1.entry)

        tracker = IncidentTracker(storage)
        with_inc = WormStreamCoordinator(storage, incidents=tracker)
        with self.assertRaises(ValueError):
            await with_inc.halt_stream(reason="r", raw_event={})

        ev1 = LedgerEntryAppendedEvent(
            event_id="ev-1",
            entry=cp1.entry,
            entry_hash=cp1.entry_hash,
            key_id=cp1.key_id,
            algorithm=cp1.algorithm,
            signature=cp1.signature,
        )
        with self.assertRaises(ValueError):
            await with_inc.commit_checkpoint(ev1, state=EmptyStream(), chain_reset=True)

        # commit_checkpoint on baseline with policy=None exercises _pinned_start None branch
        no_policy_store = InMemoryCheckpointStorage()
        res_created = await WormStreamCoordinator(no_policy_store).commit_checkpoint(
            ev1, state=EmptyStream()
        )
        self.assertEqual(res_created.outcome, "created")

        # is_ledger_empty: empty -> True, orphan cursor -> True, halted -> False, active -> False
        emp_store = InMemoryCheckpointStorage()
        emp_coord = WormStreamCoordinator(emp_store)
        self.assertTrue(await emp_coord.is_ledger_empty("app1", "orders"))

        orphan = _active_cursor(cp1).model_copy(update={"stream_key": "orphan"})
        await emp_store.put_cursor(orphan, None)
        self.assertTrue(await emp_coord.is_ledger_empty("app1", "orders"))

        await emp_store.put_checkpoint_if_absent(cp1)
        await emp_store.put_cursor(_active_cursor(cp1), None)
        self.assertFalse(await emp_coord.is_ledger_empty("app1", "orders"))

        halted_store = InMemoryCheckpointStorage()
        await halted_store.put_incident(_make_halt())
        self.assertFalse(
            await WormStreamCoordinator(halted_store).is_ledger_empty("app1", "orders")
        )

    async def test_list_cursors_skips_active_probes(self) -> None:
        storage = _CountingCpStorage()
        cp1 = _make_cp(1, stream_key="active1")
        cp_s = _make_cp(1, stream_key="spoof1")
        await storage.put_checkpoint_if_absent(cp1)
        await storage.put_checkpoint_if_absent(cp_s)
        c_act = _active_cursor(cp1)
        c_spoof = _active_cursor(cp_s)
        await storage.put_cursor(c_act, None)
        await storage.put_cursor(
            c_spoof.model_copy(
                update={
                    "status": "halted",
                    "halted_reason": "spoof",
                    "halted_at": "2026-12-21T00:00:00Z",
                }
            ),
            None,
        )
        await storage.put_incident(_make_halt(stream_key="halt-only"))

        storage.get_cp_calls = 0
        resolved = await WormStreamCoordinator(storage).list_cursors()
        by_sk = {c.stream_key: c for c in resolved}
        self.assertEqual(by_sk["active1"].status, "active")
        self.assertEqual(by_sk["spoof1"].status, "active")
        self.assertEqual(by_sk["halt-only"].status, "halted")
        # Only spoof1 was probed; active1 had zero checkpoint probes
        self.assertLessEqual(storage.get_cp_calls, 2)

    async def test_list_cursors_filters_before_probing(self) -> None:
        storage = _CountingCpStorage()
        cp_a = _make_cp(1, app_id="app1", ledger_id="orders", stream_key="s-orders")
        cp_b = _make_cp(1, app_id="app1", ledger_id="billing", stream_key="s-billing")
        cp_c = _make_cp(1, app_id="app2", ledger_id="orders", stream_key="s-other-app")
        for cp in (cp_a, cp_b, cp_c):
            await storage.put_checkpoint_if_absent(cp)
            cur = _active_cursor(cp)
            await storage.put_cursor(
                cur.model_copy(
                    update={
                        "status": "halted",
                        "halted_reason": "uncorroborated",
                        "halted_at": "2026-12-21T00:00:00Z",
                    }
                ),
                None,
            )
        await storage.put_incident(
            _make_halt(app_id="app1", ledger_id="orders", stream_key="h-orders")
        )
        await storage.put_incident(
            _make_halt(app_id="app1", ledger_id="billing", stream_key="h-billing")
        )
        await storage.put_incident(
            _make_halt(app_id="app2", ledger_id="orders", stream_key="h-other-app")
        )

        coord = WormStreamCoordinator(storage)
        # Filtering by app_id + ledger_id only returns and probes that slice
        storage.get_cp_calls = 0
        scoped = await coord.list_cursors(app_id="app1", ledger_id="orders")
        self.assertEqual([c.stream_key for c in scoped], ["h-orders", "s-orders"])
        self.assertEqual(storage.get_cp_calls, 2)

        # Filtering by app_id alone excludes app2 completely
        storage.get_cp_calls = 0
        by_app = await coord.list_cursors(app_id="app1")
        self.assertEqual(
            [c.stream_key for c in by_app], ["h-billing", "s-billing", "h-orders", "s-orders"]
        )
        self.assertEqual(storage.get_cp_calls, 4)

        # Filtering by ledger_id alone excludes billing completely
        storage.get_cp_calls = 0
        by_ledger = await coord.list_cursors(ledger_id="orders")
        self.assertEqual(
            [c.stream_key for c in by_ledger],
            ["h-orders", "s-orders", "h-other-app", "s-other-app"],
        )
        self.assertEqual(storage.get_cp_calls, 4)

    async def test_receiver_get_cursor_fast_forwards_stale_cursor_readonly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            cp_storage = _CountingCpStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)
            prod_storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod_storage,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            for i in range(1, 4):
                await ledger.append({"v": i}, actor="a", notes=f"n{i}", stream_key="s1")
            await ledger.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Rewind mutable cursor to v1 while WORM still holds v1..v3
            cp1 = await cp_storage.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1 is not None
            _, etag = await cp_storage.get_cursor("app1", "orders", "s1")
            stale = _active_cursor(cp1)
            await cp_storage.put_cursor(stale, etag)

            cp_storage.put_cursor_calls = 0
            got = await rx.get_cursor("app1", "orders", "s1")
            assert got is not None
            self.assertEqual((got.status, got.last_version), ("active", 3))
            self.assertEqual(cp_storage.put_cursor_calls, 0)
            raw_cur, _ = await cp_storage.get_cursor("app1", "orders", "s1")
            assert raw_cur is not None
            self.assertEqual(raw_cur.last_version, 1)

    async def test_worm_state_recovery_vanish_and_receiver_attestation_skips(self) -> None:
        from unittest.mock import patch

        from dapr_ledger.models import HeadAttestationData, HeadAttestationEvent, StreamHead

        # 1. worm_state 294-296: cursor recovered at v1, then v1 vanishes on re-read -> empty
        st = _CountingCpStorage()
        cp1 = _make_cp(1)
        cp2 = _make_cp(2, prev_cp_hash=cp1.checkpoint_hash)
        await st.put_checkpoint_if_absent(cp1)
        cur1 = _active_cursor(cp1)
        await st.put_cursor(cur1.model_copy(update={"last_version": 99}), None)
        orig_gc = InMemoryCheckpointStorage.get_checkpoint
        re_read_calls = 0

        async def _vanish_after_recover(
            app: str, lid: str, sk: str, v: int
        ) -> CheckpointRecord | None:
            nonlocal re_read_calls
            if v == 1:
                re_read_calls += 1
                if re_read_calls >= 2:
                    return None
            return await orig_gc(st, app, lid, sk, v)

        gc_calls = 0

        async def _conflict_get_cursor(
            app: str, lid: str, sk: str
        ) -> tuple[StreamCursor | None, str | None]:
            nonlocal gc_calls
            gc_calls += 1
            if gc_calls == 1:
                return cur1.model_copy(update={"last_version": 99}), "e0"
            return cur1.model_copy(update={"last_version": 2}), "e1"

        st.put_cursor_errors = [PreconditionFailedError("race")]
        st.on_get_checkpoint = _vanish_after_recover
        with (
            patch.object(st, "get_cursor", _conflict_get_cursor),
            self.assertRaises(PreconditionFailedError),
        ):
            await WormStreamCoordinator(st).heal("app1", "orders", "s1")

        # 2. Healing fast-forward conflict where cursor disappears must retry via CAS error
        st2 = _CountingCpStorage()
        await st2.put_checkpoint_if_absent(cp1)
        await st2.put_checkpoint_if_absent(cp2)
        await st2.put_cursor(cur1, None)
        st2.put_cursor_errors = [PreconditionFailedError("race")]
        with (
            patch(
                "dapr_ledger.worm_state._advance_cursor_to_checkpoint",
                return_value=(None, None, False),
            ),
            self.assertRaises(PreconditionFailedError),
        ):
            await WormStreamCoordinator(st2).heal("app1", "orders", "s1")

        # 3. CheckpointReceiver attestation defensive skips (vanished checkpoints / bad timestamp)
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            cp_s = _CountingCpStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp_s, key_resolver=resolver, policy=policy)
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            led = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            e1 = await led.append({"v": 1}, actor="a", notes="n1", stream_key="s1")
            e2 = await led.append({"v": 2}, actor="a", notes="n2", stream_key="s1")
            await led.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )
            saved_cp1 = await cp_s.get_checkpoint("app1", "orders", "s1", 1)
            saved_cp2 = await cp_s.get_checkpoint("app1", "orders", "s1", 2)
            assert saved_cp1 is not None and saved_cp2 is not None
            _, etag = await cp_s.get_cursor("app1", "orders", "s1")
            cur_v2 = _active_cursor(saved_cp2)
            await cp_s.put_cursor(cur_v2.model_copy(update={"start_version": 2}), etag)

            def _att(heads: list[StreamHead]) -> HeadAttestationEvent:
                data = HeadAttestationData(
                    app_id="app1",
                    ledger_id="orders",
                    ledger_module_version="0.3.0",
                    attested_at="2026-12-21T12:00:00Z",
                    heads=heads,
                )
                return HeadAttestationEvent(
                    event_id="att-1",
                    attestation=data,
                    attestation_hash="h",
                    key_id=signer.key_id,
                    algorithm="ES256",
                    signature="sig",
                )

            from datetime import UTC, datetime

            att_dt = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)

            async def _none_cp(*_a: Any) -> CheckpointRecord | None:
                return None

            cp_s.on_get_checkpoint = _none_cp

            # head.version < cursor.start_version with missing first_cp -> skipped
            st_sv2 = ActiveStream(
                cursor=cur_v2.model_copy(update={"start_version": 2}),
                tip=saved_cp2,
            )
            with patch.object(rx._worm, "heal", return_value=st_sv2):
                self.assertEqual(
                    await rx._attestations.check_head(
                        {},
                        _att([StreamHead(stream_key="s1", version=1, entry_hash=e1.entry_hash)]),
                        StreamHead(stream_key="s1", version=1, entry_hash=e1.entry_hash),
                        attested_at=att_dt,
                    ),
                    "skipped",
                )

            # head.version == cursor.last_version with vanished cp -> skipped
            st_v2 = ActiveStream(cursor=cur_v2, tip=saved_cp2)
            with patch.object(rx._worm, "heal", return_value=st_v2):
                self.assertEqual(
                    await rx._attestations.check_head(
                        {},
                        _att([StreamHead(stream_key="s1", version=2, entry_hash=e2.entry_hash)]),
                        StreamHead(stream_key="s1", version=2, entry_hash=e2.entry_hash),
                        attested_at=att_dt,
                    ),
                    "skipped",
                )

            # head.version < cursor.last_version with vanished next_cp -> skipped
            orig_get_rx = InMemoryCheckpointStorage.get_checkpoint

            async def _only_v1(app: str, lid: str, sk: str, v: int) -> CheckpointRecord | None:
                return await orig_get_rx(cp_s, app, lid, sk, v) if v == 1 else None

            cp_s.on_get_checkpoint = _only_v1
            with patch.object(rx._worm, "heal", return_value=st_v2):
                self.assertEqual(
                    await rx._attestations.check_head(
                        {},
                        _att([StreamHead(stream_key="s1", version=1, entry_hash=e1.entry_hash)]),
                        StreamHead(stream_key="s1", version=1, entry_hash=e1.entry_hash),
                        attested_at=att_dt,
                    ),
                    "skipped",
                )

            # evaluate_rollback_skew invalid timestamp -> skipped
            cp_s.on_get_checkpoint = None
            self.assertEqual(
                evaluate_rollback_skew(
                    "not-a-date", attested_at=att_dt, clock_skew=timedelta(seconds=60)
                ),
                "skipped",
            )

            # _record_violation with halt=False records non-halting SecurityIncident
            non_halt = await rx._attestations._record_violation(
                reason="fork_detected:test",
                raw_event={"a": 1},
                event=_att([]),
                entry=e1,
                halt=False,
            )
            self.assertFalse(non_halt.halted)

            # emit_counter returns cleanly when no OTel meter is resolved
            with patch("dapr_ledger.incidents.resolve_otel_meter", return_value=None):
                rx._incidents.emit_counter("dapr_ledger.test_counter")

            # _clean_header_value trims whitespace-only header values to None
            from dapr_ledger.receiver_client import _clean_header_value

            self.assertIsNone(_clean_header_value("   ", "roles"))

            # check_missing_stream halted / missing first_cp -> skipped
            with patch.object(
                rx._worm,
                "heal",
                return_value=HaltedStream(
                    cursor=cur_v2.model_copy(update={"status": "halted"}),
                    halt_incident=_make_halt(),
                ),
            ):
                self.assertEqual(
                    await rx._attestations.check_missing_stream(
                        {}, _att([]), "s1", attested_at=att_dt
                    ),
                    "skipped",
                )
            cp_s.on_get_checkpoint = _none_cp
            with patch.object(rx._worm, "heal", return_value=st_v2):
                self.assertEqual(
                    await rx._attestations.check_missing_stream(
                        {}, _att([]), "s1", attested_at=att_dt
                    ),
                    "skipped",
                )

    async def test_incident_tracker_gap_bounds_and_ttl(self) -> None:
        import math

        from dapr_ledger.incidents import (
            DEFAULT_GAP_STATE_TTL_SECONDS,
            DEFAULT_MAX_GAP_STATES,
            GapState,
        )

        # GapState preserves positional default and respects explicit last_seen
        gs_default = GapState(1, 5.0)
        self.assertEqual(gs_default.last_seen, 5.0)
        gs_explicit = GapState(expected_version=2, first_seen=1.0, last_seen=9.0)
        self.assertEqual(gs_explicit.last_seen, 9.0)

        storage = _CountingCpStorage()
        for bad_max in (0, -1, True):
            with self.assertRaisesRegex(ValueError, "max_gap_states"):
                IncidentTracker(storage, max_gap_states=bad_max)  # type: ignore[arg-type]
        for bad_ttl in (0.0, -5.0, math.nan, math.inf, True):
            with self.assertRaisesRegex(ValueError, "gap_state_ttl_seconds"):
                IncidentTracker(storage, gap_state_ttl_seconds=bad_ttl)  # type: ignore[arg-type]

        now_box = [100.0]

        def clock() -> float:
            return now_box[0]

        tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=60.0,
            max_gap_states=2,
            gap_state_ttl_seconds=30.0,
            clock=clock,
        )
        self.assertEqual(tracker.max_gap_states, 2)
        self.assertEqual(tracker.gap_state_ttl_seconds, 30.0)
        self.assertEqual(tracker.prune_stale_gaps(), 0)
        # record_checkpoint_written with empty gaps skips pruning cleanly
        tracker.record_checkpoint_written(accepted_at="2026-01-01T00:00:00Z")

        s1, s2, s3 = ("a", "l", "s1"), ("a", "l", "s2"), ("a", "l", "s3")
        await tracker.check_gap_timeout(
            stream_id=s1, expected_version=1, reason="gap", raw_event={}
        )
        now_box[0] = 105.0
        await tracker.check_gap_timeout(
            stream_id=s2, expected_version=1, reason="gap", raw_event={}
        )
        # Retry on s1 refreshes last_seen and promotes s1 ahead of s2
        now_box[0] = 110.0
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=s1, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertEqual(tracker.pending_gaps[s1].first_seen, 100.0)
        self.assertEqual(tracker.pending_gaps[s1].last_seen, 110.0)

        # Adding s3 evicts LRU s2 while preserving active s1
        now_box[0] = 115.0
        await tracker.check_gap_timeout(
            stream_id=s3, expected_version=1, reason="gap", raw_event={}
        )
        self.assertEqual(list(tracker.pending_gaps.keys()), [s1, s3])

        # Active retries keep s1 alive past TTL until gap_timeout_seconds triggers incident
        now_box[0] = 135.0
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=s1, expected_version=1, reason="gap", raw_event={}
            )
        )
        # At t=160.0, unreported s3 is preserved; active s1 (135.0) times out (160-100 >= 60)
        now_box[0] = 160.0
        inc = await tracker.check_gap_timeout(
            stream_id=s1, expected_version=1, reason="gap", raw_event={}
        )
        self.assertIsNotNone(inc)
        self.assertEqual(list(tracker.pending_gaps.keys()), [s3, s1])
        self.assertEqual(list(tracker._ttl_candidates.keys()), [s1])

        # Expected version change resets state via put() and drops s1 from TTL candidates
        now_box[0] = 170.0
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=s1, expected_version=2, reason="gap", raw_event={}
            )
        )
        self.assertEqual(tracker.pending_gaps[s1].expected_version, 2)
        self.assertEqual(tracker.pending_gaps[s1].first_seen, 170.0)
        self.assertEqual(tracker._ttl_candidates, {})

        # With gap_timeout_seconds=None and finite TTL, all gap entries are TTL candidates
        ttl_only = IncidentTracker(
            storage,
            gap_timeout_seconds=None,
            max_gap_states=3,
            gap_state_ttl_seconds=20.0,
            clock=clock,
        )
        now_box[0] = 180.0
        await ttl_only.check_gap_timeout(
            stream_id=s1, expected_version=1, reason="gap", raw_event={}
        )
        now_box[0] = 190.0
        await ttl_only.check_gap_timeout(
            stream_id=s2, expected_version=1, reason="gap", raw_event={}
        )
        self.assertEqual(list(ttl_only._ttl_candidates.keys()), [s1, s2])
        self.assertEqual(ttl_only.prune_stale_gaps(), 0)
        # Explicit prune_stale_gaps() stops at first non-stale entry and evicts stale ones
        now_box[0] = 205.0
        self.assertEqual(ttl_only.prune_stale_gaps(), 1)
        self.assertEqual(list(ttl_only.pending_gaps.keys()), [s2])
        self.assertEqual(list(ttl_only._ttl_candidates.keys()), [s2])

        # record_checkpoint_written reclaims stale TTL candidates automatically
        now_box[0] = 215.0
        ttl_only.record_checkpoint_written(accepted_at="2026-01-01T00:01:00Z")
        self.assertEqual(ttl_only.pending_gaps, {})
        self.assertEqual(ttl_only._ttl_candidates, {})

        # Disabled TTL never expires by age, yet still enforces max_gap_states
        no_ttl = IncidentTracker(
            storage,
            gap_timeout_seconds=10.0,
            max_gap_states=1,
            gap_state_ttl_seconds=None,
            clock=clock,
        )
        await no_ttl.check_gap_timeout(stream_id=s1, expected_version=1, reason="gap", raw_event={})
        now_box[0] = 10_000.0
        self.assertEqual(no_ttl.prune_stale_gaps(), 0)
        no_ttl.record_checkpoint_written(accepted_at="2026-01-01T00:02:00Z")
        self.assertIn(s1, no_ttl.pending_gaps)
        self.assertIsNotNone(
            await no_ttl.check_gap_timeout(
                stream_id=s1, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertEqual(no_ttl._ttl_candidates, {})
        await no_ttl.check_gap_timeout(stream_id=s2, expected_version=1, reason="gap", raw_event={})
        self.assertEqual(list(no_ttl.pending_gaps.keys()), [s2])

        # CheckpointReceiver forwards defaults and explicit bounds
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            policy = AllowlistPolicy(AllowlistConfig(allow_all_local=True))
            rcv_default = CheckpointReceiver(storage=storage, key_resolver=resolver, policy=policy)
            self.assertEqual(rcv_default._incidents.max_gap_states, DEFAULT_MAX_GAP_STATES)
            self.assertEqual(
                rcv_default._incidents.gap_state_ttl_seconds, DEFAULT_GAP_STATE_TTL_SECONDS
            )
            rcv_custom = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
                max_gap_states=5,
                gap_state_ttl_seconds=None,
            )
            self.assertEqual(rcv_custom._incidents.max_gap_states, 5)
            self.assertIsNone(rcv_custom._incidents.gap_state_ttl_seconds)

    async def test_incident_tracker_preserves_overdue_unreported_gaps(self) -> None:
        storage = _CountingCpStorage()
        now_box = [0.0]

        # CodeRabbit #5 repro: with timeout=60s and ttl=30s, pruning at t=30s right before
        # s1's retry must preserve s1 so it still emits version_gap_timeout at t=60s.
        tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=60.0,
            gap_state_ttl_seconds=30.0,
            max_gap_states=2,
            clock=lambda: now_box[0],
        )
        sid = ("app", "ledger", "s1")
        other = ("app", "ledger", "other")
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=sid, expected_version=1, reason="version_gap_timeout", raw_event={}
            )
        )
        now_box[0] = 30.0
        tracker.record_checkpoint_written(accepted_at="2026-01-01T00:00:30Z")
        self.assertEqual(tracker.prune_stale_gaps(), 0)
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=other, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertIn(sid, tracker.pending_gaps)
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=sid, expected_version=1, reason="version_gap_timeout", raw_event={}
            )
        )
        now_box[0] = 60.0
        inc = await tracker.check_gap_timeout(
            stream_id=sid, expected_version=1, reason="version_gap_timeout", raw_event={}
        )
        self.assertIsNotNone(inc)
        assert inc is not None
        self.assertEqual(inc.reason, "version_gap_timeout")
        # Once reported, a retry on the same stale stream excludes itself from pruning
        self.assertEqual(list(tracker._ttl_candidates.keys()), [sid])
        now_box[0] = 95.0
        self.assertIsNone(
            await tracker.check_gap_timeout(
                stream_id=sid, expected_version=1, reason="version_gap_timeout", raw_event={}
            )
        )
        self.assertIn(sid, tracker.pending_gaps)
        # Idle reported entry is reclaimed once pruned after TTL
        now_box[0] = 130.0
        self.assertEqual(tracker.prune_stale_gaps(), 1)
        self.assertNotIn(sid, tracker.pending_gaps)
        self.assertEqual(tracker._ttl_candidates, {})

        # Finding #4 O(1) invariant: retained overdue unreported gaps stay out of _ttl_candidates
        many_tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=60.0,
            gap_state_ttl_seconds=3600.0,
            max_gap_states=10,
            clock=lambda: now_box[0],
        )
        now_box[0] = 100.0
        for i in range(10):
            await many_tracker.check_gap_timeout(
                stream_id=("app", "ledger", f"overdue-{i}"),
                expected_version=1,
                reason="gap",
                raw_event={},
            )
        now_box[0] = 4000.0
        self.assertEqual(many_tracker._ttl_candidates, {})
        many_tracker.record_checkpoint_written(accepted_at="2026-01-01T01:00:00Z")
        self.assertEqual(many_tracker.prune_stale_gaps(), 0)
        self.assertEqual(len(many_tracker.pending_gaps), 10)
        # Capacity limit still evicts oldest overdue entry
        overflow = ("app", "ledger", "overflow")
        await many_tracker.check_gap_timeout(
            stream_id=overflow, expected_version=1, reason="gap", raw_event={}
        )
        self.assertNotIn(("app", "ledger", "overdue-0"), many_tracker.pending_gaps)
        self.assertIn(overflow, many_tracker.pending_gaps)

        # Capacity eviction of a reported gap removes it from _ttl_candidates
        cap_tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=10.0,
            gap_state_ttl_seconds=3600.0,
            max_gap_states=1,
            clock=lambda: now_box[0],
        )
        now_box[0] = 10.0
        await cap_tracker.check_gap_timeout(
            stream_id=sid, expected_version=1, reason="gap", raw_event={}
        )
        now_box[0] = 25.0
        self.assertIsNotNone(
            await cap_tracker.check_gap_timeout(
                stream_id=sid, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertEqual(list(cap_tracker._ttl_candidates.keys()), [sid])
        s2 = ("app", "ledger", "s2")
        await cap_tracker.check_gap_timeout(
            stream_id=s2, expected_version=1, reason="gap", raw_event={}
        )
        self.assertEqual(list(cap_tracker.pending_gaps.keys()), [s2])
        self.assertEqual(cap_tracker._ttl_candidates, {})

        # Concurrent clear_gap() during await record_incident() does not re-add to _ttl_candidates
        orig_record = cap_tracker.record_incident

        async def clearing_record_incident(**kwargs: Any) -> Any:
            result = await orig_record(**kwargs)
            cap_tracker.clear_gap(s2)
            return result

        cap_tracker.record_incident = clearing_record_incident  # type: ignore[method-assign]
        now_box[0] = 40.0
        self.assertIsNotNone(
            await cap_tracker.check_gap_timeout(
                stream_id=s2, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertNotIn(s2, cap_tracker.pending_gaps)
        self.assertEqual(cap_tracker._ttl_candidates, {})

        # Expected-version reset on a reported gap removes it from _ttl_candidates
        reset_tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=10.0,
            gap_state_ttl_seconds=3600.0,
            max_gap_states=2,
            clock=lambda: now_box[0],
        )
        now_box[0] = 50.0
        await reset_tracker.check_gap_timeout(
            stream_id=sid, expected_version=1, reason="gap", raw_event={}
        )
        now_box[0] = 65.0
        self.assertIsNotNone(
            await reset_tracker.check_gap_timeout(
                stream_id=sid, expected_version=1, reason="gap", raw_event={}
            )
        )
        self.assertEqual(list(reset_tracker._ttl_candidates.keys()), [sid])
        now_box[0] = 70.0
        self.assertIsNone(
            await reset_tracker.check_gap_timeout(
                stream_id=sid, expected_version=2, reason="gap", raw_event={}
            )
        )
        self.assertEqual(reset_tracker._ttl_candidates, {})

        # gap_timeout_seconds=None with finite TTL tracks and prunes via _ttl_candidates
        no_timeout = IncidentTracker(
            storage,
            gap_timeout_seconds=None,
            gap_state_ttl_seconds=30.0,
            max_gap_states=2,
            clock=lambda: now_box[0],
        )
        now_box[0] = 100.0
        await no_timeout.check_gap_timeout(
            stream_id=sid, expected_version=1, reason="gap", raw_event={}
        )
        self.assertEqual(list(no_timeout._ttl_candidates.keys()), [sid])
        now_box[0] = 135.0
        self.assertEqual(no_timeout.prune_stale_gaps(), 1)
        self.assertEqual(no_timeout.pending_gaps, {})
        self.assertEqual(no_timeout._ttl_candidates, {})

    async def test_concurrent_incident_writes_preserve_ttl_candidate_order(self) -> None:
        import asyncio

        storage = _CountingCpStorage()
        now_box = [0.0]
        tracker = IncidentTracker(
            storage,
            gap_timeout_seconds=60.0,
            gap_state_ttl_seconds=30.0,
            max_gap_states=4,
            clock=lambda: now_box[0],
        )
        s_a = ("app", "ledger", "s_a")
        s_b = ("app", "ledger", "s_b")

        await tracker.check_gap_timeout(
            stream_id=s_a, expected_version=1, reason="gap", raw_event={}
        )
        await tracker.check_gap_timeout(
            stream_id=s_b, expected_version=1, reason="gap", raw_event={}
        )
        self.assertEqual(tracker._ttl_candidates, {})

        a_started = asyncio.Event()
        release_a = asyncio.Event()
        orig_put_incident = storage.put_incident

        async def gated_put_incident(incident: SecurityIncident) -> None:
            if incident.stream_key == "s_a":
                a_started.set()
                await release_a.wait()
            await orig_put_incident(incident)

        storage.put_incident = gated_put_incident  # type: ignore[method-assign]

        now_box[0] = 60.0
        task_a = asyncio.create_task(
            tracker.check_gap_timeout(stream_id=s_a, expected_version=1, reason="gap", raw_event={})
        )
        await a_started.wait()

        now_box[0] = 70.0
        inc_b = await tracker.check_gap_timeout(
            stream_id=s_b, expected_version=1, reason="gap", raw_event={}
        )
        self.assertIsNotNone(inc_b)
        self.assertEqual(tracker.pending_gaps[s_b].last_seen, 70.0)
        self.assertEqual(list(tracker._ttl_candidates.keys()), [s_b])

        now_box[0] = 75.0
        release_a.set()
        inc_a = await task_a
        self.assertIsNotNone(inc_a)
        self.assertEqual(tracker.pending_gaps[s_a].last_seen, 75.0)
        self.assertEqual(list(tracker._ttl_candidates.keys()), [s_b, s_a])
        self.assertEqual(list(tracker.pending_gaps.keys()), [s_b, s_a])

        now_box[0] = 100.0
        self.assertEqual(tracker.prune_stale_gaps(), 1)
        self.assertNotIn(s_b, tracker.pending_gaps)
        self.assertIn(s_a, tracker.pending_gaps)

        now_box[0] = 105.0
        self.assertEqual(tracker.prune_stale_gaps(), 1)
        self.assertEqual(tracker.pending_gaps, {})
        self.assertEqual(tracker._ttl_candidates, {})
