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
    _advance_cursor_to_checkpoint,
    _scan_worm_tip,
    heal_worm_stream,
    persist_halted_cursor,
    resolve_authoritative_cursors,
    resolve_worm_stream,
    synthesize_cursor,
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
    async def test_synthesize_cursor_and_scan_worm_tip_logarithmic(self) -> None:
        self.assertIsNone(synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="s1"))
        cp1 = _make_cp(1)
        active = synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="s1", tip=cp1)
        assert active is not None
        self.assertEqual((active.status, active.last_version), ("active", 1))

        halt = _make_halt()
        halted_empty = synthesize_cursor(
            app_id="app1", ledger_id="orders", stream_key="s1", halt=halt
        )
        assert halted_empty is not None
        self.assertEqual((halted_empty.status, halted_empty.last_version), ("halted", 0))

        halted_over = synthesize_cursor(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            halt=halt,
            existing=active,
            updated_at="2026-12-21T01:00:00Z",
        )
        assert halted_over is not None
        self.assertEqual(
            (halted_over.status, halted_over.last_version, halted_over.updated_at),
            ("halted", 1, "2026-12-21T01:00:00Z"),
        )
        self.assertIs(
            synthesize_cursor(
                app_id="app1", ledger_id="orders", stream_key="s1", halt=halt, existing=halted_over
            ),
            halted_over,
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
                await heal_worm_stream(storage, "app1", "orders", "s1", probe_versions=(1,))
            self.assertEqual(await storage.list_cursors(), [])

    async def test_resolve_readonly_vs_heal_and_error_paths(self) -> None:
        storage = _CountingCpStorage()
        cp1 = _make_cp(1)
        cp2 = _make_cp(2, prev_cp_hash=cp1.checkpoint_hash)
        cp3 = _make_cp(3, prev_cp_hash=cp2.checkpoint_hash)
        for cp in (cp1, cp2, cp3):
            await storage.put_checkpoint_if_absent(cp)

        # Missing mutable cursor with no probes -> empty (no list_blobs/latest probe)
        empty = await resolve_worm_stream(storage, "app1", "orders", "missing", fast_forward=True)
        self.assertEqual(empty.status, "empty")
        self.assertEqual(storage.put_cursor_calls, 0)

        # Lagging active cursor -> read-only fast-forward never writes cursor
        lag = synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="s1", tip=cp1)
        assert lag is not None
        await storage.put_cursor(lag, None)
        storage.put_cursor_calls = 0
        ro_state = await resolve_worm_stream(storage, "app1", "orders", "s1", fast_forward=True)
        self.assertEqual(ro_state.status, "active")
        assert ro_state.cursor is not None
        self.assertEqual(ro_state.cursor.last_version, 3)
        self.assertEqual(storage.put_cursor_calls, 0)
        raw_cur, _ = await storage.get_cursor("app1", "orders", "s1")
        assert raw_cur is not None
        self.assertEqual(raw_cur.last_version, 1)

        # Healing fast-forward advances mutable cursor and sets cursor_advanced=True
        healed = await heal_worm_stream(storage, "app1", "orders", "s1", fast_forward=True)
        self.assertEqual(healed.status, "active")
        self.assertTrue(healed.cursor_advanced)
        assert healed.cursor is not None
        self.assertEqual(healed.cursor.last_version, 3)
        raw_cur, _ = await storage.get_cursor("app1", "orders", "s1")
        assert raw_cur is not None
        self.assertEqual(raw_cur.last_version, 3)

        # Halt Marker precedence (read-only overlays without writing)
        halt = _make_halt()
        await storage.put_incident(halt)
        storage.put_cursor_calls = 0
        ro_halted = await resolve_worm_stream(storage, "app1", "orders", "s1")
        self.assertEqual((ro_halted.status, ro_halted.healed_halt), ("halted", True))
        self.assertEqual(storage.put_cursor_calls, 0)
        assert ro_halted.cursor is not None
        self.assertEqual(ro_halted.cursor.status, "halted")

        # Healing persists the halted cursor
        healed_halted = await heal_worm_stream(storage, "app1", "orders", "s1")
        self.assertEqual((healed_halted.status, healed_halted.healed_halt), ("halted", True))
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
        unspoofed = await resolve_worm_stream(spoof_storage, "app1", "orders", "s1")
        self.assertEqual(unspoofed.status, "active")
        self.assertEqual(spoof_storage.put_cursor_calls, 0)

        # Corrupted active cursor referencing missing version recovers to WORM tip
        bad_cur = lag.model_copy(update={"last_version": 99, "last_entry_hash": "deadbeef"})
        _, spoof_etag = await spoof_storage.get_cursor("app1", "orders", "s1")
        await spoof_storage.put_cursor(bad_cur, spoof_etag)
        recovered = await resolve_worm_stream(spoof_storage, "app1", "orders", "s1")
        self.assertEqual(recovered.status, "active")
        assert recovered.cursor is not None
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
            await heal_worm_stream(vanish_storage, "app1", "orders", "s1", fast_forward=True)

        # persist_halted_cursor retries and raises on exhaustion
        retry_storage = _CountingCpStorage()
        retry_storage.put_cursor_errors = [
            PreconditionFailedError("1"),
            PreconditionFailedError("2"),
        ]
        with self.assertRaises(PreconditionFailedError):
            await persist_halted_cursor(
                retry_storage,
                "app1",
                "orders",
                "s-retry",
                start_version=1,
                reason="r",
                halted_at="2026-12-21T00:00:00Z",
                max_retries=2,
            )

    async def test_resolve_authoritative_cursors_skips_active_probes(self) -> None:
        storage = _CountingCpStorage()
        cp1 = _make_cp(1, stream_key="active1")
        cp_s = _make_cp(1, stream_key="spoof1")
        await storage.put_checkpoint_if_absent(cp1)
        await storage.put_checkpoint_if_absent(cp_s)
        c_act = synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="active1", tip=cp1)
        c_spoof = synthesize_cursor(
            app_id="app1", ledger_id="orders", stream_key="spoof1", tip=cp_s
        )
        assert c_act is not None and c_spoof is not None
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
        resolved = await resolve_authoritative_cursors(storage)
        by_sk = {c.stream_key: c for c in resolved}
        self.assertEqual(by_sk["active1"].status, "active")
        self.assertEqual(by_sk["spoof1"].status, "active")
        self.assertEqual(by_sk["halt-only"].status, "halted")
        # Only spoof1 was probed; active1 had zero checkpoint probes
        self.assertLessEqual(storage.get_cp_calls, 2)

    async def test_resolve_authoritative_cursors_filters_before_probing(self) -> None:
        storage = _CountingCpStorage()
        cp_a = _make_cp(1, app_id="app1", ledger_id="orders", stream_key="s-orders")
        cp_b = _make_cp(1, app_id="app1", ledger_id="billing", stream_key="s-billing")
        cp_c = _make_cp(1, app_id="app2", ledger_id="orders", stream_key="s-other-app")
        for cp in (cp_a, cp_b, cp_c):
            await storage.put_checkpoint_if_absent(cp)
            cur = synthesize_cursor(
                app_id=cp.entry.app_id,
                ledger_id=cp.entry.ledger_id,
                stream_key=cp.entry.stream_key,
                tip=cp,
            )
            assert cur is not None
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

        # Filtering by app_id + ledger_id only returns and probes that slice
        storage.get_cp_calls = 0
        scoped = await resolve_authoritative_cursors(storage, app_id="app1", ledger_id="orders")
        self.assertEqual([c.stream_key for c in scoped], ["h-orders", "s-orders"])
        self.assertEqual(storage.get_cp_calls, 2)

        # Filtering by app_id alone excludes app2 completely
        storage.get_cp_calls = 0
        by_app = await resolve_authoritative_cursors(storage, app_id="app1")
        self.assertEqual(
            [c.stream_key for c in by_app], ["h-billing", "s-billing", "h-orders", "s-orders"]
        )
        self.assertEqual(storage.get_cp_calls, 4)

        # Filtering by ledger_id alone excludes billing completely
        storage.get_cp_calls = 0
        by_ledger = await resolve_authoritative_cursors(storage, ledger_id="orders")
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
            stale = synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="s1", tip=cp1)
            assert stale is not None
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
        cur1 = synthesize_cursor(app_id="app1", ledger_id="orders", stream_key="s1", tip=cp1)
        assert cur1 is not None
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
            await heal_worm_stream(st, "app1", "orders", "s1")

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
            await heal_worm_stream(st2, "app1", "orders", "s1", fast_forward=True)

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
            cur_v2 = synthesize_cursor(
                app_id="app1", ledger_id="orders", stream_key="s1", tip=saved_cp2
            )
            assert cur_v2 is not None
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

            from dapr_ledger.worm_state import WormStreamState

            att_dt = datetime(2026, 12, 21, 12, 0, 0, tzinfo=UTC)

            async def _none_cp(*_a: Any) -> CheckpointRecord | None:
                return None

            cp_s.on_get_checkpoint = _none_cp

            # head.version < cursor.start_version with missing first_cp -> skipped
            st_sv2 = WormStreamState(
                "active",
                cursor=cur_v2.model_copy(update={"start_version": 2}),
                tip=saved_cp2,
            )
            with patch("dapr_ledger.incidents.heal_worm_stream", return_value=st_sv2):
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
            st_v2 = WormStreamState("active", cursor=cur_v2, tip=saved_cp2)
            with patch("dapr_ledger.incidents.heal_worm_stream", return_value=st_v2):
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
            with patch("dapr_ledger.incidents.heal_worm_stream", return_value=st_v2):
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

            # check_missing_stream halted / missing first_cp -> skipped
            with patch(
                "dapr_ledger.incidents.heal_worm_stream",
                return_value=WormStreamState("halted"),
            ):
                self.assertEqual(
                    await rx._attestations.check_missing_stream(
                        {}, _att([]), "s1", attested_at=att_dt
                    ),
                    "skipped",
                )
            cp_s.on_get_checkpoint = _none_cp
            with patch("dapr_ledger.incidents.heal_worm_stream", return_value=st_v2):
                self.assertEqual(
                    await rx._attestations.check_missing_stream(
                        {}, _att([]), "s1", attested_at=att_dt
                    ),
                    "skipped",
                )
