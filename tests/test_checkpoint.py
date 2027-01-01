from __future__ import annotations

import asyncio
import base64
import hashlib
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistDecision,
    AllowlistDenialReason,
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger._internal import (  # noqa: E402
    _cap_str,
    parse_reload_interval,
    parse_utc_timestamp,
)
from dapr_ledger.attestation import MAX_INFLIGHT_ATTESTATION_CHUNKS  # noqa: E402
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.incidents import resolve_otel_meter  # noqa: E402
from dapr_ledger.jcs import canonicalize  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
    StreamHead,
)
from dapr_ledger.storage import (  # noqa: E402
    checkpoint_blob_name,
    cursor_blob_name,
    decode_incident_cursor,
    encode_incident_cursor,
    encode_storage_segment,
    halt_blob_name,
    halt_stream_id,
    policy_blob_name,
    select_latest_checkpoint_blob,
    stream_blob_prefix,
    validate_incident_limit,
    validate_incident_query,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _FaultyCheckpointStorage(InMemoryCheckpointStorage):
    """Test-only CheckpointStorage subclass for simulating outages and ETag conflicts."""

    def __init__(self) -> None:
        super().__init__()
        self.put_cursor_errors: list[Exception] = []
        self.put_incident_errors: list[Exception] = []

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        if self.put_cursor_errors and cursor.last_version:
            raise self.put_cursor_errors.pop(0)
        await super().put_cursor(cursor, etag)

    async def put_incident(self, incident: SecurityIncident) -> None:
        if self.put_incident_errors:
            raise self.put_incident_errors.pop(0)
        await super().put_incident(incident)


class TestCheckpointReceiver(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_producer_to_receiver_end_to_end_and_cloudevent_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "producer.pub.pem"
            signer = LocalSigner(Path(tmp) / "producer.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            ledger = runtime.get_ledger("app_config_ledger", stream_key="stream_key")

            await ledger.append({"rps": 100.0}, actor="alice", notes="v1", stream_key="rate-limits")
            await ledger.append({"rps": 250.0}, actor="bob", notes="v2", stream_key="rate-limits")
            await ledger.flush()

            storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        allow_all_local=True,
                        expected_start_versions={"config-ledger/app_config_ledger/*": 1},
                    )
                ),
            )

            # Out-of-order concurrent delivery serialized by per-stream lock + pinned start
            res_v2, res_v1 = await asyncio.gather(
                receiver.handle_event({"data": pub.events[1].model_dump(mode="json")}),
                receiver.handle_event({"data": pub.events[0].model_dump(mode="json")}),
            )
            self.assertEqual(res_v1.action, "SUCCESS")
            self.assertEqual(res_v2.action, "RETRY")

            # Retry v2 after v1 succeeded
            res_v2_ok = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
            self.assertEqual(res_v2_ok.action, "SUCCESS")

            # Idempotent duplicate
            dup = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
            self.assertEqual(dup.action, "SUCCESS")
            self.assertEqual(dup.detail, "duplicate_accepted")

            cp1 = await receiver.get_checkpoint(
                "config-ledger", "app_config_ledger", "rate-limits", 1
            )
            cp2 = await receiver.get_checkpoint(
                "config-ledger", "app_config_ledger", "rate-limits", 2
            )
            assert cp1 and cp2
            self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)

    async def test_unsigned_tamper_never_halts_and_key_rotation_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=Path(tmp) / "k2.pub.pem")
            pub = InMemoryEventPublisher()
            storage = InMemoryLedgerStorage()

            rt1 = LedgerRuntime.create(
                app_id="orders", storage=storage, signer=s1, publisher=pub, background_worker=False
            )
            await rt1.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"total": 10}, actor="svc", notes="created", stream_key="ord-1"
            )
            await rt1.flush()
            # Rotate key on producer (pass key_resolver so pre-rotation head verifies)
            resolver = LocalPemKeyResolver(
                keys_by_id={
                    s1.key_id: Path(tmp) / "k1.pub.pem",
                    s2.key_id: Path(tmp) / "k2.pub.pem",
                }
            )
            rt2 = LedgerRuntime.create(
                app_id="orders",
                storage=storage,
                signer=s2,
                publisher=pub,
                key_resolver=resolver,
                background_worker=False,
            )
            await rt2.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"total": 20}, actor="svc", notes="updated", stream_key="ord-1"
            )
            await rt2.flush()

            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=resolver,
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={
                            "orders": AppAllowlistEntry(
                                ledgers=["orders_ledger"],
                                key_ids=[s1.key_id, s2.key_id],
                            )
                        }
                    )
                ),
            )
            self.assertEqual(
                (await receiver.handle_event(pub.events[0].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            self.assertEqual(
                (await receiver.handle_event(pub.events[1].model_dump(mode="json"))).action,
                "SUCCESS",
            )

            # Tampered copy of event 1 -> DROP + incident, but an unsigned (invalid) event must
            # never halt a stream: anyone on the topic could otherwise freeze any stream.
            tampered = pub.events[0].model_dump(mode="json")
            tampered["entry"]["notes"] = "evil"
            res = await receiver.handle_event(tampered)
            self.assertEqual(res.action, "DROP")
            self.assertEqual(res.detail, "entry_hash_mismatch")
            cursor = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cursor
            self.assertEqual(cursor.status, "active")

    async def test_crash_recovery_between_blob_and_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders",
                storage=InMemoryLedgerStorage(),
                signer=s1,
                publisher=pub,
                background_worker=False,
            )
            await runtime.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": True}, actor="svc", notes="v1", stream_key="ord-1"
            )
            await runtime.flush()

            cp_storage = _FaultyCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp) / "k1.pub.pem"),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            ev = pub.events[0].model_dump(mode="json")
            cp_storage.put_cursor_errors.append(PreconditionFailedError("simulated crash"))
            self.assertEqual((await receiver.handle_event(ev)).action, "RETRY")

            recovered = await receiver.handle_event(ev)
            self.assertEqual(recovered.action, "SUCCESS")
            self.assertEqual(recovered.detail, "recovered_existing_checkpoint")

            cp = await receiver.get_checkpoint("orders", "orders_ledger", "ord-1", 1)
            assert cp
            with self.assertRaises(BlobAlreadyExistsError):
                await cp_storage.put_checkpoint_if_absent(cp)

    async def test_incident_outage_halt_retries_escaping_and_lock_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k1.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders",
                storage=InMemoryLedgerStorage(),
                signer=s1,
                publisher=pub,
                background_worker=False,
            )
            await runtime.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": True}, actor="svc", notes="v1", stream_key="ord-1"
            )
            await runtime.flush()
            ev = pub.events[0].model_dump(mode="json")

            cp_storage = _FaultyCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            self.assertEqual((await receiver.handle_event(ev)).action, "SUCCESS")
            # Stream locks pruned once idle
            self.assertEqual(len(receiver._stream_locks), 0)

            # Storage outage while persisting incident (schema or signature) -> RETRY
            cp_storage.put_incident_errors.append(StorageUnavailableError("state down"))
            self.assertEqual((await receiver.handle_event({"bad": "schema"})).action, "RETRY")

            bad = pub.events[0].model_dump(mode="json")
            bad["entry"]["notes"] = "evil"
            cp_storage.put_incident_errors.append(StorageUnavailableError("state down"))
            self.assertEqual((await receiver.handle_event(bad)).action, "RETRY")

            # Exhausted halt ETag conflicts on a validly signed fork -> RETRY
            # (never leave a forked stream active)
            fork_pub = InMemoryEventPublisher()
            fork_rt = LedgerRuntime.create(
                app_id="orders",
                storage=InMemoryLedgerStorage(),
                signer=s1,
                publisher=fork_pub,
                background_worker=False,
            )
            await fork_rt.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": False}, actor="svc", notes="forked v1", stream_key="ord-1"
            )
            await fork_rt.flush()
            fork = fork_pub.events[0].model_dump(mode="json")
            cp_storage.put_cursor_errors = [
                PreconditionFailedError("c1"),
                PreconditionFailedError("c2"),
                PreconditionFailedError("c3"),
            ]
            self.assertEqual((await receiver.handle_event(fork)).action, "RETRY")
            raw_before, _ = await cp_storage.get_cursor("orders", "orders_ledger", "ord-1")
            assert raw_before is not None
            self.assertEqual(raw_before.status, "active")
            cur_before = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cur_before is not None
            self.assertEqual(cur_before.status, "halted")

            # Transient halt conflict recovers via bounded CAS retry and halts stream
            cp_storage.put_cursor_errors = [PreconditionFailedError("c1")]
            res = await receiver.handle_event(fork)
            self.assertEqual((res.action, res.detail), ("DROP", "fork_detected:v1"))
            cur_after = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cur_after is not None
            self.assertEqual(cur_after.status, "halted")
            raw_after, _ = await cp_storage.get_cursor("orders", "orders_ledger", "ord-1")
            assert raw_after is not None
            self.assertEqual(raw_after.status, "halted")
            self.assertEqual(len(receiver._stream_locks), 0)

            # Blob naming preserves standard paths and escapes '/' segments safely
            self.assertEqual(
                checkpoint_blob_name("app", "ldg", "ord-1", 1),
                "app/ldg/ord-1/0000000001.json",
            )
            self.assertEqual(
                checkpoint_blob_name("app", "ldg", "a/b", 1),
                "app/ldg/a%2Fb/0000000001.json",
            )
            self.assertEqual(
                cursor_blob_name("app", "ldg", "a/b"),
                "cursors/app/ldg/a%2Fb.json",
            )

    async def test_list_cursors_filtering_and_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_pem = Path(tmp) / "priv.pem"
            pub_dir = Path(tmp) / "pub"
            pub_dir.mkdir()
            signer = LocalSigner(priv_pem, public_key_export_path=pub_dir / "k1.pub.pem")
            resolver = LocalPemKeyResolver(key_path=pub_dir)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app-a": AppAllowlistEntry(ledgers=["l1", "l2"], key_ids=[signer.key_id]),
                        "app-b": AppAllowlistEntry(ledgers=["l1"], key_ids=[signer.key_id]),
                    }
                )
            )
            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)

            for app_id, ledger_id, stream_key in (
                ("app-a", "l1", "s1"),
                ("app-a", "l1", "s2"),
                ("app-a", "l2", "s3"),
                ("app-b", "l1", "s4"),
            ):
                pub = InMemoryEventPublisher()
                ledger = Ledger(
                    app_id=app_id,
                    ledger_id=ledger_id,
                    stream_key="stream_key",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    publisher=pub,
                )
                await ledger.append({"ok": True}, actor="a", notes="v1", stream_key=stream_key)
                await ledger.flush()
                res = await receiver.handle_event(pub.events[0].model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")

            # Halt app-a/l1/s2 with a fork
            fork_pub = InMemoryEventPublisher()
            fork_ledger = Ledger(
                app_id="app-a",
                ledger_id="l1",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=fork_pub,
            )
            await fork_ledger.append({"ok": False}, actor="m", notes="fork", stream_key="s2")
            await fork_ledger.flush()
            self.assertEqual(
                (await receiver.handle_event(fork_pub.events[0].model_dump(mode="json"))).action,
                "DROP",
            )

            all_page = await receiver.list_cursors()
            self.assertEqual(all_page.total, 4)
            self.assertFalse(all_page.has_more)

            halted = await receiver.list_cursors(status="halted")
            self.assertEqual(halted.total, 1)
            self.assertEqual(halted.items[0].stream_key, "s2")

            active_a = await receiver.list_cursors(app_id="app-a", status="active")
            self.assertEqual([c.stream_key for c in active_a.items], ["s1", "s3"])

            l1_page1 = await receiver.list_cursors(ledger_id="l1", limit=2, offset=0)
            self.assertEqual(l1_page1.total, 3)
            self.assertTrue(l1_page1.has_more)
            self.assertEqual([c.stream_key for c in l1_page1.items], ["s1", "s2"])

            l1_page2 = await receiver.list_cursors(ledger_id="l1", limit=2, offset=2)
            self.assertFalse(l1_page2.has_more)
            self.assertEqual([c.stream_key for c in l1_page2.items], ["s4"])

            with self.assertRaises(ValueError):
                await receiver.list_cursors(app_id="../bad")
            with self.assertRaises(ValueError):
                await receiver.list_cursors(limit=0)
            with self.assertRaises(ValueError):
                await receiver.list_cursors(offset=-1)
            with self.assertRaises(ValueError):
                await receiver.list_cursors(status="bogus")  # type: ignore[arg-type]

    async def test_checkpoint_helpers_state_machine_and_attestation_edges(self) -> None:
        # parse_reload_interval, AllowlistPolicy, _cap_str, _parse_utc, _resolve_otel_meter
        self.assertIsNone(parse_reload_interval(None))
        self.assertIsNone(parse_reload_interval("  "))
        self.assertIsNone(parse_reload_interval("off"))
        with self.assertRaisesRegex(ValueError, "Reload interval"):
            parse_reload_interval("-1")
        with self.assertRaisesRegex(ValueError, "reload_interval_seconds"):
            AllowlistPolicy(AllowlistConfig(allow_all_local=True), reload_interval_seconds=-1.0)
        self.assertIsNone(_cap_str(None))
        with self.assertRaises(ValueError):
            parse_utc_timestamp("not-a-date")

        pol_no_src = AllowlistPolicy(
            AllowlistConfig(apps={"a": AppAllowlistEntry(ledgers=["l1"], key_ids=["k1"])})
        )
        self.assertFalse(pol_no_src.reload())
        self.assertEqual(
            pol_no_src.is_authorized("a", "other-l", "k1"),
            AllowlistDecision.deny(
                AllowlistDenialReason.UNAUTHORIZED_LEDGER_ID,
                "unauthorized_ledger_id:a/other-l",
            ),
        )
        env_json, _ = AllowlistPolicy._load_allowlist_source(
            allowlist_json=AllowlistConfig(allow_all_local=True).model_dump_json()
        )
        assert env_json is not None and env_json.allow_all_local

        with patch.dict(sys.modules, {"opentelemetry": object()}):
            self.assertIsNone(resolve_otel_meter(None))

        with tempfile.TemporaryDirectory() as tmp:
            priv_pem = Path(tmp) / "priv.pem"
            signer = LocalSigner(priv_pem)
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            cp_storage = _FaultyCheckpointStorage()

            with self.assertRaisesRegex(ValueError, "attestation_clock_skew_seconds"):
                CheckpointReceiver(
                    storage=cp_storage,
                    key_resolver=resolver,
                    policy=policy,
                    attestation_clock_skew_seconds=-1.0,
                )
            with self.assertRaisesRegex(ValueError, "gap_timeout_seconds"):
                CheckpointReceiver(
                    storage=cp_storage,
                    key_resolver=resolver,
                    policy=policy,
                    gap_timeout_seconds=0.0,
                )

            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
                attestation_clock_skew_seconds=0.0,
                meter=None,
            )
            receiver._incidents.emit_counter("dapr_ledger.test")

            # Transient storage error when dropping invalid non-dict payload -> RETRY
            cp_storage.put_incident_errors = [StorageUnavailableError("inc disk full")]
            self.assertEqual((await receiver.handle_event("not-a-dict")).action, "RETRY")

            # Missing actor/notes & non-canonical/invalid timestamp on signed entry -> DROP incident
            for bad_actor, bad_notes in (("  ", "n"), ("a", " ")):
                ed = LedgerEntryData(
                    app_id="app1",
                    ledger_id="orders",
                    ledger_module_version="0.1.0",
                    stream_key="s-bad",
                    version=1,
                    actor=bad_actor,
                    notes=bad_notes,
                    timestamp="2026-12-12T12:00:00Z",
                    prev_hash=None,
                    payload={"x": 1},
                )
                digest = hashlib.sha256(canonicalize(ed.model_dump(mode="json"))).digest()
                sig = base64.b64encode(await signer.sign(digest)).decode("ascii")
                ev = {
                    "event_type": "ledger_entry_appended",
                    "event_version": 1,
                    "event_id": "bad-actor-notes",
                    "entry": ed.model_dump(mode="json"),
                    "entry_hash": digest.hex(),
                    "key_id": signer.key_id,
                    "algorithm": "ES256",
                    "signature": sig,
                }
                res_bad = await receiver.handle_event(ev)
                self.assertEqual(
                    (res_bad.action, res_bad.detail), ("DROP", "missing_actor_or_notes")
                )

            ed_ts = LedgerEntryData(
                app_id="app1",
                ledger_id="orders",
                ledger_module_version="0.1.0",
                stream_key="s-bad",
                version=1,
                actor="a",
                notes="n",
                timestamp="not-a-timestamp",
                prev_hash=None,
                payload={"x": 1},
            )
            ev_ts = {
                "event_type": "ledger_entry_appended",
                "event_version": 1,
                "event_id": "bad-ts",
                "entry": ed_ts.model_dump(mode="json"),
                "entry_hash": "0" * 64,
                "key_id": signer.key_id,
                "algorithm": "ES256",
                "signature": base64.b64encode(b"x" * 64).decode("ascii"),
            }
            res_ts = await receiver.handle_event(ev_ts)
            self.assertEqual((res_ts.action, res_ts.detail), ("DROP", "invalid_timestamp"))

            # Build valid events on stream s1
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"v": 1}, actor="a", notes="v1", stream_key="s1")
            await ledger.append({"v": 2}, actor="a", notes="v2", stream_key="s1")
            await ledger.append({"v": 3}, actor="a", notes="v3", stream_key="s1")
            await ledger.flush()

            # Transient KeyResolutionTransientError -> RETRY
            with patch.object(
                resolver, "get_public_key", side_effect=KeyResolutionTransientError("kv down")
            ):
                self.assertEqual(
                    (await receiver.handle_event(pub.events[0].model_dump(mode="json"))).action,
                    "RETRY",
                )

            # Ingest v1 and v2
            self.assertEqual(
                (await receiver.handle_event(pub.events[0].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            self.assertEqual(
                (await receiver.handle_event(pub.events[1].model_dump(mode="json"))).action,
                "SUCCESS",
            )

            # Fast-forward stale cursor where refreshed WORM checkpoint vanished -> RETRY
            cp1_saved = await cp_storage.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1_saved is not None
            stale_cur, stale_etag = await cp_storage.get_cursor("app1", "orders", "s1")
            assert stale_cur is not None
            await cp_storage.put_cursor(
                stale_cur.model_copy(
                    update={
                        "last_version": 1,
                        "last_entry_hash": cp1_saved.entry_hash,
                        "last_checkpoint_hash": cp1_saved.checkpoint_hash,
                    }
                ),
                stale_etag,
            )
            # Ingest v3 (entry.version=3 > last_version+1=2) while get_checkpoint returns None
            orig_get_cp = cp_storage.get_checkpoint
            get_cp_calls = 0

            async def _vanish_on_refresh(app_id: str, ledger_id: str, stream_key: str, ver: int):
                nonlocal get_cp_calls
                get_cp_calls += 1
                # Call 1: _verify_or_heal_cursor(v1), Call 2: _fast_forward(v2),
                # Call 3: _scan_worm_tip(v3->None), Call 4: refresh get_checkpoint(v2) -> None
                if get_cp_calls == 4:
                    return None
                return await orig_get_cp(app_id, ledger_id, stream_key, ver)

            with patch.object(cp_storage, "get_checkpoint", _vanish_on_refresh):
                res_vanished = await receiver.handle_event(pub.events[2].model_dump(mode="json"))
                self.assertEqual(res_vanished.action, "RETRY")

            # prev_hash_mismatch on v3 (signed v3 with wrong prev_hash)
            await receiver.handle_event(pub.events[2].model_dump(mode="json"))
            # Already halted cursor fast-forward + _persist_halted_cursor fetch_first=False shortcut
            halted_cur = StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s-halted",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                status="halted",
                halted_reason="manual_halt",
                halted_at="2026-12-12T12:00:00Z",
                updated_at="2026-12-12T12:00:00Z",
            )
            await cp_storage.put_cursor(halted_cur, None)
            from dapr_ledger.worm_state import EmptyStream

            halted_entry = LedgerEntryData(
                app_id="app1",
                ledger_id="orders",
                ledger_module_version="0.1.0",
                stream_key="s-halted",
                version=1,
                schema_version=0,
                allow_chain_reset=False,
                actor="svc",
                notes="n1",
                timestamp="2026-12-12T12:00:00Z",
                prev_hash=None,
                payload={"v": 1},
            )
            inc = await receiver._worm.halt_stream(reason="r", raw_event={}, entry=halted_entry)
            self.assertTrue(inc.halted)
            after_h, _ = await cp_storage.get_cursor("app1", "orders", "s-halted")
            assert after_h is not None
            self.assertEqual((after_h.status, after_h.halted_reason), ("halted", "manual_halt"))

            # Orphan active cursor with no WORM checkpoints resolves as empty
            orphan_cur = halted_cur.model_copy(
                update={"stream_key": "s-orphan", "status": "active", "halted_reason": None}
            )
            await cp_storage.put_cursor(orphan_cur, None)
            orphan_state = await receiver._worm.heal("app1", "orders", "s-orphan")
            self.assertIsInstance(orphan_state, EmptyStream)
            self.assertIsNone(orphan_state.cursor)

            # prev_hash_mismatch on v4 when v1..v3 exist: sign valid v4 with wrong prev_hash
            bad_v4_ed = LedgerEntryData(
                app_id="app1",
                ledger_id="orders",
                ledger_module_version="0.1.0",
                stream_key="s1",
                version=4,
                actor="a",
                notes="v4",
                timestamp="2026-12-12T12:00:00Z",
                prev_hash="0" * 64,
                payload={"v": 4},
            )
            d4 = hashlib.sha256(canonicalize(bad_v4_ed.model_dump(mode="json"))).digest()
            s4 = base64.b64encode(await signer.sign(d4)).decode("ascii")
            res_prev = await receiver.handle_event(
                {
                    "event_type": "ledger_entry_appended",
                    "event_version": 1,
                    "event_id": "v4-bad-prev",
                    "entry": bad_v4_ed.model_dump(mode="json"),
                    "entry_hash": d4.hex(),
                    "key_id": signer.key_id,
                    "algorithm": "ES256",
                    "signature": s4,
                }
            )
            self.assertEqual((res_prev.action, res_prev.detail), ("DROP", "prev_hash_mismatch"))

            # Attestation edge cases: bad version/algo, rogue app, eviction, skip branches
            async def _make_attest_ev(
                *,
                app_id: str = "app1",
                ledger_id: str = "orders",
                heads: list[StreamHead] | None = None,
                chunk_index: int | None = None,
                total_chunks: int | None = None,
                batch_id: str | None = None,
                attested_at: str = "2026-12-12T12:10:00Z",
                event_version: int = 1,
            ) -> dict[str, object]:
                data = HeadAttestationData(
                    app_id=app_id,
                    ledger_id=ledger_id,
                    ledger_module_version="0.1.0",
                    attested_at=attested_at,
                    heads=heads or [],
                    chunk_index=chunk_index,
                    total_chunks=total_chunks,
                    batch_id=batch_id,
                )
                ah = hashlib.sha256(
                    canonicalize(data.model_dump(mode="json", exclude_none=True))
                ).digest()
                asig = base64.b64encode(await signer.sign(ah)).decode("ascii")
                return HeadAttestationEvent(
                    event_version=event_version,
                    event_id=f"att-{app_id}-{batch_id}-{chunk_index}",
                    attestation=data,
                    attestation_hash=ah.hex(),
                    key_id=signer.key_id,
                    algorithm="ES256",
                    signature=asig,
                ).model_dump(mode="json")

            res_ver = await receiver.handle_event(await _make_attest_ev(event_version=2))
            self.assertIn("unsupported_attestation_version_or_algorithm", res_ver.detail or "")

            res_unauth = await receiver.handle_event(await _make_attest_ev(app_id="rogue-app"))
            self.assertIn("unauthorized_app_id:rogue-app", res_unauth.detail or "")

            # Eviction in AttestationEvaluator when exceeding MAX_INFLIGHT_ATTESTATION_CHUNKS
            for i in range(MAX_INFLIGHT_ATTESTATION_CHUNKS):
                receiver._attestations.record_chunk(
                    app_id="app1",
                    ledger_id="orders",
                    batch_id=f"old-{i}",
                    attested_at_iso="t",
                    chunk_index=0,
                    total_chunks=2,
                    stream_keys=set(),
                )
            await receiver.handle_event(
                await _make_attest_ev(
                    heads=[StreamHead(stream_key="s-halted", version=1, entry_hash="a" * 64)],
                    chunk_index=0,
                    total_chunks=2,
                    batch_id="new-batch",
                )
            )
            self.assertLessEqual(
                receiver._attestations.inflight_batch_count, MAX_INFLIGHT_ATTESTATION_CHUNKS
            )

            # check_head skip branches: halted, below pinned, missing checkpoint
            pinned_pol = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])},
                    expected_start_versions={"app1/orders/s-pinned": 5},
                )
            )
            policy.config = pinned_pol.config
            att_skip = await _make_attest_ev(
                heads=[
                    StreamHead(stream_key="s-halted", version=1, entry_hash="a" * 64),
                    StreamHead(stream_key="s-pinned", version=2, entry_hash="a" * 64),
                ]
            )
            res_skip = await receiver.handle_event(att_skip)
            self.assertEqual(res_skip.action, "SUCCESS")

            # Missing/halted/orphan streams are skipped in _check_missing_attested_stream
            att_obj = HeadAttestationEvent.model_validate(att_skip)
            now_dt = datetime.now(tz=UTC)
            self.assertEqual(
                await receiver._attestations.check_missing_stream(
                    att_skip, att_obj, "never-seen", attested_at=now_dt
                ),
                "skipped",
            )
            self.assertEqual(
                await receiver._attestations.check_missing_stream(
                    att_skip, att_obj, "s-halted", attested_at=now_dt
                ),
                "skipped",
            )
            # Active cursor with missing checkpoint at start_version -> skipped
            ghost_cur = halted_cur.model_copy(
                update={"stream_key": "s-ghost", "status": "active", "halted_reason": None}
            )
            await cp_storage.put_cursor(ghost_cur, None)
            self.assertEqual(
                await receiver._attestations.check_missing_stream(
                    att_skip, att_obj, "s-ghost", attested_at=now_dt
                ),
                "skipped",
            )
            # Non-halting entry in list_halts skipped in _authoritative_cursors
            cp_storage.halts["halts/app1/orders/non-halt.json"] = SecurityIncident(
                incident_id="non-halt",
                detected_at=(datetime.now(tz=UTC) - timedelta(seconds=1)).isoformat(),
                reason="test",
                halted=False,
                app_id="app1",
                ledger_id="orders",
                stream_key="non-halt",
                raw_event={},
            )
            page = await receiver.list_cursors()
            self.assertGreaterEqual(page.total, 1)

            # Direct process_raw_event and WORM cursor recovery PreconditionFailedError path
            class _RacyCursorStorage(_FaultyCheckpointStorage):
                def __init__(self) -> None:
                    super().__init__()
                    self.fail_next_put_cursor = False

                async def put_cursor(
                    self, cursor: StreamCursor, expected_etag: str | None = None
                ) -> None:
                    await super().put_cursor(cursor, expected_etag)
                    if self.fail_next_put_cursor:
                        self.fail_next_put_cursor = False
                        raise PreconditionFailedError("concurrent cursor advance")

            racy_storage = _RacyCursorStorage()
            racy_receiver = CheckpointReceiver(
                storage=racy_storage, key_resolver=resolver, policy=policy
            )
            raw_res = await racy_receiver.process_raw_event(pub.events[0].model_dump(mode="json"))
            self.assertEqual(raw_res.action, "SUCCESS")
            racy_storage.cursors.clear()
            racy_storage.fail_next_put_cursor = True
            self.assertEqual(
                (await racy_receiver.handle_event(pub.events[1].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            self.assertEqual(
                (await racy_receiver.process_head_attestation({"bad": "att"})).action,
                "DROP",
            )

            # BlobAlreadyExistsError with missing WORM blob + fork when cursor etag already exists
            class _BlobRaceStorage(_FaultyCheckpointStorage):
                def __init__(self) -> None:
                    super().__init__()
                    self.raise_exists_once = False

                async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
                    if self.raise_exists_once:
                        self.raise_exists_once = False
                        raise BlobAlreadyExistsError("race")
                    await super().put_checkpoint_if_absent(record)

            race_storage = _BlobRaceStorage()
            race_receiver = CheckpointReceiver(
                storage=race_storage, key_resolver=resolver, policy=policy
            )
            race_storage.raise_exists_once = True
            res_missing = await race_receiver.handle_event(pub.events[0].model_dump(mode="json"))
            self.assertEqual(
                (res_missing.action, res_missing.detail),
                ("DROP", "checkpoint_missing_for_known_version:v1"),
            )

            # Fresh stream s-race: accept v1, pre-seed conflicting v2 blob, then deliver v2
            pub_race = InMemoryEventPublisher()
            ledger_race = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub_race,
            )
            await ledger_race.append({"v": 1}, actor="a", notes="v1", stream_key="s-race")
            await ledger_race.append({"v": 2}, actor="a", notes="v2", stream_key="s-race")
            await ledger_race.flush()
            self.assertEqual(
                (
                    await race_receiver.handle_event(pub_race.events[0].model_dump(mode="json"))
                ).action,
                "SUCCESS",
            )
            v2_ev = pub_race.events[1].model_dump(mode="json")
            fork_v2 = CheckpointRecord(
                entry=LedgerEntryData(**{**v2_ev["entry"], "notes": "other-v2"}),
                entry_hash="f" * 64,
                checkpoint_hash="c" * 64,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=signer.key_id,
                algorithm="ES256",
                signature=v2_ev["signature"],
                accepted_at="2026-12-12T12:00:00Z",
            )
            await race_storage.put_checkpoint_if_absent(fork_v2)
            res_fork = await race_receiver.handle_event(v2_ev)
            self.assertEqual((res_fork.action, res_fork.detail), ("DROP", "fork_detected:v2"))


class TestCheckpointStorageHelpers(unittest.TestCase):
    def test_encode_prefix_and_latest_checkpoint(self) -> None:
        self.assertEqual(encode_storage_segment("."), "%2E")
        self.assertEqual(encode_storage_segment(".."), "%2E%2E")
        self.assertEqual(encode_storage_segment("a/b:c"), "a%2Fb%3Ac")
        self.assertEqual(encode_storage_segment("plain-_.~"), "plain-_.~")

        self.assertEqual(stream_blob_prefix(), "")
        self.assertEqual(stream_blob_prefix("app1"), "app1/")
        self.assertEqual(stream_blob_prefix("app1", "orders"), "app1/orders/")
        self.assertEqual(stream_blob_prefix("app1", "orders", "s1"), "app1/orders/s1/")
        self.assertEqual(
            stream_blob_prefix("app1", "orders", "s1", namespace="/halts/", leaf=True),
            "halts/app1/orders/s1.json",
        )
        self.assertEqual(
            stream_blob_prefix("app1", "orders", namespace="halts"), "halts/app1/orders/"
        )
        self.assertEqual(stream_blob_prefix(None, "orders", "s1"), "")
        self.assertEqual(
            stream_blob_prefix("app1", "orders", "s1", validate=True), "app1/orders/s1/"
        )
        for bad_args in (
            ("bad/app", "orders", "s1"),
            ("app1", "system.users", "s1"),
            ("app1", "orders", "a/b"),
        ):
            with self.assertRaises(ValueError):
                stream_blob_prefix(*bad_args, validate=True)

        self.assertEqual(halt_blob_name("app1", "orders", "s1"), "halts/app1/orders/s1.json")
        self.assertEqual(
            policy_blob_name("app1", "orders", "sealed"), "policies/app1/orders/sealed.json"
        )

        prefix = "app1/orders/s1/"
        candidates = [
            "other/orders/s1/0000000099.json",
            f"{prefix}sub/0000000099.json",
            f"{prefix}0000000099.txt",
            f"{prefix}١.json",
            f"{prefix}0000000000.json",
            f"{prefix}0000000002.json",
            f"{prefix}0000000005.json",
            f"{prefix}0000000003.json",
        ]
        self.assertEqual(
            select_latest_checkpoint_blob(candidates, "app1", "orders", "s1"),
            (5, f"{prefix}0000000005.json"),
        )
        self.assertIsNone(select_latest_checkpoint_blob(candidates[:5], "app1", "orders", "s1"))

    def test_limit_and_halt_stream_guards(self) -> None:
        self.assertEqual(validate_incident_limit(0), 0)
        self.assertEqual(validate_incident_limit(25), 25)
        for bad in (-1, True, False, "1"):
            with self.assertRaises(ValueError):
                validate_incident_limit(bad)  # type: ignore[arg-type]

        base = dict(incident_id="i1", detected_at="2026-12-12T00:00:00Z", reason="r", raw_event={})
        self.assertEqual(
            halt_stream_id(
                SecurityIncident(**base, halted=True, app_id="a", ledger_id="l", stream_key="s")
            ),
            ("a", "l", "s"),
        )
        self.assertIsNone(
            halt_stream_id(
                SecurityIncident(**base, halted=False, app_id="a", ledger_id="l", stream_key="s")
            )
        )
        self.assertIsNone(
            halt_stream_id(
                SecurityIncident(**base, halted=True, app_id="a", ledger_id=None, stream_key="s")
            )
        )

    def test_incident_cursor_codec_and_query_validation(self) -> None:
        tok = encode_incident_cursor("2026-12-30T10:00:00Z", "inc-1")
        self.assertNotIn("=", tok)
        self.assertEqual(decode_incident_cursor(tok), ("2026-12-30T10:00:00Z", "inc-1"))

        bad_inputs = [
            123,  # non-string
            "",
            "a" * 513,  # exceeds 512 chars
            "abc=def",  # padding / non-base64url char
            "a",  # invalid base64url length (% 4 == 1)
            base64.urlsafe_b64encode(b"\xff\xfe").rstrip(b"=").decode("ascii"),  # bad UTF-8
            base64.urlsafe_b64encode(b"{not-json").rstrip(b"=").decode("ascii"),  # bad JSON
            base64.urlsafe_b64encode(b'{"a":1}').rstrip(b"=").decode("ascii"),  # non-list
            base64.urlsafe_b64encode(b'["only-one"]').rstrip(b"=").decode("ascii"),  # wrong len
            base64.urlsafe_b64encode(b'["ts",""]').rstrip(b"=").decode("ascii"),  # empty string
            base64.urlsafe_b64encode(b'["ts",1]').rstrip(b"=").decode("ascii"),  # non-string
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Invalid incident"):
                decode_incident_cursor(bad)  # type: ignore[arg-type]

        # Query validation edge cases
        q = validate_incident_query(
            app_id="app-1",
            ledger_id="orders",
            stream_key="s-1",
            halted=True,
            limit=5,
            offset=0,
            cursor=tok,
        )
        self.assertEqual(q.cursor_key, ("2026-12-30T10:00:00Z", "inc-1"))
        with self.assertRaises(ValueError):
            validate_incident_query(app_id="../bad")
        with self.assertRaises(ValueError):
            validate_incident_query(ledger_id="system.policy")
        with self.assertRaises(ValueError):
            validate_incident_query(stream_key="bad/stream")
        with self.assertRaisesRegex(ValueError, "halted must be a boolean"):
            validate_incident_query(halted="true")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            validate_incident_query(limit=0)
        with self.assertRaises(ValueError):
            validate_incident_query(limit=True)  # type: ignore[arg-type]
        for bad_off in (-1, True, False, "0"):
            with self.assertRaisesRegex(ValueError, "offset must be >= 0"):
                validate_incident_query(offset=bad_off)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "Cannot specify both cursor and offset"):
            validate_incident_query(cursor=tok, offset=1)


class TestReceiverListIncidents(unittest.IsolatedAsyncioTestCase):
    async def test_receiver_list_incidents_filters_and_pagination(self) -> None:
        cp_store = InMemoryCheckpointStorage()
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            rcv = CheckpointReceiver(
                storage=cp_store,
                key_resolver=LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem}),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={"app-a": AppAllowlistEntry(ledgers=["l1"], key_ids=[signer.key_id])}
                    )
                ),
            )
            seed = [
                ("inc-1", "2026-12-01T00:00:00Z", "app-a", "l1", "s1", True),
                ("inc-2", "2026-12-02T00:00:00Z", "app-a", "l1", "s2", False),
                ("inc-3", "2026-12-02T00:00:00Z", "app-a", "l2", "s1", True),
                ("inc-4", "2026-12-03T00:00:00Z", "app-b", "l1", "s1", False),
                ("inc-5", "2026-12-04T00:00:00Z", "app-a", "l1", "s1", False),
            ]
            for iid, ts, aid, lid, sk, halted in seed:
                await cp_store.put_incident(
                    SecurityIncident(
                        incident_id=iid,
                        detected_at=ts,
                        reason=f"r-{iid}",
                        app_id=aid,
                        ledger_id=lid,
                        stream_key=sk,
                        halted=halted,
                        raw_event={},
                    )
                )

            # Filter checks and combinations
            all_page = await rcv.list_incidents(limit=10)
            self.assertEqual(
                [i.incident_id for i in all_page.items],
                ["inc-5", "inc-4", "inc-3", "inc-2", "inc-1"],
            )
            self.assertEqual(all_page.total, 5)
            self.assertFalse(all_page.has_more)
            self.assertIsNone(all_page.next_cursor)

            self.assertEqual(
                [i.incident_id for i in (await rcv.list_incidents(app_id="app-a")).items],
                ["inc-5", "inc-3", "inc-2", "inc-1"],
            )
            self.assertEqual(
                [i.incident_id for i in (await rcv.list_incidents(ledger_id="l2")).items],
                ["inc-3"],
            )
            self.assertEqual(
                [i.incident_id for i in (await rcv.list_incidents(stream_key="s1")).items],
                ["inc-5", "inc-4", "inc-3", "inc-1"],
            )
            self.assertEqual(
                [i.incident_id for i in (await rcv.list_incidents(halted=True)).items],
                ["inc-3", "inc-1"],
            )
            self.assertEqual(
                [i.incident_id for i in (await rcv.list_incidents(halted=False)).items],
                ["inc-5", "inc-4", "inc-2"],
            )
            combo = await rcv.list_incidents(
                app_id="app-a", ledger_id="l1", stream_key="s1", halted=True
            )
            self.assertEqual([i.incident_id for i in combo.items], ["inc-1"])
            self.assertEqual(combo.total, 1)

            # Offset pagination
            off1 = await rcv.list_incidents(limit=2, offset=1)
            self.assertEqual([i.incident_id for i in off1.items], ["inc-4", "inc-3"])
            self.assertEqual(off1.offset, 1)
            self.assertTrue(off1.has_more)
            self.assertIsNotNone(off1.next_cursor)

            # Cursor pagination including tie-breaking on identical detected_at (inc-3 vs inc-2)
            # and stability when a newer incident arrives mid-walk
            p1 = await rcv.list_incidents(limit=2)
            self.assertEqual([i.incident_id for i in p1.items], ["inc-5", "inc-4"])
            self.assertTrue(p1.has_more)
            assert p1.next_cursor is not None

            await cp_store.put_incident(
                SecurityIncident(
                    incident_id="inc-6",
                    detected_at="2026-12-05T00:00:00Z",
                    reason="r-inc-6",
                    app_id="app-a",
                    ledger_id="l1",
                    stream_key="s1",
                    halted=False,
                    raw_event={},
                )
            )

            p2 = await rcv.list_incidents(limit=2, cursor=p1.next_cursor)
            self.assertEqual([i.incident_id for i in p2.items], ["inc-3", "inc-2"])
            self.assertEqual(p2.cursor, p1.next_cursor)
            self.assertEqual(p2.total, 6)
            self.assertTrue(p2.has_more)
            assert p2.next_cursor is not None

            p3 = await rcv.list_incidents(limit=2, cursor=p2.next_cursor)
            self.assertEqual([i.incident_id for i in p3.items], ["inc-1"])
            self.assertFalse(p3.has_more)
            self.assertIsNone(p3.next_cursor)

    async def test_incident_index_helpers_and_fallbacks(self) -> None:
        from dapr_ledger._internal import (
            BoundedLRUMap,
            IncidentCacheValue,
            IncidentIndexEntry,
            build_cached_incident_index,
            cache_incident_index_entry,
            decode_incident_metadata,
            parse_incident_key_parts,
        )
        from dapr_ledger.storage import BaseCheckpointStorage

        # decode_incident_metadata rejects missing/non-v1/incomplete metadata
        self.assertIsNone(decode_incident_metadata("k", None))
        self.assertIsNone(decode_incident_metadata("k", {"inc_v": "2"}))
        self.assertIsNone(
            decode_incident_metadata("k", {"inc_v": "1", "inc_dt": "t", "inc_id": ""})
        )

        # parse_incident_key_parts rejects wrong prefix/suffix and missing separator
        self.assertIsNone(
            parse_incident_key_parts("other/a_b.json", prefix="inc/", sep="_", suffix=".json")
        )
        self.assertIsNone(
            parse_incident_key_parts("inc/nosep.json", prefix="inc/", sep="_", suffix=".json")
        )
        # Separator-ambiguous IDs are marked inexact so they are hydrated before sorting/cursors
        self.assertEqual(
            parse_incident_key_parts(
                "incidents/2026-12-01T12-00-00Z_extra_a.json",
                prefix="incidents/",
                sep="_",
                suffix=".json",
            ),
            ("2026-12-01T12:00:00Z", "extra_a", False),
        )
        self.assertEqual(
            parse_incident_key_parts(
                "cp:incident:2026-12-01T12-00-00Z:extra:a",
                prefix="cp:incident:",
                sep=":",
            ),
            ("2026-12-01T12:00:00Z", "extra:a", False),
        )
        self.assertEqual(
            parse_incident_key_parts(
                "incidents/2026-12-01T12-00-00Z_a.json",
                prefix="incidents/",
                sep="_",
                suffix=".json",
            ),
            ("2026-12-01T12:00:00Z", "a", True),
        )
        self.assertEqual(
            parse_incident_key_parts(
                "cp:incident:2026-12-01T12-00-00Z:a",
                prefix="cp:incident:",
                sep=":",
            ),
            ("2026-12-01T12:00:00Z", "a", True),
        )
        # Percent-encoded IDs are marked inexact so they are hydrated before sorting/cursors
        self.assertEqual(
            parse_incident_key_parts(
                "cp:incident:2026-12-01T12-00-00Z:a%3Ad",
                prefix="cp:incident:",
                sep=":",
            ),
            ("2026-12-01T12:00:00Z", "a%3Ad", False),
        )
        self.assertEqual(
            parse_incident_key_parts(
                "incidents/2026-12-01T12-00-00Z_a%3Ad.json",
                prefix="incidents/",
                sep="_",
                suffix=".json",
            ),
            ("2026-12-01T12:00:00Z", "a%3Ad", False),
        )

        # build_cached_incident_index handles TTL tombstone and unparseable key
        cache: BoundedLRUMap[str, IncidentCacheValue] = BoundedLRUMap(max_entries=4)
        cache_incident_index_entry(cache, "inc/tomb.json", None)
        idx = build_cached_incident_index(
            [("inc/tomb.json", None), ("inc/nosep.json", None)],
            cache,
            prefix="inc/",
            sep="_",
            suffix=".json",
        )
        self.assertEqual(idx, [])

        # BaseCheckpointStorage default stubs and fallback query_incidents()
        base_store = InMemoryCheckpointStorage()
        self.assertIsNone(await BaseCheckpointStorage._raw_list_incident_index(base_store))
        self.assertEqual(await BaseCheckpointStorage._raw_fetch_incidents(base_store, ["k"]), ())
        self.assertIsNone(
            await BaseCheckpointStorage._cache_hydrated_incident(base_store, "k", None)
        )

        inc1 = SecurityIncident(
            incident_id="inc-1",
            detected_at="2026-12-01T00:00:00Z",
            reason="r1",
            app_id="app-a",
            ledger_id="l1",
            stream_key="s1",
            halted=True,
            raw_event={},
        )
        inc2 = SecurityIncident(
            incident_id="inc-2",
            detected_at="2026-12-02T00:00:00Z",
            reason="r2",
            app_id="app-a",
            ledger_id="l1",
            stream_key="s1",
            halted=False,
            raw_event={},
        )
        await base_store.put_incident(inc1)
        await base_store.put_incident(inc2)
        with patch.object(base_store, "_raw_list_incident_index", return_value=None):
            p = await base_store.query_incidents(validate_incident_query(limit=1))
            self.assertEqual([i.incident_id for i in p.items], ["inc-2"])
            self.assertTrue(p.has_more)
            p_cur = await base_store.query_incidents(
                validate_incident_query(limit=1, cursor=p.next_cursor)
            )
            self.assertEqual([i.incident_id for i in p_cur.items], ["inc-1"])
            self.assertFalse(p_cur.has_more)

        # CheckpointReceiver.list_incidents() falls back when storage lacks query_incidents
        class _LegacyStore:
            async def list_incidents(self, limit: int | None = 100) -> list[SecurityIncident]:
                return [inc2, inc1]

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            rcv = CheckpointReceiver(
                storage=_LegacyStore(),  # type: ignore[arg-type]
                key_resolver=LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem}),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            lp = await rcv.list_incidents(halted=True, limit=1)
            self.assertEqual([i.incident_id for i in lp.items], ["inc-1"])
            self.assertEqual(lp.total, 1)

        # InMemory ignores unparseable directly injected incident keys
        base_store.incidents["bad-key"] = "{bad"
        idx_keys = [e.storage_key for e in await base_store._raw_list_incident_index()]
        self.assertNotIn("bad-key", idx_keys)

        # FileCheckpointStorage skips missing keys in _raw_fetch_incidents
        from dapr_ledger.file_storage import FileCheckpointStorage

        with tempfile.TemporaryDirectory() as ftmp:
            fstore = FileCheckpointStorage(ftmp)
            await fstore.ensure_containers()
            self.assertEqual(await fstore._raw_fetch_incidents(["missing-id"]), [])
            await fstore._cache_hydrated_incident("inc-noop", IncidentIndexEntry("k", "t", "i"))

        # DaprStateCheckpointStorage returns [] when incidents index is empty
        from dapr_ledger.dapr_state import DaprStateCheckpointStorage

        class _EmptyHttp:
            async def state_get(self, _store: str, _key: str) -> tuple[None, None]:
                return None, None

        dstore = DaprStateCheckpointStorage("statestore", http=_EmptyHttp())  # type: ignore[arg-type]
        self.assertEqual(await dstore._raw_list_incidents(10), [])
        self.assertEqual(await dstore._raw_list_incident_index(), [])

    async def test_encode_metadata_budget_and_parse_key_parts_exactness(self) -> None:
        from dapr_ledger._internal import (
            _MAX_BLOB_METADATA_BYTES,
            encode_incident_metadata,
            parse_incident_key_parts,
        )

        # Oversized UTF-8 metadata (3 x 256 emojis percent-encoded) exceeds 8192-byte budget
        emoji_256 = "\U0001f680" * 256
        over_inc = SecurityIncident(
            incident_id="inc-over",
            detected_at="2026-12-01T12:00:00Z",
            reason="over",
            app_id=emoji_256,
            ledger_id=emoji_256,
            stream_key=emoji_256,
            halted=False,
            raw_event={},
        )
        self.assertIsNone(encode_incident_metadata(over_inc))

        # Exact boundary: <= 8192 returns dict, 8193 returns None
        base_inc = SecurityIncident(
            incident_id="x",
            detected_at="2026-12-01T12:00:00Z",
            reason="ok",
            halted=False,
            raw_event={},
        )
        base_meta = encode_incident_metadata(base_inc)
        assert base_meta is not None
        base_bytes = sum(14 + len(k) + len(v) for k, v in base_meta.items())
        exact_id = "x" + "a" * (_MAX_BLOB_METADATA_BYTES - base_bytes)
        exact_inc = base_inc.model_copy(update={"incident_id": exact_id})
        exact_meta = encode_incident_metadata(exact_inc)
        assert exact_meta is not None
        self.assertEqual(
            sum(14 + len(k) + len(v) for k, v in exact_meta.items()),
            _MAX_BLOB_METADATA_BYTES,
        )
        over_by_one = base_inc.model_copy(update={"incident_id": exact_id + "a"})
        self.assertIsNone(encode_incident_metadata(over_by_one))

        # Canonical timestamps return exact=True
        for raw_key, expected_ts in (
            ("inc/2026-12-01T12-00-03Z_i1.json", "2026-12-01T12:00:03Z"),
            ("inc/2026-12-01T12-00-03.123456Z_i1.json", "2026-12-01T12:00:03.123456Z"),
            ("inc/2026-12-01T12-00-03+02-00_i1.json", "2026-12-01T12:00:03+02:00"),
            ("inc/2026-12-01T12-00-03-05-00_i1.json", "2026-12-01T12:00:03-05:00"),
            ("inc/2026-12-01T12-00-03_i1.json", "2026-12-01T12:00:03"),
        ):
            self.assertEqual(
                parse_incident_key_parts(raw_key, prefix="inc/", sep="_", suffix=".json"),
                (expected_ts, "i1", True),
            )

        # Non-canonical timestamps return raw_ts and exact=False without corruption
        for raw_key, expected_raw in (
            ("inc/2026-12-01 12-00-03Z_i1.json", "2026-12-01 12-00-03Z"),
            ("inc/2026-12-01_i1.json", "2026-12-01"),
            ("inc/2026-12-01T12-00Z_i1.json", "2026-12-01T12-00Z"),
        ):
            self.assertEqual(
                parse_incident_key_parts(raw_key, prefix="inc/", sep="_", suffix=".json"),
                (expected_raw, "i1", False),
            )

    async def test_inexact_timestamp_pagination_and_tombstone_hydration(self) -> None:
        from dapr_ledger.dapr_state import DaprStateCheckpointStorage

        i1 = SecurityIncident(
            incident_id="i1",
            detected_at="2026-12-01 12:00:01Z",
            reason="r1",
            raw_event={},
        )
        i2 = SecurityIncident(
            incident_id="i2",
            detected_at="2026-12-01 12:00:02Z",
            reason="r2",
            raw_event={},
        )
        i3 = SecurityIncident(
            incident_id="i3",
            detected_at="2026-12-01 12:00:03Z",
            reason="r3",
            raw_event={},
        )

        # Cold DaprStateCheckpointStorage with space-separated timestamps + 1 corrupt record
        state: dict[str, Any] = {}
        prefix = "dapr-ledger-cp:incident:"
        for inc in (i1, i2, i3):
            k = f"{prefix}{inc.detected_at.replace(':', '-')}:{inc.incident_id}"
            state[k] = inc.model_dump(mode="json")
        bad_key = f"{prefix}2026-12-01 12-00-04Z:ibad"
        state[bad_key] = "{bad"
        idx_key = "dapr-ledger-cp:incidents:index"
        state[idx_key] = sorted(state, reverse=True)

        class _DictHttp:
            async def state_get(self, _store: str, key: str) -> tuple[Any, str | None]:
                return state.get(key), "1" if key in state else None

            async def state_bulk_get(
                self, _store: str, keys: list[str], **_kw: Any
            ) -> dict[str, Any]:
                return {k: state.get(k) for k in keys if k in state}

        dstore = DaprStateCheckpointStorage("statestore", http=_DictHttp())  # type: ignore[arg-type]
        seen_dapr: list[str] = []
        cursor: str | None = None
        for _ in range(5):
            with (
                self.assertLogs("dapr_ledger.dapr_state", level="WARNING")
                if cursor is None
                else (unittest.mock.patch("builtins.object"))
            ):
                page = await dstore.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            seen_dapr.extend(i.incident_id for i in page.items)
            if not page.has_more:
                break
            cursor = page.next_cursor
        self.assertEqual(seen_dapr, ["i3", "i2", "i1"])
        self.assertIn(bad_key, dstore._inc_meta_cache)
        self.assertIsInstance(dstore._inc_meta_cache[bad_key], float)

        # Raw-injected InMemoryCheckpointStorage with space-separated timestamps + corrupt entry
        mem = InMemoryCheckpointStorage()
        for inc in (i1, i2, i3):
            k = f"incidents/{inc.detected_at.replace(':', '-')}_{inc.incident_id}.json"
            mem.incidents[k] = inc.model_dump_json()
        bad_mem_key = "incidents/2026-12-01 12-00-04Z_ibad.json"
        mem.incidents[bad_mem_key] = "{bad"

        seen_mem: list[str] = []
        cursor = None
        for _ in range(5):
            page = await mem.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            seen_mem.extend(i.incident_id for i in page.items)
            if not page.has_more:
                break
            cursor = page.next_cursor
        self.assertEqual(seen_mem, ["i3", "i2", "i1"])
        self.assertIn(bad_mem_key, mem._incident_index)
        self.assertIsInstance(mem._incident_index[bad_mem_key], float)

    async def test_build_cached_incident_index_tombstone_ttl_expiry(self) -> None:
        from dapr_ledger._internal import (
            INCIDENT_TOMBSTONE_TTL_SECONDS,
            BoundedLRUMap,
            IncidentCacheValue,
            build_cached_incident_index,
            cache_incident_index_entry,
        )

        now = [100.0]
        key = "inc/2026-12-01T00-00-00Z_repaired.json"
        cache: BoundedLRUMap[str, IncidentCacheValue] = BoundedLRUMap(max_entries=4)
        with patch("dapr_ledger._internal.time.monotonic", side_effect=lambda: now[0]):
            cache_incident_index_entry(cache, key, None)
            self.assertEqual(
                build_cached_incident_index(
                    [(key, None)], cache, prefix="inc/", sep="_", suffix=".json"
                ),
                [],
            )
            now[0] += INCIDENT_TOMBSTONE_TTL_SECONDS - 0.1
            self.assertEqual(
                build_cached_incident_index(
                    [(key, None)], cache, prefix="inc/", sep="_", suffix=".json"
                ),
                [],
            )
            now[0] += 0.2
            recovered = build_cached_incident_index(
                [(key, None)], cache, prefix="inc/", sep="_", suffix=".json"
            )
        self.assertEqual([e.incident_id for e in recovered], ["repaired"])
        self.assertNotIn(key, cache)

    async def test_incident_cursor_validation_and_model_bounds(self) -> None:
        from pydantic import ValidationError

        from dapr_ledger._internal import decode_incident_cursor, next_incident_cursor

        for bad_dt, bad_id in (
            ("", "inc-1"),
            ("2026-12-01T00:00:00Z", ""),
            (None, "inc-1"),
            ("2026-12-01T00:00:00Z", 123),
        ):
            with self.assertRaises(ValueError):
                encode_incident_cursor(bad_dt, bad_id)  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "exceeds maximum length"):
            encode_incident_cursor("2026-12-01T00:00:00Z", "x" * 400)

        for bad_kwargs in (
            {"incident_id": "", "detected_at": "2026-12-02T00:00:00Z"},
            {"incident_id": "inc-empty-dt", "detected_at": ""},
            {"incident_id": "x" * 400, "detected_at": "2026-12-02T00:00:00Z"},
        ):
            with self.assertRaises(ValidationError):
                SecurityIncident(reason="bad", raw_event={}, **bad_kwargs)

        normal = SecurityIncident(
            incident_id="inc-normal",
            detected_at="2026-12-01T00:00:00Z",
            reason="ok",
            raw_event={},
        )
        token = next_incident_cursor([normal], has_more=True)
        self.assertIsNotNone(token)
        assert token is not None
        self.assertEqual(decode_incident_cursor(token), (normal.detected_at, normal.incident_id))
        self.assertIsNone(next_incident_cursor([normal], has_more=False))
        self.assertIsNone(next_incident_cursor([], has_more=True))

    async def test_hyphenated_timestamp_cold_index_and_paginate_incidents(self) -> None:
        from dapr_ledger._internal import canonical_incident_timestamp, paginate_incidents
        from dapr_ledger.dapr_state import DaprStateCheckpointStorage

        self.assertEqual(canonical_incident_timestamp("not-a-timestamp"), "not-a-timestamp")
        self.assertEqual(
            canonical_incident_timestamp("2026-12-01T12-59-00Z"),
            "2026-12-01T12:59:00Z",
        )
        self.assertEqual(
            canonical_incident_timestamp("2026-12-01T12-59-00-02-00"),
            "2026-12-01T12:59:00-02:00",
        )

        inc_hyphen = SecurityIncident(
            incident_id="inc-hyphen",
            detected_at="2026-12-01T12-59-00Z",
            reason="hyphen",
            raw_event={},
        )
        inc_colon = SecurityIncident(
            incident_id="inc-colon",
            detected_at="2026-12-01T12:00:00Z",
            reason="colon",
            raw_event={},
        )
        inc_neg_tz = SecurityIncident(
            incident_id="inc-neg-tz",
            detected_at="2026-12-01T12:00:00-02-00",
            reason="neg-tz",
            raw_event={},
        )
        inc_pos_tz = SecurityIncident(
            incident_id="inc-pos-tz",
            detected_at="2026-12-01T12:00:00+02:00",
            reason="pos-tz",
            raw_event={},
        )

        # Direct paginate_incidents with hyphenated vs colon timestamps
        ordered = [inc_hyphen, inc_colon]
        p1 = paginate_incidents(ordered, validate_incident_query(limit=1))
        self.assertEqual(
            [(i.incident_id, i.detected_at) for i in p1.items],
            [("inc-hyphen", "2026-12-01T12-59-00Z")],
        )
        self.assertTrue(p1.has_more)
        p2 = paginate_incidents(ordered, validate_incident_query(limit=1, cursor=p1.next_cursor))
        self.assertEqual(
            [(i.incident_id, i.detected_at) for i in p2.items],
            [("inc-colon", "2026-12-01T12:00:00Z")],
        )
        self.assertFalse(p2.has_more)

        # Direct paginate_incidents with hyphenated -02-00 vs +02:00 (ASCII '-' > '+')
        tz_ordered = [inc_neg_tz, inc_pos_tz]
        tz1 = paginate_incidents(tz_ordered, validate_incident_query(limit=1))
        self.assertEqual(tz1.items[0].incident_id, "inc-neg-tz")
        tz2 = paginate_incidents(
            tz_ordered, validate_incident_query(limit=1, cursor=tz1.next_cursor)
        )
        self.assertEqual(tz2.items[0].incident_id, "inc-pos-tz")
        self.assertFalse(tz2.has_more)

        # Raw-injected InMemoryCheckpointStorage (cold index)
        mem = InMemoryCheckpointStorage()
        for inc in (inc_colon, inc_hyphen, inc_pos_tz, inc_neg_tz):
            k = f"incidents/{inc.detected_at.replace(':', '-')}_{inc.incident_id}.json"
            mem.incidents[k] = inc.model_dump_json()
        seen_mem: list[tuple[str, str]] = []
        cursor: str | None = None
        for _ in range(5):
            page = await mem.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            seen_mem.extend((i.incident_id, i.detected_at) for i in page.items)
            if not page.has_more:
                break
            cursor = page.next_cursor
        self.assertEqual(
            seen_mem,
            [
                ("inc-hyphen", "2026-12-01T12-59-00Z"),
                ("inc-colon", "2026-12-01T12:00:00Z"),
                ("inc-neg-tz", "2026-12-01T12:00:00-02-00"),
                ("inc-pos-tz", "2026-12-01T12:00:00+02:00"),
            ],
        )

        # Raw-injected cold DaprStateCheckpointStorage
        state: dict[str, Any] = {}
        prefix = "dapr-ledger-cp:incident:"
        for inc in (inc_colon, inc_hyphen, inc_pos_tz, inc_neg_tz):
            k = f"{prefix}{inc.detected_at.replace(':', '-')}:{inc.incident_id}"
            state[k] = inc.model_dump(mode="json")
        state["dapr-ledger-cp:incidents:index"] = sorted(state, reverse=True)

        class _DictHttp:
            async def state_get(self, _store: str, key: str) -> tuple[Any, str | None]:
                return state.get(key), "1" if key in state else None

            async def state_bulk_get(
                self, _store: str, keys: list[str], **_kw: Any
            ) -> dict[str, Any]:
                return {k: state.get(k) for k in keys if k in state}

        dstore = DaprStateCheckpointStorage("statestore", http=_DictHttp())  # type: ignore[arg-type]
        seen_dapr: list[tuple[str, str]] = []
        cursor = None
        for _ in range(5):
            page = await dstore.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            seen_dapr.extend((i.incident_id, i.detected_at) for i in page.items)
            if not page.has_more:
                break
            cursor = page.next_cursor
        self.assertEqual(seen_dapr, seen_mem)


if __name__ == "__main__":
    unittest.main()
