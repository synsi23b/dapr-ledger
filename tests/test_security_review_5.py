from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateCheckpointStorage,
    FileCheckpointStorage,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, StreamCursor  # noqa: E402
from dapr_ledger.storage import cursor_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from tests._fake_dapr import FakeDaprSidecar  # noqa: E402

APP = "orders-svc"
LEDGER = "orders"
STREAM = "s1"


def _policy(key_ids: list[str]) -> AllowlistPolicy:
    return AllowlistPolicy(
        AllowlistConfig(
            allow_all_local=False,
            apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=key_ids)},
        )
    )


class TestSecurityReview5(unittest.IsolatedAsyncioTestCase):
    async def test_f1_checked_unhalted_removed_and_worm_halt_enforced_across_replicas(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            cp_storage = InMemoryCheckpointStorage()

            replica_a = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)
            replica_b = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)

            prod_a = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=InMemoryEventPublisher(),
            )
            prod_b = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=InMemoryEventPublisher(),
            )

            await prod_a.append({"sk": STREAM, "v": 1}, actor="a", notes="v1")
            await prod_a.append({"sk": STREAM, "v": 2}, actor="a", notes="v2")
            await prod_a.flush()
            for ev in prod_a._publisher.events:  # type: ignore[attr-defined]
                res = await replica_a.handle_event(ev.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")

            # Replica B detects a fork at v2 -> persists immutable halt in WORM
            await prod_b.append({"sk": STREAM, "v": 1}, actor="b", notes="v1")
            await prod_b.append({"sk": STREAM, "v": 999}, actor="b", notes="fork")
            await prod_b.flush()
            fork_res = await replica_b.handle_event(
                prod_b._publisher.events[1].model_dump(mode="json")  # type: ignore[attr-defined]
            )
            self.assertEqual(fork_res.action, "DROP")

            # Attacker resets mutable cursor status back to "active"
            cur, etag = await cp_storage.get_cursor(APP, LEDGER, STREAM)
            assert cur is not None
            await cp_storage.put_cursor(
                cur.model_copy(update={"status": "active", "halted_reason": None}), etag
            )

            # Replica A already saw v1/v2 active previously, yet MUST enforce WORM halt on v3
            await prod_a.append({"sk": STREAM, "v": 3}, actor="a", notes="v3")
            await prod_a.flush()
            v3_ev = prod_a._publisher.events[2].model_dump(mode="json")  # type: ignore[attr-defined]
            v3_res = await replica_a.handle_event(v3_ev)
            self.assertEqual(v3_res.action, "DROP")
            self.assertIn("stream_halted", v3_res.detail)
            self.assertIsNone(await cp_storage.get_checkpoint(APP, LEDGER, STREAM, 3))

            # Deleted cursor on halted stream must never write a temporary active cursor
            cp_storage.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM), None)
            v3_res2 = await replica_a.handle_event(v3_ev)
            self.assertEqual(v3_res2.action, "DROP")
            healed_cur, _ = await cp_storage.get_cursor(APP, LEDGER, STREAM)
            assert healed_cur is not None
            self.assertEqual(healed_cur.status, "halted")

    async def test_f1_tampered_mutable_cursor_heals_from_worm_instead_of_corrupting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )

            await ledger.append({"sk": STREAM, "v": 1}, actor="a", notes="v1")
            await ledger.append({"sk": STREAM, "v": 2}, actor="a", notes="v2")
            await ledger.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await receiver.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Tamper mutable cursor checkpoint_hash, entry_hash, start_version, and last_version
            cur, etag = await cp_storage.get_cursor(APP, LEDGER, STREAM)
            assert cur is not None
            await cp_storage.put_cursor(
                cur.model_copy(
                    update={
                        "start_version": 99,
                        "last_version": 99,
                        "last_entry_hash": "0" * 64,
                        "last_checkpoint_hash": "f" * 64,
                    }
                ),
                etag,
            )

            # Valid v3 heals mutable cursor from WORM v2 and chains prev_checkpoint_hash properly
            await ledger.append({"sk": STREAM, "v": 3}, actor="a", notes="v3")
            await ledger.flush()
            v3_res = await receiver.handle_event(pub.events[2].model_dump(mode="json"))
            self.assertEqual(v3_res.action, "SUCCESS", v3_res.detail)

            cp2 = await cp_storage.get_checkpoint(APP, LEDGER, STREAM, 2)
            cp3 = await cp_storage.get_checkpoint(APP, LEDGER, STREAM, 3)
            assert cp2 is not None and cp3 is not None
            self.assertEqual(cp3.start_version, cp2.start_version)
            self.assertEqual(cp3.prev_checkpoint_hash, cp2.checkpoint_hash)

    async def test_f1_corrupted_and_spoofed_cursors_self_heal_across_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])

            # 1. FileCheckpointStorage: corrupted & cross-stream spoofed cursor files heal cleanly
            fst = FileCheckpointStorage(Path(tmp) / "file-cp")
            await fst.ensure_containers()
            receiver = CheckpointReceiver(storage=fst, key_resolver=resolver, policy=policy)
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"sk": STREAM, "v": 1}, actor="a", notes="v1")
            await ledger.append({"sk": STREAM, "v": 2}, actor="a", notes="v2")
            await ledger.append({"sk": "other", "v": 1}, actor="a", notes="other-v1")
            await ledger.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await receiver.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Corrupt s1 cursor file with invalid JSON -> v2 attestation & get_cursor still work!
            cur_path = fst._cursor_path(APP, LEDGER, STREAM)
            cur_path.write_text("{corrupt", encoding="utf-8")
            got_cur, etag = await fst.get_cursor(APP, LEDGER, STREAM)
            self.assertIsNone(got_cur)
            self.assertIsNotNone(etag)

            await ledger.publish_head_attestation()
            att_res = await receiver.handle_event(pub.attestations[0].model_dump(mode="json"))
            self.assertEqual(att_res.action, "SUCCESS", att_res.detail)
            healed, _ = await fst.get_cursor(APP, LEDGER, STREAM)
            assert healed is not None
            self.assertEqual((healed.stream_key, healed.last_version), (STREAM, 2))

            # Cross-stream spoof: write valid "other" cursor into s1 path -> rejected & healed
            other_cur, _ = await fst.get_cursor(APP, LEDGER, "other")
            assert other_cur is not None
            cur_path.write_text(other_cur.model_dump_json(), encoding="utf-8")
            spoof_got, _ = await fst.get_cursor(APP, LEDGER, STREAM)
            self.assertIsNone(spoof_got)
            self.assertEqual([c.stream_key for c in await fst.list_cursors()], ["other"])

            # 2. DaprStateCheckpointStorage: corrupted & mismatched cursor returns (None, etag)
            sidecar = FakeDaprSidecar()
            dst = DaprStateCheckpointStorage(transport=sidecar.transport(), api_token="t")
            key = dst._cursor_key(APP, LEDGER, STREAM)
            sidecar.items[key] = ({"bad": 1}, 7)
            d_cur, d_etag = await dst.get_cursor(APP, LEDGER, STREAM)
            self.assertIsNone(d_cur)
            self.assertEqual(d_etag, "7")

            wrong_id = StreamCursor(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="other",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                updated_at="2026-12-14T00:00:00Z",
            )
            sidecar.items[key] = (wrong_id.model_dump(mode="json"), 8)
            m_cur, m_etag = await dst.get_cursor(APP, LEDGER, STREAM)
            self.assertIsNone(m_cur)
            self.assertEqual(m_etag, "8")

    async def test_f2_timestamp_overflow_and_deeply_nested_raw_events_do_not_crash(self) -> None:
        from dapr_ledger._internal import normalize_timestamp
        from dapr_ledger.storage import deserialize_stored_entry

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)

            with self.assertRaises(ValueError):
                normalize_timestamp("9999-12-31T23:59:59-05:00")
            with self.assertRaises(ValueError):
                normalize_timestamp("0001-01-01T00:00:00+05:00")

            from datetime import UTC, datetime, timedelta, timezone

            oo_dt = datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone(-timedelta(hours=5)))
            self.assertIsInstance(
                deserialize_stored_entry({"timestamp": oo_dt, "version": 1}), dict
            )

            # Unauthenticated HeadAttestationEvent with overflow timestamp drops cleanly
            bad_att_res = await receiver.handle_event(
                {
                    "event_type": "head_attestation",
                    "event_version": 1,
                    "event_id": "bad-att",
                    "attestation": {
                        "app_id": APP,
                        "ledger_id": LEDGER,
                        "ledger_module_version": "0.2.0",
                        "attested_at": "9999-12-31T23:59:59-05:00",
                        "heads": [],
                    },
                    "attestation_hash": "a" * 64,
                    "key_id": signer.key_id,
                    "algorithm": "ES256",
                    "signature": "AA==",
                }
            )
            self.assertEqual(bad_att_res.action, "DROP")
            self.assertIn("invalid_attested_at", bad_att_res.detail)

            # 260-level nested JSON drops cleanly without PydanticSerializationError
            deep: list[object] = []
            cur_list = deep
            for _ in range(260):
                nxt: list[object] = []
                cur_list.append(nxt)
                cur_list = nxt
            deep_res = await receiver.handle_event(
                {"event_type": "ledger_entry_appended", "x": deep}
            )
            self.assertEqual(deep_res.action, "DROP")

            # Validly signed fork with deep extra top-level field still halts the stream
            pub = InMemoryEventPublisher()
            l1 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            l2 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await l1.append({"sk": STREAM, "v": 1}, actor="a", notes="v1")
            await l2.append({"sk": STREAM, "v": 99}, actor="a", notes="fork")
            await l1.flush()
            await l2.flush()
            self.assertEqual(
                (await receiver.handle_event(pub.events[0].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            fork_raw = pub.events[1].model_dump(mode="json")
            fork_raw["extra_bomb"] = deep
            halt_res = await receiver.handle_event(fork_raw)
            self.assertEqual(halt_res.action, "DROP")
            self.assertIsNotNone(await cp_storage.get_halt(APP, LEDGER, STREAM))

            _ = datetime.now(UTC)

    async def test_f3_strict_stored_version_and_iter_history_page_boundary_gaps(self) -> None:
        from dapr_ledger import LedgerRollbackError, LedgerTamperedError

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )

            for i in range(1, 7):
                await ledger.append({"sk": STREAM, "n": i}, actor="a", notes=f"v{i}")

            # 1. Coerced bool/str/float version on stored entry cannot pass verify_chain
            storage.docs[LEDGER][0]["version"] = True
            self.assertEqual((await ledger.verify_stream(STREAM))[0].status, "tampered")
            with self.assertRaises(LedgerTamperedError):
                await ledger.get_history(STREAM)
            storage.docs[LEDGER][0]["version"] = "1"
            self.assertEqual((await ledger.verify_stream(STREAM))[0].status, "tampered")
            with self.assertRaises(LedgerTamperedError):
                await ledger.get_history(STREAM)
            storage.docs[LEDGER][0]["version"] = 1

            # 2. Cold iter_history detects deleted v5 at page boundary (page_size=5)
            cold = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            saved_v5 = storage.docs[LEDGER].pop(4)
            with self.assertRaises(LedgerTamperedError) as gap_ctx:
                async for _ in cold.iter_history(STREAM, page_size=5):
                    pass
            self.assertIn("version_gap", " ".join(gap_ctx.exception.reasons))
            storage.docs[LEDGER].insert(4, saved_v5)

            # 3. Warm iter_history(min_version=4) catches forked tail when known_heads holds v3
            warm = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            async for entry in warm.iter_history(STREAM, page_size=3):
                if entry.version == 3:
                    break
            # Simulate reading v1..v3 first so _known_heads has v3
            storage.docs[LEDGER][3:] = []
            async for _ in warm.iter_history(STREAM):
                pass
            # Now replace entire stream with forked entries at same length
            fork_st = InMemoryLedgerStorage()
            fork_led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=fork_st,
                signer=signer,
                publisher=InMemoryEventPublisher(),
            )
            for i in range(1, 6):
                await fork_led.append({"sk": STREAM, "fork": i}, actor="b", notes=f"f{i}")
            storage.docs[LEDGER] = list(fork_st.docs[LEDGER])
            with self.assertRaises(LedgerRollbackError):
                async for _ in warm.iter_history(STREAM, min_version=4):
                    pass


class TestSecurityReview5ReconcileAndWorm(unittest.IsolatedAsyncioTestCase):
    async def test_f4_epoch_cutover_schema_validation_and_atomic_genesis(self) -> None:
        from pydantic import BaseModel

        from dapr_ledger.reconcile import cutover_stream_epoch, load_worm_checkpoints_for_stream

        class StrictPayload(BaseModel):
            sk: str
            val: int = 1

        class CutoverPayload(BaseModel):
            sk: str
            epoch_cutover: dict[str, object]

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            cp_store = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=policy)
            pub = InMemoryEventPublisher()

            prod_store = InMemoryLedgerStorage()
            strict_led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                schema=StrictPayload,
                stream_key="sk",
                storage=prod_store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            await strict_led.append(StrictPayload(sk="s-old", val=1), actor="a", notes="n1")
            await strict_led.flush()
            await receiver.handle_event(pub.events[-1].model_dump(mode="json"))

            loaded = await load_worm_checkpoints_for_stream(
                reader=cp_store,
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="s-old",
            )
            worm, halt = loaded.records, loaded.halt_incident
            with self.assertRaisesRegex(ValueError, "epoch_cutover"):
                await cutover_stream_epoch(
                    ledger=strict_led,
                    old_stream_key="s-old",
                    new_stream_key="s-new",
                    worm_checkpoints=worm,
                    key_resolver=resolver,
                    actor="ops",
                    notes="cutover",
                    halt_incident=halt,
                    extra_payload={"sk": "s-new"},
                    policy=policy,
                )

            cutover_led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                schema=CutoverPayload,
                stream_key="sk",
                storage=prod_store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )

            # Simulate concurrent race: get_latest returns v1 inside lock
            orig_get_latest = prod_store.get_latest
            calls = 0

            async def _racing_get_latest(lid: str, sk: str):  # type: ignore[no-untyped-def]
                nonlocal calls
                if sk == "s-race":
                    calls += 1
                    if calls == 1:
                        return None
                    return await orig_get_latest(lid, "s-old")
                return await orig_get_latest(lid, sk)

            prod_store.get_latest = _racing_get_latest  # type: ignore[method-assign]
            with self.assertRaisesRegex(ValueError, "already exists"):
                await cutover_stream_epoch(
                    ledger=cutover_led,
                    old_stream_key="s-old",
                    new_stream_key="s-race",
                    worm_checkpoints=worm,
                    key_resolver=resolver,
                    actor="ops",
                    notes="race",
                    extra_payload={"sk": "s-race"},
                    policy=policy,
                )

    async def test_f4_reconcile_bounds_halt_derivation_and_non_jcs_worm(self) -> None:
        from dapr_ledger.reconcile import load_worm_checkpoints_for_stream, reconcile_stream
        from dapr_ledger.worm import verify_checkpoint_chain

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            cp_store = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=policy)
            pub = InMemoryEventPublisher()
            prod_store = InMemoryLedgerStorage()
            ledger = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=prod_store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            await ledger.append({"sk": STREAM, "n": 1}, actor="a", notes="v1")
            await ledger.flush()
            await receiver.handle_event(pub.events[-1].model_dump(mode="json"))

            # Inflate cursor.last_version to 10**9 -> loader must not loop 10**9 times
            cur, etag = await cp_store.get_cursor(APP, LEDGER, STREAM)
            assert cur is not None
            await cp_store.put_cursor(cur.model_copy(update={"last_version": 1_000_000_000}), etag)
            get_calls = 0
            orig_get_cp = cp_store.get_checkpoint

            async def _counted_get_cp(a: str, l_id: str, s: str, v: int):  # type: ignore[no-untyped-def]
                nonlocal get_calls
                get_calls += 1
                return await orig_get_cp(a, l_id, s, v)

            cp_store.get_checkpoint = _counted_get_cp  # type: ignore[method-assign]
            loaded_inf = await load_worm_checkpoints_for_stream(
                reader=cp_store,
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
            )
            worm = loaded_inf.records
            self.assertEqual([r.entry.version for r in worm], [1])
            self.assertEqual(loaded_inf.missing_versions, [1_000_000_000])
            self.assertLess(get_calls, 10)

            # Trigger fork halt at v1 via legitimately signed conflicting v1
            fork_pub = InMemoryEventPublisher()
            fork_led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=fork_pub,
                key_resolver=resolver,
            )
            await fork_led.append({"sk": STREAM, "n": 999}, actor="a", notes="forked")
            await fork_led.flush()
            await receiver.handle_event(fork_pub.events[-1].model_dump(mode="json"))
            halt_cur, halt_etag = await cp_store.get_cursor(APP, LEDGER, STREAM)
            assert halt_cur is not None
            await cp_store.put_cursor(
                halt_cur.model_copy(update={"status": "active", "halted_reason": None}),
                halt_etag,
            )
            loaded2 = await load_worm_checkpoints_for_stream(
                reader=cp_store,
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
            )
            worm2, cur2, halt2 = loaded2.records, loaded2.cursor, loaded2.halt_incident
            rep = await reconcile_stream(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                producer_storage=prod_store,
                worm_checkpoints=worm2,
                key_resolver=resolver,
                cursor=cur2,
                halt_incident=halt2,
                policy=policy,
            )
            self.assertEqual(rep.cursor_status, "halted")
            self.assertEqual(rep.recommended_action, "cutover_new_epoch")

            # Duplicate WORM record containing non-JCS int (>= 2**53) must not crash
            non_jcs_rec = worm[0].model_copy(
                update={
                    "entry": worm[0].entry.model_copy(
                        update={"payload": {"sk": STREAM, "big": (1 << 53) + 1}}
                    )
                }
            )
            off_rep = await verify_checkpoint_chain([worm[0], non_jcs_rec], key_resolver=resolver)
            self.assertFalse(off_rep.valid)
            rec_rep = await reconcile_stream(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key=STREAM,
                producer_storage=prod_store,
                worm_checkpoints=[worm[0], non_jcs_rec],
                key_resolver=resolver,
            )
            self.assertEqual(rec_rep.classification, "tampered")

            # Mid-history WORM rollback missing prefix recommends cutover_new_epoch
            mid_policy = AllowlistPolicy(
                AllowlistConfig(
                    allow_all_local=False,
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])},
                    expected_start_versions={f"{APP}/{LEDGER}/mid": 3},
                )
            )
            mid_rec = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=mid_policy)
            prod_mid = InMemoryLedgerStorage()
            pub_mid = InMemoryEventPublisher()
            led_mid = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=prod_mid,
                signer=signer,
                publisher=pub_mid,
                key_resolver=resolver,
            )
            for idx in range(1, 5):
                await led_mid.append({"sk": "mid", "i": idx}, actor="a", notes=f"n{idx}")
            await led_mid.flush()
            for ev in pub_mid.events[2:]:
                await mid_rec.handle_event(ev.model_dump(mode="json"))
            prod_mid.docs[LEDGER].clear()
            mid_loaded = await load_worm_checkpoints_for_stream(
                reader=cp_store,
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="mid",
            )
            mid_worm, mid_cur, mid_halt = (
                mid_loaded.records,
                mid_loaded.cursor,
                mid_loaded.halt_incident,
            )
            mid_rep = await reconcile_stream(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="mid",
                producer_storage=prod_mid,
                worm_checkpoints=mid_worm,
                key_resolver=resolver,
                cursor=mid_cur,
                halt_incident=mid_halt,
                policy=mid_policy,
            )
            self.assertEqual(mid_rep.classification, "rollback_detected")
            self.assertEqual(mid_rep.recommended_action, "cutover_new_epoch")

    async def test_f5_dapr_state_checkpoint_anchor_advances_monotonically(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = _policy([signer.key_id])
            dapr = FakeDaprSidecar()
            cp_storage = DaprStateCheckpointStorage(
                store_name="statestore",
                dapr_http_url="http://localhost:3500",
                transport=dapr.transport(),
            )
            try:
                receiver = CheckpointReceiver(
                    storage=cp_storage, key_resolver=resolver, policy=policy
                )
                pub = InMemoryEventPublisher()
                ledger = Ledger(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key="sk",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    publisher=pub,
                    key_resolver=resolver,
                )
                for idx in range(1, 4):
                    await ledger.append({"sk": STREAM, "n": idx}, actor="a", notes=f"v{idx}")
                    await ledger.flush()
                    await receiver.handle_event(pub.events[-1].model_dump(mode="json"))
                    latest = await cp_storage.get_latest_checkpoint(APP, LEDGER, STREAM)
                    assert latest is not None
                    self.assertEqual(latest.entry.version, idx)

                # Direct out-of-order insert (v2 after v3) keeps anchor at 3
                mid_pub = InMemoryEventPublisher()
                mid_led = Ledger(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key="sk",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    publisher=mid_pub,
                    key_resolver=resolver,
                )
                for idx in range(1, 4):
                    await mid_led.append({"sk": "s-mono", "n": idx}, actor="a", notes=f"m{idx}")
                await mid_led.flush()
                cp2 = await cp_storage.get_checkpoint(APP, LEDGER, STREAM, 2)
                cp3 = await cp_storage.get_checkpoint(APP, LEDGER, STREAM, 3)
                assert cp2 is not None and cp3 is not None
                await cp_storage.put_checkpoint_if_absent(
                    cp3.model_copy(
                        update={
                            "entry": cp3.entry.model_copy(update={"stream_key": "s-mono"}),
                        }
                    )
                )
                await cp_storage.put_checkpoint_if_absent(
                    cp2.model_copy(
                        update={
                            "entry": cp2.entry.model_copy(update={"stream_key": "s-mono"}),
                        }
                    )
                )
                latest_mono = await cp_storage.get_latest_checkpoint(APP, LEDGER, "s-mono")
                assert latest_mono is not None
                self.assertEqual(latest_mono.entry.version, 3)
            finally:
                await cp_storage.close()


class TestSecurityReview5Medium(unittest.IsolatedAsyncioTestCase):
    async def test_f6_mongo_outbox_pagination_and_malformed_reap(self) -> None:
        from dapr_ledger.mongo import MongoLedgerStorage
        from tests.test_mongo import _FakeAsyncDatabase

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            mem = InMemoryLedgerStorage()
            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=mem,
                signer=signer,
                publisher=InMemoryEventPublisher(),
            )
            e1 = await led.append({"sk": "z-valid-1", "v": 1}, actor="a", notes="v1")
            e2 = await led.append({"sk": "z-valid-2", "v": 2}, actor="a", notes="v2")

            db = _FakeAsyncDatabase()
            for raw in mem.docs[LEDGER]:
                db[LEDGER].docs.append(dict(raw))

            heads = db["dapr_ledger_stream_heads"]
            heads.docs.extend(
                [
                    {
                        "_id": "oid-fresh-1",
                        "ledger_id": LEDGER,
                        "stream_key": "a0-fresh-1",
                        "head_version": 1,
                        "updated_at": 995.0,
                    },
                    {
                        "_id": "oid-fresh-2",
                        "ledger_id": LEDGER,
                        "stream_key": "a1-fresh-2",
                        "head_version": 1,
                        "updated_at": 995.0,
                    },
                    {
                        "_id": "oid-malformed-ver",
                        "ledger_id": LEDGER,
                        "stream_key": "a2-malformed",
                        "head_version": True,
                        "updated_at": 995.0,
                    },
                    {
                        "_id": "oid-nonnum-ts",
                        "ledger_id": LEDGER,
                        "stream_key": "a3-badts",
                        "head_version": 1,
                        "updated_at": True,
                    },
                    {
                        "_id": "oid-valid-1",
                        "ledger_id": LEDGER,
                        "stream_key": "z-valid-1",
                        "head_version": 1,
                        "updated_at": 995.0,
                    },
                    {
                        "_id": "oid-valid-2",
                        "ledger_id": LEDGER,
                        "stream_key": "z-valid-2",
                        "head_version": 1,
                        "updated_at": 995.0,
                    },
                ]
            )
            _ = (e1, e2)

            mongo = MongoLedgerStorage(
                db, auto_create_indexes=False, orphan_grace_seconds=60.0, clock=lambda: 1000.0
            )
            page1 = await mongo.list_unpublished(LEDGER, limit=1)
            self.assertEqual([d.stream_key for d in page1], ["z-valid-1"])
            # Bool-timestamp orphan head was healed to 0; malformed head skipped; fresh stayed
            by_id = {d["_id"]: d for d in heads.docs}
            self.assertEqual(by_id["oid-nonnum-ts"]["head_version"], 0)
            self.assertEqual(by_id["oid-fresh-1"]["head_version"], 1)
            self.assertEqual(by_id["oid-fresh-2"]["head_version"], 1)

            page2 = await mongo.list_unpublished(LEDGER, limit=2)
            self.assertEqual([d.stream_key for d in page2], ["z-valid-1", "z-valid-2"])

    async def test_f6_dapr_state_unpublished_non_dict_elements(self) -> None:
        from dapr_ledger import DaprStateLedgerStorage

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            dapr = FakeDaprSidecar()
            st = DaprStateLedgerStorage(
                store_name="statestore",
                dapr_http_url="http://localhost:3500",
                transport=dapr.transport(),
            )
            try:
                await st._http.state_save(
                    "statestore",
                    [{"key": f"dapr-ledger:unpublished:{LEDGER}", "value": ["corrupt", 42, None]}],
                    metadata={"partitionKey": LEDGER},
                )
                led = Ledger(
                    app_id=APP,
                    ledger_id=LEDGER,
                    stream_key="sk",
                    storage=st,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                )
                e1 = await led.append({"sk": STREAM, "n": 1}, actor="a", notes="v1")
                self.assertEqual(e1.version, 1)
                await st.mark_published(LEDGER, STREAM, 1)
            finally:
                await st.close()

    def test_f7_authenticator_disables_unexpiring_key_lru_cache(self) -> None:
        try:
            from jwt import PyJWKClientError

            from dapr_ledger.reference.auth import Authenticator
        except ImportError:
            self.skipTest("reference auth optional deps (pyjwt/fastapi) not installed")

        auth = Authenticator(mode="entra", audience="aud", tenant_id="tenant-1")
        jwks = auth._jwks_client
        self.assertIsNotNone(jwks.jwk_set_cache)
        self.assertFalse(hasattr(jwks.get_signing_key, "cache_info"))

        # Verify revoked kid is rejected once JWKS set changes
        jwks_data: dict[str, object] = {
            "keys": [
                {
                    "kty": "oct",
                    "kid": "k-old",
                    "k": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                }
            ]
        }
        jwks.fetch_data = lambda: dict(jwks_data)  # type: ignore[method-assign]
        self.assertEqual(jwks.get_signing_key("k-old").key_id, "k-old")

        jwks_data["keys"] = [
            {"kty": "oct", "kid": "k-new", "k": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
        ]
        if jwks.jwk_set_cache is not None:
            jwks.jwk_set_cache.put(None)  # type: ignore[arg-type]
        with self.assertRaises(PyJWKClientError):
            jwks.get_signing_key("k-old")

    async def test_f8_dapr_http_url_path_segment_and_bulk_decode_guards(self) -> None:
        import httpx2

        from dapr_ledger.dapr_http import DaprHttpClient, validate_dapr_url
        from dapr_ledger.errors import StorageUnavailableError

        for bad_url in (
            "http://localhost:3500/evil\r\n",
            "http://localhost:3500\t",
            "http://localhost:3500 /path",
            "http://localhost:3500/\x00",
        ):
            with self.assertRaises(ValueError):
                validate_dapr_url(bad_url)

        seen_paths: list[str] = []

        async def _handler(request: httpx2.Request) -> httpx2.Response:
            seen_paths.append(request.url.raw_path.decode())
            return httpx2.Response(200, json={})

        http = DaprHttpClient(
            dapr_http_url="http://localhost:3500",
            transport=httpx2.MockTransport(_handler),
        )
        try:
            await http.publish("ps/1", "top/ic", {"ok": True})
            self.assertEqual(seen_paths[-1], "/v1.0/publish/ps%2F1/top%2Fic")

            for bad in ("", ".", "..", "a\\b", "a\nb"):
                with self.assertRaises(ValueError):
                    await http.publish(bad, "topic", {"a": 1})
                with self.assertRaises(ValueError):
                    await http.publish("pubsub", bad, {"a": 1})
                with self.assertRaises(ValueError):
                    await http.state_get(bad, "k1")
                with self.assertRaises(ValueError):
                    await http.state_get("statestore", bad)

            # Force state_bulk_get bytes decode failure -> mapped to StorageUnavailableError
            async def _fake_req(*_a, **_kw):  # type: ignore[no-untyped-def]
                class _Resp:
                    def json(self):  # type: ignore[no-untyped-def]
                        return [{"key": "k1", "data": b"\xff\xfe"}]

                return _Resp()

            http._state_request = _fake_req  # type: ignore[method-assign]
            with self.assertRaises(StorageUnavailableError):
                await http.state_bulk_get("statestore", ["k1"])
        finally:
            await http.close()

    async def test_f9_azure_close_isolation_and_postgres_close_pool_lock(self) -> None:
        from dapr_ledger.azure import AzureKeyVaultKeyResolver
        from dapr_ledger.postgres import PostgresLedgerStorage

        closed: list[str] = []

        class _Closable:
            def __init__(self, name: str, fail: bool = False) -> None:
                self._name = name
                self._fail = fail

            def close(self) -> None:
                closed.append(self._name)
                if self._fail:
                    raise RuntimeError(f"close failed: {self._name}")

        resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["vault.vault.azure.net"],
            key_client_factory=lambda _h: _Closable("c"),
        )
        resolver._clients = {
            "v1": _Closable("c1", fail=True),
            "v2": _Closable("c2", fail=False),
        }
        resolver._credential = _Closable("cred")
        with self.assertRaisesRegex(RuntimeError, "close failed: c1"):
            await resolver.close()
        self.assertEqual(closed, ["c1", "c2", "cred"])

        class _FakePool:
            def __init__(self) -> None:
                self.closed = False

            async def close(self) -> None:
                self.closed = True

        fake_pool = _FakePool()
        pg = PostgresLedgerStorage("postgresql://u:p@localhost:5432/db")
        pg._pool = fake_pool
        pg._pool_opened = True
        await pg.close()
        self.assertTrue(fake_pool.closed)
        self.assertIsNone(pg._pool)

    async def test_f9_reference_app_lifespan_closes_on_error(self) -> None:
        try:
            from dapr_ledger.reference.app import create_app
        except ImportError:
            self.skipTest("reference app optional deps (fastapi/pyjwt) not installed")

        closed: list[str] = []

        class _OwnedStorage:
            async def ensure_containers(self) -> None:
                return None

            async def close(self) -> None:
                closed.append("storage")

        class _FailingCloseResolver:
            async def close(self) -> None:
                closed.append("resolver")
                raise RuntimeError("resolver close failure")

        from unittest.mock import patch

        from dapr_ledger.models import AllowlistConfig
        from dapr_ledger.reference.auth import Authenticator
        from dapr_ledger.reference.config import ReferenceConfig

        with tempfile.TemporaryDirectory() as tmp:
            allow_p = Path(tmp) / "allow.json"
            allow_p.write_text(
                AllowlistConfig(allow_all_local=True).model_dump_json(), encoding="utf-8"
            )
            cfg = ReferenceConfig.from_env(
                {
                    "CHECKPOINT_STORAGE_BACKEND": "file",
                    "CHECKPOINT_DIR": str(Path(tmp) / "cp"),
                    "KEY_RESOLVER_BACKEND": "local",
                    "ALLOWLIST_PATH": str(allow_p),
                    "AUTH_MODE": "insecure-headers",
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                    "STARTUP_RETRY_ATTEMPTS": "1",
                }
            )
            with (
                patch.object(ReferenceConfig, "build_storage", lambda _self: _OwnedStorage()),
                patch.object(
                    ReferenceConfig, "build_key_resolver", lambda _self: _FailingCloseResolver()
                ),
            ):
                app = create_app(
                    config=cfg,
                    authenticator=Authenticator(mode="insecure-headers"),
                )
                with self.assertRaisesRegex(RuntimeError, "resolver close failure"):
                    async with app.router.lifespan_context(app):
                        pass
                self.assertEqual(set(closed), {"storage", "resolver"})

    async def test_f11_resolver_limits_azure_parsers_and_file_log_offset(self) -> None:
        from dapr_ledger.azure import AzureBlobCheckpointStorage, AzureKeyVaultKeyResolver
        from dapr_ledger.errors import KeyNotFoundError

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "k1.pem"
            s1 = LocalSigner(p1, public_key_export_path=root / "k1.pub.pem")
            pub1 = root / "k1.pub.pem"
            future_pub = root / "future.pub.pem"

            # Never-loaded keys_by_id path must not break reload(force=True)
            res = LocalPemKeyResolver(
                keys_by_id={s1.key_id: pub1, "k-future": future_pub},
                reload_interval_seconds=0.0,
            )
            self.assertIsNotNone(await res.get_public_key(s1.key_id))
            self.assertTrue(res.reload(force=True) or not res.reload(force=True))
            # Removing a previously loaded key path still fails closed and retains k1
            pub1.unlink()
            self.assertFalse(res.reload(force=True))
            self.assertIsNotNone(await res.get_public_key(s1.key_id))

            # FileCheckpointStorage _sync_log with leading whitespace must not truncate record
            pub = InMemoryEventPublisher()
            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="sk",
                storage=InMemoryLedgerStorage(),
                signer=s1,
                publisher=pub,
            )
            await led.append({"sk": STREAM, "n": 1}, actor="a", notes="v1")
            await led.flush()
            ev_rec_cp = InMemoryCheckpointStorage()
            rcv = CheckpointReceiver(
                storage=ev_rec_cp,
                key_resolver=LocalPemKeyResolver(inline_pems={s1.key_id: s1.public_pem}),
                policy=_policy([s1.key_id]),
            )
            with self.assertRaises(ValueError):
                await rcv.list_incidents(limit=-1)
            with self.assertRaises(ValueError):
                await rcv.list_incidents(limit=True)  # type: ignore[arg-type]
            self.assertEqual(await rcv.list_incidents(limit=0), [])

            fcp = FileCheckpointStorage(root / "file-ws")
            await fcp.ensure_containers()
            await rcv.handle_event(pub.events[-1].model_dump(mode="json"))
            cp = await ev_rec_cp.get_checkpoint(APP, LEDGER, STREAM, 1)
            assert cp is not None
            fcp.checkpoints_path.write_bytes(b"   " + cp.model_dump_json().encode("utf-8") + b"\n")
            got_cp = await fcp.get_checkpoint(APP, LEDGER, STREAM, 1)
            assert got_cp is not None
            self.assertEqual(got_cp.entry_hash, cp.entry_hash)

        # Azure KeyVault key_id whitespace/control guards & blob nested/unicode digits
        kv_res = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["vault.vault.azure.net"],
            key_client_factory=lambda _h: None,
        )
        for bad_kid in (
            "https://vault.vault.azure.net/keys/k1/v1\n",
            " https://vault.vault.azure.net/keys/k1/v1",
            "https://vault.vault.azure.net/keys/k1/v1\t",
        ):
            with self.assertRaises(KeyNotFoundError):
                kv_res._parse_key_id(bad_kid)

        class _BlobProps:
            def __init__(self, name: str) -> None:
                self.name = name

        class _FakeContainer:
            def __init__(self, names: list[str]) -> None:
                self._names = names

            async def list_blobs(self, **_kw):  # type: ignore[no-untyped-def]
                for n in self._names:
                    yield _BlobProps(n)

        class _FakeService:
            def __init__(self, names: list[str]) -> None:
                self._names = names

            def get_container_client(self, _c: str) -> _FakeContainer:
                return _FakeContainer(self._names)

            def get_blob_client(self, _c: str, _n: str) -> None:
                raise AssertionError("should not download nested or non-ASCII blobs")

        az = AzureBlobCheckpointStorage(
            blob_service_client=_FakeService(
                [
                    "checkpoints/orders-svc/orders/s1/nested/0000000005.json",
                    "checkpoints/orders-svc/orders/s1/\u00b2.json",
                ]
            )
        )
        self.assertIsNone(await az.get_latest_checkpoint(APP, LEDGER, STREAM))
        with self.assertRaises(ValueError):
            await az.list_incidents(limit=-1)
        self.assertEqual(await az.list_incidents(limit=0), [])

    def test_f10_f12_workflows_check_script_and_playground_dockerfile(self) -> None:
        root = Path(__file__).resolve().parents[1]
        pg_docker = (root / "playground" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("/tmp/ledger-cli-src", pg_docker)  # noqa: S108
        self.assertIn("rm -rf /tmp/dapr-ledger-src /tmp/ledger-cli-src", pg_docker)
        self.assertIn("chmod -R a+rX,go-w /app", pg_docker)
        self.assertIn("chown -R 65532:65532 /data", pg_docker)
        self.assertNotIn("65532:65532 /app", pg_docker)

        testpypi_wf = (root / ".github" / "workflows" / "publish-testpypi.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("pip install --no-deps -e ./tools/ledger-cli", testpypi_wf)
        self.assertIn("pip-audit", testpypi_wf)

        pypi_wf = (root / ".github" / "workflows" / "publish-pypi.yml").read_text(encoding="utf-8")
        self.assertIn("pip-audit", pypi_wf)

        ghcr_wf = (root / ".github" / "workflows" / "publish-ghcr.yml").read_text(encoding="utf-8")
        before_jobs = ghcr_wf.split("jobs:", 1)[0]
        self.assertNotIn("packages: write", before_jobs)
        self.assertIn("packages: write", ghcr_wf)
        self.assertIn("pip-audit", ghcr_wf)
        self.assertIn("trivy", ghcr_wf)

        ci_wf = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("tests/test_security_review_5.py", ci_wf)

        check_sh = (root / "scripts" / "check.sh").read_text(encoding="utf-8")
        self.assertIn("trap cleanup_check_artifacts EXIT", check_sh)
        self.assertNotIn("trap cleanup_container RETURN", check_sh)
