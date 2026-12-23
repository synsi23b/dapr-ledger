from __future__ import annotations

import asyncio
import base64
import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pydantic import BaseModel

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.azure import AzureKeyVaultKeyResolver  # noqa: E402
from dapr_ledger.errors import KeyNotFoundError, StorageUnavailableError  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.storage import cursor_blob_name, encode_storage_segment  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import verify_chain  # noqa: E402

APP, LEDGER, STREAM = "victim", "flags", "s"


class TestReceiverHaltsOnlyOnSignedConflicts(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=self.pub,
        )
        await ledger.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await ledger.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        await ledger.flush()
        self.ev1, self.ev2 = [e.model_dump(mode="json") for e in self.pub.events]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def receiver(self) -> CheckpointReceiver:
        self.cp = InMemoryCheckpointStorage()
        entry = AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])
        return CheckpointReceiver(
            storage=self.cp,
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            policy=AllowlistPolicy(AllowlistConfig(apps={APP: entry})),
        )

    async def assert_active_and_next_accepted(self, rcv: CheckpointReceiver) -> None:
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "active")
        self.assertEqual((await rcv.handle_event(self.ev2)).detail, "checkpoint_created")

    async def test_unauthenticated_junk_never_halts(self) -> None:
        cases = {
            "unauthorized_key_id:nope": {"key_id": "nope"},
            "signature_invalid": {"signature": base64.b64encode(b"\1" * 64).decode()},
            "unsupported_event_version_or_algorithm": {"algorithm": "none"},
        }
        for expected, patch in cases.items():
            with self.subTest(expected):
                rcv = self.receiver()
                await rcv.handle_event(self.ev1)
                junk = copy.deepcopy(self.ev2)
                junk.update(patch)
                result = await rcv.handle_event(junk)
                self.assertEqual((result.action, result.detail), ("DROP", expected))
                await self.assert_active_and_next_accepted(rcv)

    async def test_signed_conflict_still_halts(self) -> None:
        rcv = self.receiver()
        await rcv.handle_event(self.ev1)
        await rcv.handle_event(self.ev2)
        other_pub = InMemoryEventPublisher()
        other = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=other_pub,
        )
        await other.append({"n": 99}, actor="x", notes="forked v1", stream_key=STREAM)
        await other.flush()
        result = await rcv.handle_event(other_pub.events[0].model_dump(mode="json"))
        self.assertEqual(result.detail, "fork_detected:v1")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, STREAM)).status, "halted")

    async def test_untrusted_raw_event_is_size_capped(self) -> None:
        rcv = self.receiver()
        junk = copy.deepcopy(self.ev1)
        junk["key_id"] = "nope"
        junk["entry"]["payload"] = {"blob": "x" * 100_000}
        result = await rcv.handle_event(junk)
        raw = result.incident.raw_event
        self.assertTrue(raw["truncated"])
        self.assertGreater(raw["size_bytes"], 100_000)
        self.assertEqual(len(raw["sha256"]), 64)
        self.assertLessEqual(len(raw["prefix"]), 4096)


class TestChainContextBinding(unittest.IsolatedAsyncioTestCase):
    """A validly signed chain copied from another ledger/stream (same key) is tampered."""

    async def test_cross_ledger_and_cross_stream_copies_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()

            def ledger(ledger_id: str) -> Ledger:
                return Ledger(
                    app_id=APP,
                    ledger_id=ledger_id,
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                )

            prod, staging = ledger("prod"), ledger("staging")
            await prod.append({"admin": False}, actor="x", notes="prod", stream_key="a")
            await staging.append({"admin": True}, actor="x", notes="staging", stream_key="a")
            await staging.append({"admin": True}, actor="x", notes="staging b", stream_key="b")

            # Mongo-style: copy staging's documents into prod's collection
            storage.docs["prod"] = copy.deepcopy(storage.docs["staging"])
            with self.assertRaises(LedgerTamperedError) as ctx:
                await Ledger(
                    app_id=APP,
                    ledger_id="prod",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                ).get_latest("a")
            self.assertIn("v1:context_mismatch:ledger_id", ctx.exception.reasons)

            # Dapr-style: stream b's documents served under stream key a
            docs_b = await storage.get_history("staging", "b")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            results = await verify_chain(
                docs_b,
                key_resolver=resolver,
                expected_app_id=APP,
                expected_ledger_id="staging",
                expected_stream_key="a",
            )
            self.assertEqual(results[0].tamper_reasons, ["context_mismatch:stream_key"])


class TestRawPayloadHashing(unittest.IsolatedAsyncioTestCase):
    async def test_extra_or_coerced_fields_detected_and_schema_evolution_works(self) -> None:
        class _V1(BaseModel):
            stream_key: str = "s"
            admin: bool
            rps: int = 100

        class _V2(BaseModel):
            stream_key: str = "s"
            admin: bool
            rps: int = 100
            burst: int = 50

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            led_v1 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=pub,
                schema=_V1,
            )
            await led_v1.append(_V1(admin=False, rps=200), actor="a", notes="v1", stream_key="s")

            # Schema evolution (adding a field with a default) must still verify old entries
            led_v2 = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=pub,
                schema=_V2,
            )
            latest_v2 = await led_v2.get_latest("s")
            assert latest_v2 is not None
            self.assertEqual((latest_v2.payload.rps, latest_v2.payload.burst), (200, 50))

            # Extra injected field or coerced type in stored payload must fail hash verification
            storage.docs[LEDGER][0]["payload"]["injected"] = "evil"
            storage.docs[LEDGER][0]["payload"]["admin"] = "false"
            verified = await led_v1.verify_stream("s")
            self.assertEqual(verified[0].status, "tampered")
            self.assertIn("entry_hash_mismatch", verified[0].tamper_reasons)
            with self.assertRaises(LedgerTamperedError):
                await led_v1.get_latest("s")


class TestWormCursorReconciliation(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.storage = InMemoryLedgerStorage()
        self.pub = InMemoryEventPublisher()
        self.ledger = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _receiver(
        self, *, expected_start_versions: dict[str, int | str] | None = None
    ) -> CheckpointReceiver:
        self.cp = InMemoryCheckpointStorage()
        return CheckpointReceiver(
            storage=self.cp,
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            policy=AllowlistPolicy(
                AllowlistConfig(
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])},
                    expected_start_versions=expected_start_versions or {},
                )
            ),
            attestation_clock_skew_seconds=0.0,
        )

    async def test_concurrent_any_start_reserves_before_first_checkpoint(self) -> None:
        for n in (1, 2):
            await self.ledger.append({"n": n}, actor="a", notes=str(n), stream_key=STREAM)
        await self.ledger.flush()
        first, second = [e.model_dump(mode="json") for e in self.pub.events]
        receiver = self._receiver(expected_start_versions={"*/*/*": "any"})
        sibling = CheckpointReceiver(
            storage=self.cp, key_resolver=receiver._key_resolver, policy=receiver._policy
        )
        write = self.cp.put_checkpoint_if_absent

        async def interleave(record):
            if record.entry.version == 1:
                result = await sibling.handle_event(second)
                self.assertEqual(result.action, "RETRY")
                self.assertIsNone(await sibling.get_cursor(APP, LEDGER, STREAM))
                self.assertIsNone(await sibling.get_checkpoint(APP, LEDGER, STREAM, 2))
            await write(record)

        self.cp.put_checkpoint_if_absent = interleave
        self.assertEqual((await receiver.handle_event(first)).action, "SUCCESS")
        self.assertEqual((await sibling.handle_event(second)).action, "SUCCESS")
        cp = await sibling.get_checkpoint(APP, LEDGER, STREAM, 2)
        self.assertEqual(cp.start_version, 1)
        self.assertIsNotNone(cp.prev_checkpoint_hash)

    async def test_winner_advances_during_baseline_reservation(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="first", stream_key=STREAM)
        await self.ledger.flush()
        event = self.pub.events[0].model_dump(mode="json")

        async def exercise(stage: str) -> None:
            receiver = self._receiver()
            sibling = CheckpointReceiver(
                storage=self.cp, key_resolver=receiver._key_resolver, policy=receiver._policy
            )
            latest = self.cp.get_latest_checkpoint
            put = self.cp.put_cursor

            async def race_before(*sid):
                self.cp.get_latest_checkpoint = latest
                self.assertEqual((await sibling.handle_event(event)).action, "SUCCESS")
                return None

            async def race_after(cursor, etag):
                await put(cursor, etag)
                self.cp.put_cursor = put
                self.assertEqual((await sibling.handle_event(event)).action, "SUCCESS")

            if stage == "before":
                self.cp.get_latest_checkpoint = race_before
            else:
                self.cp.put_cursor = race_after
            self.assertEqual((await receiver.handle_event(event)).action, "RETRY")
            self.assertEqual((await receiver.handle_event(event)).action, "SUCCESS")

        await exercise("before")
        await exercise("after")

    async def test_concurrent_identical_checkpoint_recovered(self) -> None:
        await self.ledger.append({"n": 1}, actor="a", notes="first", stream_key=STREAM)
        await self.ledger.flush()
        event = self.pub.events[0].model_dump(mode="json")
        receiver = self._receiver()
        put = self.cp.put_checkpoint_if_absent

        async def race(record):
            await put(record)
            await put(record)

        self.cp.put_checkpoint_if_absent = race
        result = await receiver.handle_event(event)
        self.assertEqual(
            (result.action, result.detail), ("SUCCESS", "recovered_existing_checkpoint")
        )

    async def test_incompatible_checkpoint_never_promoted(self) -> None:
        for n in (1, 2, 3):
            await self.ledger.append({"n": n}, actor="a", notes=str(n), stream_key=STREAM)
        await self.ledger.flush()
        first, second, third = [e.model_dump(mode="json") for e in self.pub.events]
        source = self._receiver()
        await source.handle_event(first)
        await source.handle_event(second)
        cp = await source.get_checkpoint(APP, LEDGER, STREAM, 2)
        for bad in (
            cp.model_copy(update={"start_version": 2, "prev_checkpoint_hash": None}),
            cp.model_copy(update={"prev_checkpoint_hash": "0" * 64}),
            cp.model_copy(update={"entry": cp.entry.model_copy(update={"prev_hash": "0" * 64})}),
        ):
            receiver = self._receiver()
            await receiver.handle_event(first)
            await self.cp.put_checkpoint_if_absent(bad)
            with self.assertRaises(StorageUnavailableError):
                await receiver.get_cursor(APP, LEDGER, STREAM)
            self.assertNotEqual((await receiver.handle_event(third)).action, "SUCCESS")
            self.assertNotEqual((await receiver.handle_event(second)).action, "SUCCESS")
            cursor, _ = await self.cp.get_cursor(APP, LEDGER, STREAM)
            self.assertEqual(cursor.last_version, 1)

    async def test_deleted_cursor_rebuilt_from_worm_on_next_append(self) -> None:
        for i in range(1, 4):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        ev1, ev2, ev3 = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        self.assertEqual((await rcv.handle_event(ev1)).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(ev2)).action, "SUCCESS")
        cp2 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 2)
        assert cp2 is not None

        # Attacker deletes cursor in mutable receiver-state
        self.cp.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM))
        res_v3 = await rcv.handle_event(ev3)
        self.assertEqual((res_v3.action, res_v3.detail), ("SUCCESS", "checkpoint_created"))
        cp3 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 3)
        assert cp3 is not None
        self.assertEqual(cp3.start_version, 1)
        self.assertEqual(cp3.prev_checkpoint_hash, cp2.checkpoint_hash)

    async def test_deleted_cursor_with_any_pin_blocks_silent_regenesis_on_gap(self) -> None:
        for i in range(1, 6):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver(expected_start_versions={f"{APP}/*/*": "any"})
        await rcv.handle_event(evs[0])
        await rcv.handle_event(evs[1])
        self.cp.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM))

        # v5 arrives with gap v3..v4: must recover cursor at v2 and RETRY, not re-genesis at v5
        res_v5 = await rcv.handle_event(evs[4])
        self.assertEqual((res_v5.action, res_v5.detail), ("RETRY", "version_gap:expected_3_got_5"))
        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual(cursor.last_version, 2)

    async def test_deleted_cursor_replay_restores_tip_and_fork_halts_at_tip(self) -> None:
        for i in range(1, 4):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        for ev in evs:
            await rcv.handle_event(ev)
        self.cp.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM))

        # Replaying v1 must restore cursor to v3 (true WORM tip), not rewind to v1
        res_dup = await rcv.handle_event(evs[0])
        self.assertEqual(
            (res_dup.action, res_dup.detail), ("SUCCESS", "recovered_existing_checkpoint")
        )
        cursor = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cursor is not None
        self.assertEqual(cursor.last_version, 3)

        # Delete cursor again and send a forked v1' -> halts stream with last_version=3
        self.cp.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM))
        fork_pub = InMemoryEventPublisher()
        fork_led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=fork_pub,
        )
        await fork_led.append({"n": 999}, actor="x", notes="fork v1", stream_key=STREAM)
        await fork_led.flush()
        res_fork = await rcv.handle_event(fork_pub.events[0].model_dump(mode="json"))
        self.assertEqual((res_fork.action, res_fork.detail), ("DROP", "fork_detected:v1"))
        halted = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert halted is not None
        self.assertEqual((halted.status, halted.last_version), ("halted", 3))

    async def test_deleted_cursor_still_catches_rollback_via_attestation(self) -> None:
        for i in range(1, 4):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        for ev in evs:
            await rcv.handle_event(ev)

        # Roll back producer storage to v1 AND delete receiver cursor
        self.storage.docs[LEDGER] = [d for d in self.storage.docs[LEDGER] if d["version"] == 1]
        self.cp.cursors.pop(cursor_blob_name(APP, LEDGER, STREAM))
        self.pub.records.clear()

        fresh = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await fresh.publish_head_attestation()
        res = await rcv.handle_event(self.pub.attestations[0].model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        assert res.incident is not None
        self.assertEqual(res.incident.reason, "rollback_detected:attested_v1_checkpointed_v3")
        halted = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert halted is not None
        self.assertEqual(halted.status, "halted")

    async def test_stale_rewound_cursor_fast_forwarded_on_next_append_and_fork(self) -> None:
        for i in range(1, 5):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        for ev in evs[:3]:
            await rcv.handle_event(ev)
        cp3 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 3)
        assert cp3 is not None

        # Simulate restoring mutable receiver-state from an older v1 snapshot
        await rcv.handle_event(evs[0])  # noop ensure v1 exists
        cursor_key = cursor_blob_name(APP, LEDGER, STREAM)
        cp1 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 1)
        assert cp1 is not None
        cur_now, etag_now = await self.cp.get_cursor(APP, LEDGER, STREAM)
        assert cur_now is not None and etag_now is not None
        stale_v1 = cur_now.model_copy(
            update={
                "last_version": 1,
                "last_entry_hash": cp1.entry_hash,
                "last_checkpoint_hash": cp1.checkpoint_hash,
            }
        )
        self.cp.cursors[cursor_key] = (stale_v1.model_dump_json(), etag_now)

        # v4 arrives: fast-forwards cursor to v3 in WORM and accepts v4 chained onto cp3
        res_v4 = await rcv.handle_event(evs[3])
        self.assertEqual((res_v4.action, res_v4.detail), ("SUCCESS", "checkpoint_created"))
        cp4 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 4)
        assert cp4 is not None
        self.assertEqual(cp4.prev_checkpoint_hash, cp3.checkpoint_hash)

        # Rewind cursor to v1 again and send a forked v2' -> halts at true WORM tip (v4)
        _, etag_v4 = await self.cp.get_cursor(APP, LEDGER, STREAM)
        assert etag_v4 is not None
        self.cp.cursors[cursor_key] = (stale_v1.model_dump_json(), etag_v4)

        fork_pub = InMemoryEventPublisher()
        fork_led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=fork_pub,
        )
        await fork_led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await fork_led.append({"n": 222}, actor="x", notes="fork v2", stream_key=STREAM)
        await fork_led.flush()
        res_fork = await rcv.handle_event(fork_pub.events[1].model_dump(mode="json"))
        self.assertEqual((res_fork.action, res_fork.detail), ("DROP", "fork_detected:v2"))
        halted = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert halted is not None
        self.assertEqual((halted.status, halted.last_version), ("halted", 4))

    async def test_rewound_cursor_plus_producer_rollback_still_caught_by_attestation(self) -> None:
        for i in range(1, 4):
            await self.ledger.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await self.ledger.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        rcv = self._receiver()
        for ev in evs:
            await rcv.handle_event(ev)

        # Roll back producer storage to v1 AND overwrite receiver cursor back to v1
        self.storage.docs[LEDGER] = [d for d in self.storage.docs[LEDGER] if d["version"] == 1]
        cursor_key = cursor_blob_name(APP, LEDGER, STREAM)
        cp1 = await rcv.get_checkpoint(APP, LEDGER, STREAM, 1)
        cur_now, etag_now = await self.cp.get_cursor(APP, LEDGER, STREAM)
        assert cp1 is not None and cur_now is not None and etag_now is not None
        stale_v1 = cur_now.model_copy(
            update={
                "last_version": 1,
                "last_entry_hash": cp1.entry_hash,
                "last_checkpoint_hash": cp1.checkpoint_hash,
            }
        )
        self.cp.cursors[cursor_key] = (stale_v1.model_dump_json(), etag_now)
        self.pub.records.clear()

        fresh = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await fresh.publish_head_attestation()
        res = await rcv.handle_event(self.pub.attestations[0].model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        assert res.incident is not None
        self.assertEqual(res.incident.reason, "rollback_detected:attested_v1_checkpointed_v3")
        halted = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert halted is not None
        self.assertEqual((halted.status, halted.last_version), ("halted", 3))


class TestKeyVaultHostAllowlist(unittest.TestCase):
    def test_disallowed_host_never_contacted(self) -> None:
        contacted: list[str] = []

        def factory(vault_url: str) -> object:
            contacted.append(vault_url)
            raise AssertionError("must not create a client for a disallowed host")

        resolver = AzureKeyVaultKeyResolver(
            key_client_factory=factory, allowed_vault_hosts=["good.vault.azure.net"]
        )
        with self.assertRaises(KeyNotFoundError):
            asyncio.run(resolver.get_public_key("https://10.0.0.5/keys/k/v1"))
        self.assertEqual(contacted, [])


class TestJcsAndIdentifierAndKeyHardening(unittest.IsolatedAsyncioTestCase):
    async def test_non_canonical_event_drops_cleanly_without_500(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            pub = InMemoryEventPublisher()
            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
            await led.flush()
            ev = copy.deepcopy(pub.events[0].model_dump(mode="json"))
            ev["entry"]["payload"] = {"big": 1 << 60}

            rcv = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem}),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[signer.key_id])}
                    )
                ),
            )
            res = await rcv.handle_event(ev)
            self.assertEqual((res.action, res.detail), ("DROP", "non_canonical_payload"))
            self.assertIsNone(await rcv.get_cursor(APP, LEDGER, STREAM))

            # Deeply nested payload also drops cleanly
            deep: object = 1
            for _ in range(70):
                deep = {"x": deep}
            ev["entry"]["payload"] = {"deep": deep}
            res_deep = await rcv.handle_event(ev)
            self.assertEqual((res_deep.action, res_deep.detail), ("DROP", "non_canonical_payload"))

    async def test_identifier_hygiene_and_mongo_injection_blocked(self) -> None:
        from dapr_ledger.mongo import MongoLedgerStorage

        self.assertEqual(encode_storage_segment("."), "%2E")
        self.assertEqual(encode_storage_segment(".."), "%2E%2E")

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            st = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()

            for bad_app in (".", "..", "a/b", "bad$app", "x" * 129, "app\n"):
                with self.assertRaises(ValueError):
                    Ledger(
                        app_id=bad_app,
                        ledger_id=LEDGER,
                        stream_key="stream_key",
                        storage=st,
                        signer=signer,
                        publisher=pub,
                    )
            for bad_ledger in (".", "..", "a/b", "system.users", "bad$ldg"):
                with self.assertRaises(ValueError):
                    Ledger(
                        app_id=APP,
                        ledger_id=bad_ledger,
                        stream_key="stream_key",
                        storage=st,
                        signer=signer,
                        publisher=pub,
                    )

            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=st,
                signer=signer,
                publisher=pub,
            )
            for bad_stream in (".", "..", "a/b", "bad$stream", "s" * 129):
                with self.assertRaises(ValueError):
                    await led.append({"n": 1}, actor="a", notes="v1", stream_key=bad_stream)
                with self.assertRaises(ValueError):
                    await led.get_latest(bad_stream)

            class _NeverCalledDB:
                def __getitem__(self, _name: str) -> object:
                    raise AssertionError("DB must not be touched for invalid identifiers")

            mongo = MongoLedgerStorage(_NeverCalledDB())
            with self.assertRaises(ValueError):
                await mongo.list_stream_keys("system.indexes")
            with self.assertRaises(ValueError):
                await mongo.get_latest(LEDGER, {"$ne": ""})  # type: ignore[arg-type]

    async def test_local_key_id_full_sha256_mode_0600_and_no_stem_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "prod.pem"
            pub_dir = Path(tmp) / "pub"
            pub_path = pub_dir / "prod.pub.pem"
            signer = LocalSigner(key_path, public_key_export_path=pub_path)
            self.assertEqual(len(signer.key_id), len("local-es256-") + 64)
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

            resolver = LocalPemKeyResolver(key_path=pub_dir)
            # Directory scan resolves by cryptographic key_id, never by filename stem
            self.assertIsNotNone(await resolver.get_public_key(signer.key_id))
            with self.assertRaises(KeyNotFoundError):
                await resolver.get_public_key("prod.pub")


if __name__ == "__main__":
    unittest.main()
