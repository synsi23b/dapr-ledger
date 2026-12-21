from __future__ import annotations

import asyncio
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

import httpx2
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateLedgerStorage,
    Ledger,
    LedgerRollbackError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.azure import AzureBlobCheckpointStorage  # noqa: E402
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    HeadAttestationData,
    HeadAttestationEvent,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import canonical_attestation_digest, canonical_entry_digest  # noqa: E402


class _SamplePayload(BaseModel):
    stream_key: str = "s1"
    rps: int


class _OtherPayload(BaseModel):
    stream_key: str = "s1"
    flag: bool


class _TamperableStorage(InMemoryLedgerStorage):
    def tamper_doc(self, ledger_id: str, index: int, **updates: object) -> None:
        self.docs[ledger_id][index].update(updates)

    def clear_stream(self, ledger_id: str, stream_key: str) -> None:
        self.docs[ledger_id] = [
            d for d in self.docs.get(ledger_id, []) if d.get("stream_key") != stream_key
        ]


class TestAuditedBugFixes(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.storage = _TamperableStorage()
        self.pub = InMemoryEventPublisher()
        self.cp_storage = InMemoryCheckpointStorage()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _receiver(self, *, skew: float = 0.0) -> CheckpointReceiver:
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "svc": AppAllowlistEntry(ledgers=["cfg"], key_ids=[self.signer.key_id]),
                },
                expected_start_versions={"svc/*/*": 1},
            )
        )
        resolver = LocalPemKeyResolver(inline_pems={self.signer.key_id: self.signer.public_pem})
        return CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=resolver,
            policy=policy,
            attestation_clock_skew_seconds=skew,
        )

    async def test_bug1_empty_ledger_and_deleted_stream_detection(self) -> None:
        led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        rcv = self._receiver(skew=0.0)

        # Brand-new empty ledger still emits 1 signed attestation and checks cleanly
        self.assertEqual(await led.publish_head_attestation(), 1)
        empty_att = self.pub.attestations[-1]
        self.assertEqual(empty_att.attestation.heads, [])
        self.assertEqual(empty_att.attestation.chunk_index, 0)
        self.assertEqual(empty_att.attestation.total_chunks, 1)
        res_empty = await rcv.handle_event(empty_att.model_dump(mode="json"))
        self.assertEqual(
            (res_empty.action, res_empty.detail), ("SUCCESS", "attestation_checked:empty")
        )

        # Populate three streams and checkpoint them
        for sk in ("s1", "s2", "s3"):
            await led.append({"n": 1}, actor="alice", notes="v1", stream_key=sk)
        await led.append({"n": 2}, actor="alice", notes="v2", stream_key="s1")
        await led.flush()
        for ev in self.pub.events:
            res = await rcv.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")

        # Delete stream s1 completely from producer storage and attest from a fresh node
        self.storage.clear_stream("cfg", "s1")
        fresh = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await fresh.publish_head_attestation()
        res_missing = await rcv.handle_event(self.pub.attestations[-1].model_dump(mode="json"))
        self.assertEqual(res_missing.action, "DROP")
        assert res_missing.incident is not None
        self.assertEqual(
            res_missing.incident.reason,
            "rollback_detected:attested_missing_checkpointed_v2",
        )
        self.assertEqual((await rcv.get_cursor("svc", "cfg", "s1")).status, "halted")
        self.assertEqual((await rcv.get_cursor("svc", "cfg", "s2")).status, "active")

        # Multi-chunk attestation: deleting s2 detected only after all chunks arrive
        self.storage.clear_stream("cfg", "s2")
        # s1 (halted) and s2 (deleted) absent; add s4, s5 so 3 active streams split across 2 chunks
        await fresh.append({"n": 1}, actor="alice", notes="v1", stream_key="s4")
        await fresh.append({"n": 1}, actor="alice", notes="v1", stream_key="s5")
        await fresh.flush()
        for ev in self.pub.events[-2:]:
            await rcv.handle_event(ev.model_dump(mode="json"))
        self.pub.records.clear()

        self.assertEqual(await fresh.publish_head_attestation(max_streams_per_event=2), 2)
        chunk0, chunk1 = self.pub.attestations
        r0 = await rcv.handle_event(chunk0.model_dump(mode="json"))
        self.assertEqual(r0.action, "SUCCESS")
        self.assertEqual((await rcv.get_cursor("svc", "cfg", "s2")).status, "active")
        r1 = await rcv.handle_event(chunk1.model_dump(mode="json"))
        self.assertEqual(r1.action, "DROP")
        self.assertEqual((await rcv.get_cursor("svc", "cfg", "s2")).status, "halted")

        # Full collection wipe emits empty attestation -> halts remaining streams (s3, s4, s5)
        self.storage.docs["cfg"].clear()
        self.pub.records.clear()
        with self.assertRaises(LedgerRollbackError):
            await fresh.publish_head_attestation()
        res_wiped = await rcv.handle_event(self.pub.attestations[-1].model_dump(mode="json"))
        self.assertEqual(res_wiped.action, "DROP")
        for sk in ("s3", "s4", "s5"):
            self.assertEqual((await rcv.get_cursor("svc", "cfg", sk)).status, "halted")

        # Invalid chunk counts rejected cleanly without halting
        bad_chunk = chunk0.model_dump(mode="json")
        bad_chunk["attestation"]["chunk_index"] = 2
        res_bad_chunk = await rcv.handle_event(bad_chunk)
        self.assertEqual(
            (res_bad_chunk.action, res_bad_chunk.detail),
            ("DROP", "attestation_rejected:invalid_attestation_chunks"),
        )

    async def test_bug1_legacy_attestation_without_chunk_fields_still_verifies(self) -> None:
        led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        rcv = self._receiver(skew=0.0)
        await led.append({"n": 1}, actor="alice", notes="v1", stream_key="s1")
        await led.flush()
        await rcv.handle_event(self.pub.events[0].model_dump(mode="json"))

        data = HeadAttestationData(
            app_id="svc",
            ledger_id="cfg",
            ledger_module_version="0.1.0",
            attested_at="2099-01-01T00:00:00Z",
            heads=[],
        )
        digest = canonical_attestation_digest(data)
        sig = base64.b64encode(await self.signer.sign(digest)).decode("ascii")
        legacy_event = HeadAttestationEvent(
            event_id=digest.hex(),
            attestation=data,
            attestation_hash=digest.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=sig,
        ).model_dump(mode="json")
        del legacy_event["attestation"]["chunk_index"]
        del legacy_event["attestation"]["total_chunks"]

        res = await rcv.handle_event(legacy_event)
        self.assertEqual(res.action, "DROP")
        self.assertEqual((await rcv.get_cursor("svc", "cfg", "s1")).status, "halted")

    async def test_bug2_notes_limit_retry_resilience_and_get_latest_safety(self) -> None:
        led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        # Front-door append rejects > 500 char notes before storage/signing
        with self.assertRaises(ValueError):
            await led.append({"ok": True}, actor="alice", notes="x" * 501, stream_key="s1")
        self.assertEqual(self.storage.docs.get("cfg", []), [])
        self.assertEqual(self.pub.events, [])

        class _FlakyPub(InMemoryEventPublisher):
            async def publish(self, topic: str, event: object) -> None:
                raise RuntimeError("offline")

        deferred_led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=_FlakyPub(),
        )
        await deferred_led.append({"ok": True}, actor="alice", notes="valid", stream_key="s1")
        await deferred_led.append({"ok": True}, actor="alice", notes="valid", stream_key="s2")
        # Corrupt s1 unpublished doc so stored_entry_to_event fails; s2 must still drain cleanly
        self.storage.tamper_doc("cfg", 0, timestamp="not-a-timestamp")
        self.assertFalse(await led.flush())
        remaining = await self.storage.list_unpublished("cfg")
        self.assertEqual([e.stream_key for e in remaining], ["s1"])  # type: ignore[union-attr]

        # Corrupt notes length in storage -> verify_chain & get_latest raise LedgerTamperedError
        self.storage.clear_stream("cfg", "s1")
        self.storage.clear_stream("cfg", "s2")
        await led.append({"ok": True}, actor="alice", notes="v1", stream_key="s3")
        self.storage.tamper_doc("cfg", 0, notes="y" * 501)
        with self.assertRaises(LedgerTamperedError) as ctx:
            await led.get_latest("s3")
        self.assertIn("v1:notes_missing_or_invalid", ctx.exception.reasons)
        self.assertIn("v1:invalid_entry_envelope", ctx.exception.reasons)
        with self.assertRaises(LedgerTamperedError):
            await led.get_history("s3")

    async def test_bug3_verify_all_and_list_streams_typed_and_corruption_safe(self) -> None:
        led: Ledger[_SamplePayload] = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
            schema=_SamplePayload,
        )
        await led.append(_SamplePayload(rps=42), actor="alice", notes="v1", stream_key="good")
        await led.append(
            _SamplePayload(rps=10), actor="alice", notes="v1", stream_key="bad-payload"
        )
        await led.append(_SamplePayload(rps=20), actor="alice", notes="v1", stream_key="bad-meta")

        listed = {s.stream_key: s for s in await led.list_streams()}
        self.assertIsInstance(listed["good"].payload, _SamplePayload)
        self.assertEqual(listed["good"].payload.rps, 42)

        # Corrupt bad-payload and bad-meta docs in storage
        self.storage.tamper_doc("cfg", 1, payload="not-a-dict")
        self.storage.tamper_doc("cfg", 2, timestamp=None, version="corrupt", actor=None)

        listed_after = {s.stream_key: s for s in await led.list_streams()}
        self.assertEqual(listed_after["bad-payload"].payload, "not-a-dict")
        self.assertIsNone(listed_after["bad-meta"].latest_version)

        verified = {s.stream_key: s for s in await led.verify_all()}
        self.assertEqual(verified["good"].status, "valid")
        self.assertIsInstance(verified["good"].payload, _SamplePayload)
        self.assertEqual(verified["bad-payload"].status, "tampered")
        self.assertEqual(verified["bad-meta"].status, "tampered")

        # verify_all() warms _known_heads (even from a fresh Ledger instance)
        fresh: Ledger[_SamplePayload] = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
            schema=_SamplePayload,
        )
        await fresh.verify_all()
        self.storage.clear_stream("cfg", "good")
        with self.assertRaises(LedgerRollbackError):
            await fresh.get_latest("good")
        wiped_summary = {s.stream_key: s for s in await fresh.verify_all()}["good"]
        self.assertEqual(wiped_summary.status, "tampered")
        self.assertIn("rollback:known_v1_got_empty", wiped_summary.tamper_reasons)

    async def test_bug4_timestamps_naive_invalid_and_equivalence(self) -> None:
        led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        rcv = self._receiver(skew=0.0)
        await led.append({"n": 1}, actor="alice", notes="v1", stream_key="s1")
        await led.flush()
        ev1 = self.pub.events[0].model_dump(mode="json")
        self.assertEqual((await rcv.handle_event(ev1)).action, "SUCCESS")

        # Equivalent duplicate using +00:00 instead of Z (same canonical digest & entry_hash)
        dup = json.loads(json.dumps(ev1))
        dup["entry"]["timestamp"] = dup["entry"]["timestamp"].replace("Z", "+00:00")
        res_dup = await rcv.handle_event(dup)
        self.assertEqual((res_dup.action, res_dup.detail), ("SUCCESS", "duplicate_accepted"))

        # Naive ISO timestamp + signed v2 -> rollback check does not crash with TypeError
        v2_naive_entry = {
            "app_id": "svc",
            "ledger_id": "cfg",
            "ledger_module_version": "0.1.0",
            "stream_key": "s1",
            "version": 2,
            "actor": "alice",
            "notes": "v2 naive",
            "timestamp": "2026-12-12T12:00:00",
            "prev_hash": ev1["entry_hash"],
            "payload": {"n": 2},
        }
        d2 = canonical_entry_digest(v2_naive_entry)
        sig2 = base64.b64encode(await self.signer.sign(d2)).decode("ascii")
        ev2_naive = {
            "event_type": "ledger_entry_appended",
            "event_version": 1,
            "event_id": d2.hex(),
            "entry": v2_naive_entry,
            "entry_hash": d2.hex(),
            "key_id": self.signer.key_id,
            "algorithm": "ES256",
            "signature": sig2,
        }
        res2 = await rcv.handle_event(ev2_naive)
        self.assertEqual(res2.action, "SUCCESS")

        naive_att_data = HeadAttestationData(
            app_id="svc",
            ledger_id="cfg",
            ledger_module_version="0.1.0",
            attested_at="2026-12-12T12:05:00",
            heads=[{"stream_key": "s1", "version": 1, "entry_hash": ev1["entry_hash"]}],
        )
        ad = canonical_attestation_digest(naive_att_data)
        asig = base64.b64encode(await self.signer.sign(ad)).decode("ascii")
        naive_att = HeadAttestationEvent(
            event_id=ad.hex(),
            attestation=naive_att_data,
            attestation_hash=ad.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=asig,
        ).model_dump(mode="json")
        res_att = await rcv.handle_event(naive_att)
        self.assertEqual(res_att.action, "DROP")
        assert res_att.incident is not None
        self.assertEqual(res_att.incident.reason, "rollback_detected:attested_v1_checkpointed_v2")

        # Invalid timestamp rejected upfront
        bad_att = json.loads(json.dumps(naive_att))
        bad_att["attestation"]["attested_at"] = "not-a-date"
        res_bad_att = await rcv.handle_event(bad_att)
        self.assertEqual(
            (res_bad_att.action, res_bad_att.detail),
            ("DROP", "attestation_rejected:invalid_attested_at"),
        )

        bad_ev = json.loads(json.dumps(ev1))
        bad_ev["entry"]["timestamp"] = "not-a-date"
        res_bad_ev = await rcv.handle_event(bad_ev)
        self.assertEqual(res_bad_ev.action, "DROP")
        assert res_bad_ev.incident is not None
        self.assertEqual(res_bad_ev.incident.reason, "invalid_timestamp")

    async def test_bug5_bulk_get_errors_and_dapr_state_head_corruption(self) -> None:
        # DaprHttpClient.state_bulk_get raises StorageUnavailableError on per-key error
        def _bulk_err_handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=[{"key": "k1", "error": "backend timeout"}])

        http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_bulk_err_handler),
        )
        with self.assertRaises(StorageUnavailableError):
            await http.state_bulk_get("statestore", ["k1"])
        await http.close()

        # Inflated head version (100_000_000) stops early & triggers LedgerTamperedError
        sidecar = FakeDaprSidecar()
        async with DaprStateLedgerStorage("statestore", transport=sidecar.transport()) as storage:
            led = Ledger(
                app_id="svc",
                ledger_id="cfg",
                stream_key="stream_key",
                storage=storage,
                signer=self.signer,
                publisher=NullPublisher(),
            )
            await led.append({"n": 1}, actor="alice", notes="v1", stream_key="s1")
            hkey = storage._head_key("cfg", "s1")
            sidecar.items[hkey] = ({"version": 100_000_000, "entry_hash": "x"}, 2)
            req_before = len(sidecar.requests)
            with self.assertRaises(LedgerTamperedError):
                await led.get_history("s1")
            # Stops after 1-2 chunks (<= 5 requests), never 200,000 chunks
            self.assertLess(len(sidecar.requests) - req_before, 5)
            with self.assertRaises(LedgerTamperedError):
                await led.get_latest("s1")

            # Non-int corrupted head version -> LedgerTamperedError, not ValueError/KeyError
            sidecar.items[hkey] = ({"version": "bad", "entry_hash": "x"}, 3)
            with self.assertRaises(LedgerTamperedError):
                await led.get_latest("s1")
            with self.assertRaises(LedgerTamperedError):
                await led.get_history("s1")

    async def test_footgun6_per_stream_lock_serializes_concurrent_appends(self) -> None:
        led = Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        entries = await asyncio.gather(
            *(
                led.append({"i": i}, actor="alice", notes=f"n{i}", stream_key="hot-stream")
                for i in range(10)
            )
        )
        self.assertEqual(sorted(e.version for e in entries), list(range(1, 11)))
        self.assertEqual(len(await led.get_history("hot-stream")), 10)
        self.assertEqual(len(led._stream_locks), 0)

    async def test_footgun7_runtime_shares_ledger_instance_and_rejects_conflicts(self) -> None:
        rt = LedgerRuntime.create(
            app_id="svc",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        untyped = rt.get_ledger("cfg", stream_key="stream_key")
        typed = rt.get_ledger("cfg", schema=_SamplePayload)
        again = rt.get_ledger("cfg")
        self.assertIs(untyped, typed)
        self.assertIs(typed, again)
        self.assertIs(typed.schema, _SamplePayload)

        with self.assertRaises(ValueError):
            rt.get_ledger("cfg", schema=_OtherPayload)
        with self.assertRaises(ValueError):
            rt.get_ledger("cfg", topic="other-topic")

        await typed.append(_SamplePayload(rps=10), actor="alice", notes="v1")
        self.storage.clear_stream("cfg", "s1")
        # Background untyped lookup shares _known_heads
        with self.assertRaises(LedgerRollbackError):
            await again.publish_head_attestation()

    async def test_footgun9_azure_lists_download_concurrently(self) -> None:
        active = 0
        max_active = 0

        class _ConcurrentBlobClient:
            def __init__(self, data: bytes) -> None:
                self._data = data

            async def download_blob(self):
                nonlocal active, max_active
                active += 1
                max_active = max(max_active, active)
                await asyncio.sleep(0.02)
                active -= 1
                data = self._data

                class _Stream:
                    async def readall(self) -> bytes:
                        return data

                return _Stream()

        class _FakeService:
            def __init__(self, blobs: dict[str, bytes]) -> None:
                self._blobs = blobs

            def get_container_client(self, _name: str):
                blobs = self._blobs

                class _Container:
                    async def list_blobs(self, *, name_starts_with: str = ""):
                        for name in sorted(blobs):
                            if name.startswith(name_starts_with):
                                yield SimpleNamespace(name=name)

                return _Container()

            def get_blob_client(self, _container: str, blob_name: str):
                return _ConcurrentBlobClient(self._blobs[blob_name])

        blobs: dict[str, bytes] = {}
        for i in range(6):
            cur = StreamCursor(
                app_id="svc",
                ledger_id="cfg",
                stream_key=f"s-{5 - i}",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                updated_at="2026-12-12T00:00:00Z",
            )
            blobs[f"cursors/svc/cfg/s-{5 - i}.json"] = cur.model_dump_json().encode()
            inc = SecurityIncident(
                incident_id=f"id-{i}",
                detected_at=f"2026-12-12T00:00:0{i}Z",
                reason="test",
                raw_event={},
            )
            blobs[f"incidents/2026-12-12T00-00-0{i}Z_id-{i}.json"] = inc.model_dump_json().encode()

        az = AzureBlobCheckpointStorage(blob_service_client=_FakeService(blobs))
        cursors = await az.list_cursors()
        self.assertGreater(max_active, 1)
        self.assertEqual([c.stream_key for c in cursors], [f"s-{i}" for i in range(6)])

        max_active = 0
        incidents = await az.list_incidents(limit=4)
        self.assertGreater(max_active, 1)
        self.assertEqual([i.incident_id for i in incidents], ["id-5", "id-4", "id-3", "id-2"])


class _CountingLedgerStorage(_TamperableStorage):
    def __init__(self) -> None:
        super().__init__()
        self.history_calls: list[tuple[str, int, int]] = []

    async def get_history(self, ledger_id: str, stream_key: str, *, min_version: int = 1):
        docs = await super().get_history(ledger_id, stream_key, min_version=min_version)
        self.history_calls.append((stream_key, min_version, len(docs)))
        return docs


class TestIncrementalGetLatest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.signer = LocalSigner(Path(self._tmp.name) / "k.pem")
        self.storage = _CountingLedgerStorage()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _new_ledger(self) -> Ledger:
        return Ledger(
            app_id="svc",
            ledger_id="cfg",
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=NullPublisher(),
        )

    async def test_cold_vs_warm_and_delta_reads(self) -> None:
        writer = self._new_ledger()
        for i in range(50):
            await writer.append({"i": i}, actor="alice", notes=f"n{i}", stream_key="long")

        # Local genesis appends advance _verified_heads -> get_latest reads 1 doc (v50)
        self.storage.history_calls.clear()
        self.assertEqual((await writer.get_latest("long")).version, 50)
        self.assertEqual(self.storage.history_calls, [("long", 50, 1)])

        # Fresh/cold Ledger replays v1..v50 once, then subsequent calls read O(1) / O(delta)
        cold = self._new_ledger()
        self.storage.history_calls.clear()
        self.assertEqual((await cold.get_latest("long")).version, 50)
        self.assertEqual(self.storage.history_calls, [("long", 1, 50)])

        self.storage.history_calls.clear()
        self.assertEqual((await cold.get_latest("long")).version, 50)
        self.assertEqual(self.storage.history_calls, [("long", 50, 1)])

        # Writer appends v51..v53; reader verifies only 50..53 (4 docs), then 53 (1 doc)
        for i in range(50, 53):
            await writer.append({"i": i}, actor="alice", notes=f"n{i}", stream_key="long")
        self.storage.history_calls.clear()
        self.assertEqual((await cold.get_latest("long")).version, 53)
        self.assertEqual(self.storage.history_calls, [("long", 50, 4)])

        self.storage.history_calls.clear()
        self.assertEqual((await cold.get_latest("long")).version, 53)
        self.assertEqual(self.storage.history_calls, [("long", 53, 1)])

    async def test_cold_or_gapped_append_never_skips_unverified_prefix(self) -> None:
        seed = self._new_ledger()
        await seed.append({"v": 1}, actor="alice", notes="v1", stream_key="s1")
        await seed.append({"v": 2}, actor="alice", notes="v2", stream_key="s1")
        # Tamper v1 (non-head): cold writer verifies head v2 to append v3,
        # but must NOT establish _verified_heads because v1 was never verified.
        self.storage.tamper_doc("cfg", 0, notes="TAMPERED_V1")

        cold_writer = self._new_ledger()
        await cold_writer.append({"v": 3}, actor="bob", notes="v3", stream_key="s1")
        self.storage.history_calls.clear()
        with self.assertRaises(LedgerTamperedError) as ctx:
            await cold_writer.get_latest("s1")
        self.assertIn("v1:entry_hash_mismatch", ctx.exception.reasons)
        self.assertEqual(self.storage.history_calls[0][1], 1)

        # Tampered head v2 blocks append() itself before signing v3
        node_a = self._new_ledger()
        node_b = self._new_ledger()
        await node_a.append({"v": 1}, actor="a", notes="v1", stream_key="s2")
        await node_b.append({"v": 2}, actor="b", notes="v2", stream_key="s2")
        v2_idx = len(self.storage.docs["cfg"]) - 1
        self.storage.tamper_doc("cfg", v2_idx, notes="TAMPERED_V2")
        with self.assertRaises(LedgerTamperedError) as app_ctx:
            await node_a.append({"v": 3}, actor="a", notes="v3", stream_key="s2")
        self.assertTrue(
            any(r.startswith("v2:entry_hash_mismatch") for r in app_ctx.exception.reasons)
        )
        with self.assertRaises(LedgerTamperedError) as ctx2:
            await node_a.get_latest("s2")
        self.assertTrue(any(r.startswith("v2:entry_hash_mismatch") for r in ctx2.exception.reasons))

    async def test_warm_anchor_detects_tamper_rollback_and_fork(self) -> None:
        led = self._new_ledger()
        await led.append({"v": 1}, actor="a", notes="v1", stream_key="s")
        await led.append({"v": 2}, actor="a", notes="v2", stream_key="s")
        self.assertEqual((await led.get_latest("s")).version, 2)

        # Rollback (delete v2)
        saved_v2 = dict(self.storage.docs["cfg"][1])
        del self.storage.docs["cfg"][1]
        with self.assertRaises(LedgerRollbackError) as rb_ctx:
            await led.get_latest("s")
        self.assertIn("rollback:known_v2_got_v1", rb_ctx.exception.reasons)

        # Validly signed fork v2' at anchor v2
        forker = self._new_ledger()
        await forker.append({"v": 999}, actor="b", notes="forked-v2", stream_key="s")
        with self.assertRaises(LedgerRollbackError) as fk_ctx:
            await led.get_latest("s")
        self.assertIn("fork:known_v2_hash_changed", fk_ctx.exception.reasons)

        # Restore v2 then tamper v2 in-place
        self.storage.docs["cfg"][1] = saved_v2
        self.storage.tamper_doc("cfg", 1, notes="TAMPERED_HEAD")
        with self.assertRaises(LedgerTamperedError) as tp_ctx:
            await led.get_latest("s")
        self.assertIn("v2:entry_hash_mismatch", tp_ctx.exception.reasons)

    async def test_dapr_state_incremental_bulk_get_requests_single_key(self) -> None:
        sidecar = FakeDaprSidecar()
        async with DaprStateLedgerStorage("statestore", transport=sidecar.transport()) as st:
            led = Ledger(
                app_id="svc",
                ledger_id="cfg",
                stream_key="stream_key",
                storage=st,
                signer=self.signer,
                publisher=NullPublisher(),
            )
            for i in range(20):
                await led.append({"i": i}, actor="alice", notes=f"n{i}", stream_key="s")

            cold = Ledger(
                app_id="svc",
                ledger_id="cfg",
                stream_key="stream_key",
                storage=st,
                signer=self.signer,
                publisher=NullPublisher(),
            )
            sidecar.requests.clear()
            await cold.get_latest("s")
            cold_bulk = [
                b for _, u, _, b in sidecar.requests if httpx2.URL(u).path.endswith("/bulk")
            ]
            self.assertEqual(len(cold_bulk[0]["keys"]), 20)

            sidecar.requests.clear()
            await cold.get_latest("s")
            warm_bulk = [
                b for _, u, _, b in sidecar.requests if httpx2.URL(u).path.endswith("/bulk")
            ]
            self.assertEqual(len(warm_bulk[0]["keys"]), 1)


if __name__ == "__main__":
    unittest.main()
