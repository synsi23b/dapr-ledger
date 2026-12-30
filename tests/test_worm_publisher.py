from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_azure import (  # noqa: E402
    FakeBlobServiceClient,
    ResourceExistsError,
    ResourceModifiedError,
)
from _fake_dapr import FakeDaprSidecar  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
    verify_checkpoint_chain,
    verify_stream_checkpoints,
    verify_worm_azure_blob,
    verify_worm_jsonl,
)
from dapr_ledger._reconcile_eval import check_ahead_policy  # noqa: E402
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import PreconditionFailedError, StorageUnavailableError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    StreamCursor,
)
from dapr_ledger.reconcile import async_main  # noqa: E402
from dapr_ledger.reconcile_io import (  # noqa: E402
    DaprStateWormSpec,
    GateTransports,
    ReconcileGateConfig,
    open_gate_resources,
)
from dapr_ledger.storage import checkpoint_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import InMemoryWatermarkStore  # noqa: E402
from dapr_ledger.worm import (  # noqa: E402
    DEFAULT_WORM_KEY_PREFIX,
    direct_event_to_checkpoint,
    parse_worm_record,
    probe_full_stream,
    worm_state_key,
)
from dapr_ledger.worm_publisher import (  # noqa: E402
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    FileWormPublisher,
    InMemoryWormPublisher,
    events_equivalent,
)
from dapr_ledger.worm_readers import (  # noqa: E402
    DaprStateWormReader,
    FileWormReader,
    decode_dapr_state_event,
    verify_worm_dapr_state,
)


class HttpResponseError(Exception):
    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


def _fake_attestation(app_id: str = "app1", ledger_id: str = "orders") -> HeadAttestationEvent:
    return HeadAttestationEvent(
        event_id="att-1",
        attestation=HeadAttestationData(
            app_id=app_id,
            ledger_id=ledger_id,
            ledger_module_version="0.4.1",
            attested_at="2026-12-24T00:00:00Z",
            heads=[],
        ),
        attestation_hash="a" * 64,
        key_id="k1",
        algorithm="ES256",
        signature=base64.b64encode(b"\x01" * 64).decode(),
    )


async def _make_events(
    signer: LocalSigner,
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_counts: dict[str, int] | None = None,
    seq_offset: int = 0,
) -> tuple[list[LedgerEntryAppendedEvent], InMemoryLedgerStorage]:
    counts = stream_counts or {"s1": 3}
    pub = InMemoryEventPublisher()
    store = InMemoryLedgerStorage()
    ledger = Ledger(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key="stream_key",
        storage=store,
        signer=signer,
        publisher=pub,
    )
    for sk, count in counts.items():
        for i in range(1, count + 1):
            await ledger.append(
                {"seq": i + seq_offset}, actor="tester", notes=f"v{i}", stream_key=sk
            )
    await ledger.flush()
    return pub.events, store


class TestWormPublisherHelpers(unittest.TestCase):
    def test_worm_state_key_and_validation(self) -> None:
        self.assertEqual(
            worm_state_key("pfx", "app1", "orders", "s1", 7),
            "pfx:app1:orders:s1:0000000007",
        )
        self.assertEqual(
            worm_state_key("", "app1", "orders", "s1", 1),
            "app1:orders:s1:0000000001",
        )
        for bad_ver in (0, -1, True, "1"):
            with self.assertRaises(ValueError):
                worm_state_key("pfx", "app1", "orders", "s1", bad_ver)  # type: ignore[arg-type]

    def test_parse_worm_record_rejects_bad_types_and_hybrid(self) -> None:
        with self.assertRaises(ValueError):
            parse_worm_record(123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            parse_worm_record("[]")
        with self.assertRaises(ValidationError):
            parse_worm_record({"event_type": "ledger_entry_appended", "checkpoint_hash": "abc"})


class TestAzureBlobWormPublisher(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_validation_and_lifecycle_with_background_worker(self) -> None:
        with self.assertRaises(ValueError):
            AzureBlobWormPublisher(container_name="  ", blob_service_client=FakeBlobServiceClient())

        service = FakeBlobServiceClient()
        async with AzureBlobWormPublisher(
            container_name="worm", blob_service_client=service
        ) as pub:
            await pub.ensure_container()
            await pub.ensure_container()  # idempotent ResourceExistsError
            await pub.publish("ignored", _fake_attestation())
            self.assertEqual(service.containers["worm"], {})

            store = InMemoryLedgerStorage()
            runtime = LedgerRuntime.create(
                storage=store,
                signer=self.signer,
                app_id="app1",
                publisher=pub,
                background_worker=True,
                outbox_interval=0.05,
                attest_interval=None,
            )
            try:
                ledger = runtime.get_ledger("orders", stream_key="stream_key")
                await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
                await ledger.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
                for _ in range(40):
                    if not await store.list_unpublished("orders"):
                        break
                    await asyncio.sleep(0.02)
                self.assertEqual(await store.list_unpublished("orders"), [])
            finally:
                await runtime.close()
        self.assertFalse(service.closed)  # injected client not closed

        report = await verify_worm_azure_blob(
            checkpoints_container="worm",
            blob_service_client=service,
            key_resolver=self.resolver,
            policy=self.policy,
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_records, 2)
        self.assertIsNone(report.streams[0].last_checkpoint_hash)

    async def test_conflict_handling_and_errors(self) -> None:
        events, _ = await _make_events(self.signer, stream_counts={"s1": 1})
        ev = events[0]
        fork_events, _ = await _make_events(self.signer, stream_counts={"s1": 1}, seq_offset=99)
        fork_ev = fork_events[0]
        self.assertFalse(events_equivalent(ev, fork_ev))

        service = FakeBlobServiceClient()
        pub = AzureBlobWormPublisher(container_name="worm", blob_service_client=service)
        await pub.ensure_container()

        bad_ev = ev.model_copy(update={"event_version": 2})
        with self.assertRaises(ValueError):
            await pub.publish("t", bad_ev)

        await pub.publish("t", ev)
        # Idempotent duplicate
        await pub.publish("t", ev)

        # Fork raises LedgerTamperedError and does not overwrite
        with self.assertRaises(LedgerTamperedError):
            await pub.publish("t", fork_ev)

        # Conflict with HttpResponseError(409)
        service.fail_next = HttpResponseError("exists", status_code=409)
        await pub.publish("t", ev)

        # Conflict with ResourceModifiedError
        service.fail_next = ResourceModifiedError("etag")
        await pub.publish("t", ev)

        # Non-conflict upload error -> StorageUnavailableError
        service.fail_next = RuntimeError("boom")
        with self.assertRaises(StorageUnavailableError):
            await pub.publish("t", ev)

        # Conflict followed by missing blob -> StorageUnavailableError
        blob_name = checkpoint_blob_name("app1", "orders", "s1", 1)
        service.containers["worm"].pop(blob_name)
        service.fail_next = ResourceExistsError("race")
        with self.assertRaises(StorageUnavailableError):
            await pub.publish("t", ev)

        # Corrupted existing blob on conflict -> LedgerTamperedError
        service.containers["worm"][blob_name] = b"{bad-json"
        with self.assertRaises(LedgerTamperedError):
            await pub.publish("t", ev)

        # Mismatched stream identity inside existing blob -> LedgerTamperedError
        wrong_ev = copy.deepcopy(ev)
        wrong_entry = wrong_ev.entry.model_copy(update={"stream_key": "other"})
        service.containers["worm"][blob_name] = (
            wrong_ev.model_copy(update={"entry": wrong_entry}).model_dump_json().encode()
        )
        with self.assertRaises(LedgerTamperedError):
            await pub.publish("t", ev)

        # Container create failure -> StorageUnavailableError
        service.on_create_container = lambda _name: (_ for _ in ()).throw(RuntimeError("denied"))
        with self.assertRaises(StorageUnavailableError):
            await pub.ensure_container()


class TestDaprStateWormPublisherAndReader(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_write_once_only_and_verify_dapr_state(self) -> None:
        sidecar = FakeDaprSidecar("worm-store")
        events, _ = await _make_events(self.signer, stream_counts={"s1": 3, "s2": 1})
        fork_events, _ = await _make_events(self.signer, stream_counts={"s1": 1}, seq_offset=99)
        fork_ev = fork_events[0]

        async with DaprStateWormPublisher(
            "worm-store",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        ) as pub:
            await pub.publish("t", _fake_attestation())
            self.assertEqual(sidecar.items, {})
            for ev in events:
                await pub.publish("t", ev)
            # Idempotent pre-check duplicate
            await pub.publish("t", events[0])
            # Fork on pre-check
            with self.assertRaises(LedgerTamperedError):
                await pub.publish("t", fork_ev)

        # Strictly write-once keys only: no cp-anchor, cursor, or index keys
        self.assertEqual(len(sidecar.items), 4)
        for key in sidecar.items:
            self.assertTrue(key.startswith(f"{DEFAULT_WORM_KEY_PREFIX}:app1:orders:"))
            self.assertNotIn("anchor", key)
            self.assertNotIn("cursor", key)
            self.assertNotIn("index", key)

        # Race conflict: duplicate succeeds, vanished key raises StorageUnavailableError
        ev2_list, _ = await _make_events(self.signer, stream_counts={"race": 1})
        race_ev = ev2_list[0]
        race_key = worm_state_key(DEFAULT_WORM_KEY_PREFIX, "app1", "orders", "race", 1)

        def _inject_same(_body: Any) -> None:
            sidecar.items[race_key] = (race_ev.model_dump(mode="json"), 1)

        sidecar.on_before_save = _inject_same
        async with DaprStateWormPublisher(
            "worm-store",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        ) as pub:
            await pub.publish("t", race_ev)

        # Conflict where state vanishes on re-read
        sidecar.items.pop(race_key)
        async with DaprStateWormPublisher(
            "worm-store",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        ) as pub:
            with (
                patch.object(
                    pub._http, "state_save", side_effect=PreconditionFailedError("conflict")
                ),
                self.assertRaises(StorageUnavailableError),
            ):
                await pub.publish("t", race_ev)

        # Verify offline via verify_worm_dapr_state
        report = await verify_worm_dapr_state(
            store_name="worm-store",
            app_id="app1",
            ledger_id="orders",
            stream_keys=["s1", "s2"],
            key_resolver=self.resolver,
            policy=self.policy,
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_records, 4)

    async def test_reader_edges_missing_corrupted_mismatch_and_budget(self) -> None:
        sidecar = FakeDaprSidecar("worm-store")
        events, _ = await _make_events(self.signer, stream_counts={"s1": 3})
        async with DaprHttpClient(
            dapr_http_url="http://dapr.local", api_token=None, transport=sidecar.transport()
        ) as http:
            pub = DaprStateWormPublisher("worm-store", http=http)
            await pub.publish("t", events[0])
            await pub.publish("t", events[2])  # gap at v2
            await pub.close()  # must not close shared http

            reader = DaprStateWormReader("worm-store", http=http)
            self.assertEqual((await reader.discover_streams("app1", "orders")).stream_keys, ())
            self.assertIsNone(await reader.get_halt("app1", "orders", "s1"))

            # Empty stream
            empty_loaded = await reader.load_stream("app1", "orders", "nope")
            self.assertEqual((empty_loaded.records, empty_loaded.missing_versions), ((), ()))
            self.assertIsNone(empty_loaded.cursor)

            # Missing v2 reported
            report = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["s1"],
                key_resolver=self.resolver,
                policy=self.policy,
                http=http,
                start_versions={"s1": 3},
            )
            self.assertFalse(report.valid)
            self.assertTrue(
                any("missing_worm_checkpoint" in i.reasons for i in report.streams[0].issues)
            )

            # Budget exceeded via probe_full_stream
            from dapr_ledger.worm import probe_full_stream

            with self.assertRaises(StorageUnavailableError):
                await probe_full_stream(
                    lambda v: reader._get_event("app1", "orders", "s1", v),
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    seed_versions=(1, 3),
                    max_probes=2,
                )

            # Corrupted state record
            with self.assertRaises(StorageUnavailableError):
                decode_dapr_state_event(
                    {"bad": True}, app_id="app1", ledger_id="orders", stream_key="s1", version=4
                )

            # Identity mismatch
            with self.assertRaises(StorageUnavailableError):
                decode_dapr_state_event(
                    events[0].model_dump(mode="json"),
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    version=4,
                )

            # Re-probing an already-absent version hits the absent memo
            await reader.load_stream("app1", "orders", "s1", probe_versions=(1, 3, 4))

            # With pinned start version
            pinned_policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])
                    },
                    expected_start_versions={"app1/orders/s1": 1},
                )
            )
            await pub.publish("t", events[1])
            ok_rep = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["s1"],
                key_resolver=self.resolver,
                policy=pinned_policy,
                http=http,
            )
            self.assertTrue(ok_rep.valid)

    async def test_verify_worm_dapr_state_rejects_empty_and_missing_streams(self) -> None:
        sidecar = FakeDaprSidecar("worm-store")
        events_s1, _ = await _make_events(self.signer, stream_counts={"s1": 2})
        events_hi, _ = await _make_events(self.signer, stream_counts={"s_hi": 3})
        async with DaprHttpClient(
            dapr_http_url="http://dapr.local", api_token=None, transport=sidecar.transport()
        ) as http:
            # 1. Empty stream_keys rejected up front
            with self.assertRaisesRegex(ValueError, "stream_keys must contain at least one"):
                await verify_worm_dapr_state(
                    store_name="worm-store",
                    app_id="app1",
                    ledger_id="orders",
                    stream_keys=[],
                    key_resolver=self.resolver,
                    policy=self.policy,
                    http=http,
                )

            # 2. Empty store / missing single stream fails closed
            empty_rep = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["typo"],
                key_resolver=self.resolver,
                policy=self.policy,
                http=http,
            )
            self.assertFalse(empty_rep.valid)
            self.assertEqual(empty_rep.total_records, 0)
            self.assertEqual(empty_rep.total_streams, 1)
            s_empty = empty_rep.streams[0]
            self.assertFalse(s_empty.valid)
            self.assertEqual(s_empty.record_count, 0)
            self.assertEqual(len(s_empty.issues), 1)
            issue = s_empty.issues[0]
            self.assertEqual(issue.source, "dapr:worm-store:typo")
            self.assertEqual(issue.app_id, "app1")
            self.assertEqual(issue.ledger_id, "orders")
            self.assertEqual(issue.stream_key, "typo")
            self.assertIsNone(issue.version)
            self.assertEqual(issue.reasons, ["no_worm_records_found"])

            # 3. Valid stream cannot hide a mistyped second stream
            pub = DaprStateWormPublisher("worm-store", http=http)
            for ev in events_s1:
                await pub.publish("t", ev)
            mixed_rep = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["s1", "typo"],
                key_resolver=self.resolver,
                policy=self.policy,
                http=http,
            )
            self.assertFalse(mixed_rep.valid)
            self.assertEqual(mixed_rep.total_streams, 2)
            self.assertEqual(mixed_rep.total_records, 2)
            by_sk = {s.stream_key: s for s in mixed_rep.streams}
            self.assertTrue(by_sk["s1"].valid)
            self.assertEqual(by_sk["s1"].issues, [])
            self.assertFalse(by_sk["typo"].valid)
            self.assertEqual(by_sk["typo"].record_count, 0)
            self.assertIn("no_worm_records_found", by_sk["typo"].issues[0].reasons)

            # 4. Stream starting above v1: fails without start pin, passes with pin
            await pub.publish("t", events_hi[1])
            await pub.publish("t", events_hi[2])
            await pub.close()

            unpinned_rep = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["s_hi"],
                key_resolver=self.resolver,
                policy=self.policy,
                http=http,
            )
            self.assertFalse(unpinned_rep.valid)
            self.assertEqual(unpinned_rep.total_records, 0)
            self.assertIn("no_worm_records_found", unpinned_rep.streams[0].issues[0].reasons)

            pinned_policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])
                    },
                    expected_start_versions={"app1/orders/s_hi": 2},
                )
            )
            pinned_rep = await verify_worm_dapr_state(
                store_name="worm-store",
                app_id="app1",
                ledger_id="orders",
                stream_keys=["s_hi"],
                key_resolver=self.resolver,
                policy=pinned_policy,
                http=http,
            )
            self.assertTrue(pinned_rep.valid)
            self.assertEqual(pinned_rep.total_records, 2)

    async def test_verify_worm_dapr_state_rejects_invalid_inputs_without_requests(self) -> None:
        import httpx2

        seen_requests: list[str] = []

        def _spy_handler(request: httpx2.Request) -> httpx2.Response:
            seen_requests.append(str(request.url))
            return httpx2.Response(204)

        spy_tr = httpx2.MockTransport(_spy_handler)
        base: dict[str, Any] = {
            "store_name": "worm-store",
            "app_id": "app1",
            "ledger_id": "orders",
            "stream_keys": ["s1"],
            "key_resolver": self.resolver,
            "policy": self.policy,
            "dapr_http_url": "http://dapr.local",
            "api_token": None,
            "transport": spy_tr,
        }
        for override in (
            {"stream_keys": ["a", "z/bad"]},
            {"stream_keys": [""]},
            {"app_id": "bad/app"},
            {"ledger_id": "system.meta"},
            {"dapr_http_url": "http://user@evil.example:3500"},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                await verify_worm_dapr_state(**{**base, **override})
        self.assertEqual(seen_requests, [])


class TestFileAndInMemoryWormPublisher(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_file_worm_publisher_and_offline_verify(self) -> None:
        events, _ = await _make_events(self.signer, stream_counts={"s1": 2})
        fork_events, _ = await _make_events(self.signer, stream_counts={"s1": 1}, seq_offset=99)
        log_path = self.root / "worm" / "events.jsonl"

        async with FileWormPublisher(log_path) as pub:
            await pub.publish("t", _fake_attestation())
            await pub.publish("t", events[0])
            await pub.publish("t", events[0])  # idempotent
            with self.assertRaises(LedgerTamperedError):
                await pub.publish("t", fork_events[0])

            # Append blank line and torn line without trailing newline
            # (recovery adds leading newline)
            with log_path.open("ab") as fh:
                fh.write(b"\n{torn")
            await pub.publish("t", events[1])

            # Force re-sync with no new bytes
            await pub.publish("t", events[1])

        # Fresh instance loads existing offsets
        async with FileWormPublisher(log_path) as pub2:
            await pub2.publish("t", events[0])

        # Deleted file raises StorageUnavailableError
        gone = self.root / "gone.jsonl"
        pub_gone = FileWormPublisher(gone)
        await pub_gone.publish("t", events[0])
        gone.unlink()
        with self.assertRaises(StorageUnavailableError):
            await pub_gone.publish("t", events[1])

        # Truncated file raises StorageUnavailableError
        trunc = self.root / "trunc.jsonl"
        pub_trunc = FileWormPublisher(trunc)
        await pub_trunc.publish("t", events[0])
        trunc.write_bytes(b"")
        with self.assertRaises(StorageUnavailableError):
            await pub_trunc.publish("t", events[1])

        # Verify JSONL (torn line reported as corrupted)
        report = await verify_worm_jsonl(log_path, key_resolver=self.resolver)
        self.assertFalse(report.valid)
        self.assertEqual(report.corrupted_records, 1)

    async def test_in_memory_worm_publisher(self) -> None:
        events, _ = await _make_events(self.signer, stream_counts={"s1": 2})
        fork_events, _ = await _make_events(self.signer, stream_counts={"s1": 1}, seq_offset=99)
        async with InMemoryWormPublisher() as pub:
            await pub.publish("t", _fake_attestation())
            await pub.publish("t", events[0])
            await pub.publish("t", events[0])
            with self.assertRaises(LedgerTamperedError):
                await pub.publish("t", fork_events[0])
            empty_loaded = await pub.load_stream("app1", "orders", "nope")
            self.assertEqual((empty_loaded.records, empty_loaded.missing_versions), ((), ()))
            s1_loaded = await pub.load_stream("app1", "orders", "s1")
            self.assertEqual(len(s1_loaded.records), 1)
            self.assertIsNone(s1_loaded.cursor)
            self.assertTrue(s1_loaded.is_direct)
            self.assertEqual((await pub.discover_streams("app1", "orders")).stream_keys, ("s1",))
            self.assertIsNone(await pub.get_halt("app1", "orders", "s1"))


class TestDualFormatVerification(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.root / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_mixed_format_rejected_and_direct_edge_cases(self) -> None:
        events, _ = await _make_events(self.signer, stream_counts={"s1": 2})
        ev1, ev2 = events
        cp1 = direct_event_to_checkpoint(ev1, start_version=1, prev_checkpoint_hash=None)

        mixed_res = await verify_stream_checkpoints(
            [cp1, ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
        )
        self.assertFalse(mixed_res.report.valid)
        self.assertIn("mixed_worm_record_formats", mixed_res.all_reasons)

        # DecodedWormBatch rejects mixed formats strictly
        log = self.root / "mixed.jsonl"
        log.write_text(cp1.model_dump_json() + "\n" + ev2.model_dump_json() + "\n")
        reader = FileWormReader(log)
        with self.assertRaises(LedgerTamperedError) as ctx:
            await reader.load_stream("app1", "orders", "s1")
        self.assertIn("mixed_worm_record_formats", ctx.exception.reasons)

        # Direct chain reset allowed vs denied by policy
        store = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=store,
            signer=self.signer,
            publisher=pub,
            on_tamper="continue",
        )
        await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
        await ledger.flush()
        store.docs["orders"][0]["payload"] = {"seq": 999}
        await ledger.append({"seq": 2}, actor="a", notes="reset", stream_key="s1")
        await ledger.flush()
        reset_ev1, reset_ev2 = pub.events
        self.assertEqual(reset_ev2.entry.version, 2)
        self.assertIsNone(reset_ev2.entry.prev_hash)
        self.assertTrue(reset_ev2.entry.allow_chain_reset)
        reset_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        chain_reset_ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        no_reset_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )
        # Bad event_version, pin mismatch, genesis prev_hash, version gap, prev_hash mismatch
        bad_ver_ev = ev1.model_copy(update={"event_version": 2})
        bad_pin_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/s1": 5},
            )
        )
        bad_genesis = ev1.model_copy(
            update={"entry": ev1.entry.model_copy(update={"prev_hash": "x" * 64})}
        )
        rep_bad = await verify_stream_checkpoints(
            [bad_ver_ev, bad_genesis, reset_ev1],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=bad_pin_policy,
        )
        self.assertFalse(rep_bad.report.valid)
        self.assertTrue(any("unsupported_event_version:2" in r for r in rep_bad.all_reasons))
        self.assertTrue(any("start_version_below_pin" in r for r in rep_bad.all_reasons))
        self.assertTrue(any("fork_detected:v1" in r for r in rep_bad.all_reasons))

        # Direct-WORM genesis with non-None prev_hash
        bad_gen_only = await verify_stream_checkpoints(
            [bad_genesis],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
        )
        self.assertTrue(any("invalid_genesis_prev_hash" in r for r in bad_gen_only.all_reasons))

        # Non-genesis start without prev_hash
        bad_start = ev2.model_copy(
            update={"entry": ev2.entry.model_copy(update={"prev_hash": None})}
        )
        rep_ng = await verify_stream_checkpoints(
            [bad_start],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
        )
        self.assertTrue(any("invalid_non_genesis_prev_hash" in r for r in rep_ng.all_reasons))

        # Direct chain reset allowed vs disallowed
        rep_allow = await verify_stream_checkpoints(
            [reset_ev1, reset_ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=reset_policy,
        )
        self.assertTrue(rep_allow.report.valid, rep_allow.all_reasons)
        rep_deny = await verify_stream_checkpoints(
            [reset_ev1, reset_ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=no_reset_policy,
        )
        self.assertTrue(any("chain_reset_not_allowed" in r for r in rep_deny.all_reasons))
        sealed_policy = AllowlistPolicy(
            AllowlistConfig.model_validate_json(
                json.dumps(
                    {
                        "apps": {
                            "app1": {
                                "ledgers": ["orders"],
                                "key_ids": [self.signer.key_id],
                                "historical_reset_hashes": [reset_ev2.entry_hash],
                            }
                        }
                    }
                )
            )
        )
        sealed = await verify_stream_checkpoints(
            [reset_ev1, reset_ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=sealed_policy,
        )
        self.assertTrue(sealed.report.valid, sealed.all_reasons)
        for bad_hash in ("", "A" * 64, "a" * 63, "g" * 64):
            with self.assertRaises(ValidationError):
                AllowlistConfig.model_validate(
                    {
                        "apps": {
                            "app1": {
                                "ledgers": ["orders"],
                                "historical_reset_hashes": [bad_hash],
                            }
                        }
                    }
                )
        with self.assertRaises(ValidationError):
            AllowlistConfig.model_validate(
                {"apps": {"app1": {"allow_chain_reset_ledgers": ["orders"]}}}
            )
        with self.assertRaises(ValidationError):
            AllowlistConfig.model_validate({"unknown_key": True})

        # Subsequent unpinned reset on the same sealed stream is still rejected
        clean_v1_v2 = copy.deepcopy(store.docs["orders"][:2])
        store.docs["orders"][1]["payload"] = {"seq": 888}
        await ledger.append({"seq": 3}, actor="a", notes="reset2", stream_key="s1")
        await ledger.flush()
        reset_ev3 = pub.events[2]
        unpinned = await verify_stream_checkpoints(
            [reset_ev1, reset_ev2, reset_ev3],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=sealed_policy,
        )
        self.assertFalse(unpinned.report.valid)
        self.assertTrue(any("chain_reset_not_allowed" in r for r in unpinned.all_reasons))

        # Reconciler.verify (full & incremental) accepts sealed historical_reset_hashes
        wm_pub = InMemoryWormPublisher()
        await wm_pub.publish("t", reset_ev1)
        await wm_pub.publish("t", reset_ev2)
        wm_store = InMemoryWatermarkStore()
        rec_store = InMemoryLedgerStorage()
        rec_store.docs["orders"] = clean_v1_v2
        rec = Reconciler(
            app_id="app1",
            producer_storage=rec_store,
            worm_reader=wm_pub,
            key_resolver=self.resolver,
            policy=sealed_policy,
            watermark_store=wm_store,
        )
        full_ok = await rec.verify(["orders"], full_verify=True)
        self.assertTrue(full_ok.ok, full_ok.ledgers[0].streams)
        inc_ok = await rec.verify(["orders"])
        self.assertTrue(inc_ok.ok, inc_ok.ledgers[0].streams)

        # Direct prev_hash_mismatch & version_gap
        rep_mismatch = await verify_stream_checkpoints(
            [
                ev1,
                ev2.model_copy(update={"entry": ev2.entry.model_copy(update={"prev_hash": "0"})}),
            ],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
        )
        self.assertTrue(any("prev_hash_mismatch" in r for r in rep_mismatch.all_reasons))

        # verify_checkpoint_chain accepts direct event objects and dicts
        chain_rep = await verify_checkpoint_chain(
            [ev1, ev2.model_dump(mode="json")],
            key_resolver=self.resolver,
        )
        self.assertTrue(chain_rep.valid)

        # OfflineWormReader direct event path with gap
        ev_store = InMemoryLedgerStorage()
        ev_pub = InMemoryEventPublisher()
        l3 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=ev_store,
            signer=self.signer,
            publisher=ev_pub,
        )
        await l3.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
        await l3.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
        await l3.append({"seq": 3}, actor="a", notes="v3", stream_key="s1")
        await l3.flush()
        gap_log = self.root / "gap.jsonl"
        gap_log.write_text(
            ev_pub.events[0].model_dump_json() + "\n" + ev_pub.events[2].model_dump_json() + "\n"
        )
        gap_reader = FileWormReader(gap_log)
        gap_loaded = await gap_reader.load_stream("app1", "orders", "s1")
        self.assertEqual(len(gap_loaded.records), 2)
        self.assertTrue(gap_loaded.is_direct)
        self.assertIsNone(gap_loaded.cursor)
        self.assertEqual(gap_loaded.missing_versions, (2,))


class TestCronVerifierAndReconcileGate(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pub_dir = self.root / "pubkeys"
        self.pub_dir.mkdir()
        self.signer = LocalSigner(
            self.root / "k.pem", public_key_export_path=self.pub_dir / "k.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(key_path=self.pub_dir)
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_direct_worm_gate_verify_replay_restore_and_ahead_policies(self) -> None:
        prod_store = InMemoryLedgerStorage()
        worm_pub = InMemoryWormPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod_store,
            signer=self.signer,
            publisher=worm_pub,
            key_resolver=self.resolver,
        )
        await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
        await ledger.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
        await ledger.flush()

        rec = Reconciler(
            app_id="app1",
            producer_storage=prod_store,
            worm_reader=worm_pub,
            key_resolver=self.resolver,
            publisher=worm_pub,
            policy=self.policy,
        )

        # In sync with pinned start version on direct reader + empty direct stream
        pinned_rec = Reconciler(
            app_id="app1",
            producer_storage=prod_store,
            worm_reader=worm_pub,
            key_resolver=self.resolver,
            publisher=worm_pub,
            policy=AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])
                    },
                    expected_start_versions={"app1/orders/s1": 1},
                )
            ),
        )
        r_ok = await pinned_rec.verify(["orders"])
        self.assertTrue(r_ok.ok)
        self.assertEqual(r_ok.ledgers[0].streams[0].status, "in_sync")

        # Empty stream on direct reader
        empty_pub = InMemoryWormPublisher()
        empty_store = InMemoryLedgerStorage()
        empty_rec = Reconciler(
            app_id="app1",
            producer_storage=empty_store,
            worm_reader=empty_pub,
            key_resolver=self.resolver,
            policy=None,
        )
        r_empty = await empty_rec.verify(["orders"], stream_keys=["empty"])
        self.assertTrue(r_empty.ok)
        self.assertEqual(r_empty.ledgers[0].streams[0].status, "empty")

        # Producer ahead: fail_on_ahead, max_ahead_age (fresh/stale/invalid), and replay
        await ledger.append({"seq": 3}, actor="a", notes="v3", stream_key="s1")
        r_fail = await rec.verify(["orders"], replay_ahead=False, fail_on_ahead=True)
        self.assertFalse(r_fail.ok)
        self.assertEqual(r_fail.ledgers[0].streams[0].status, "producer_ahead")

        entry3_ts = datetime.fromisoformat(
            prod_store.docs["orders"][2]["timestamp"].replace("Z", "+00:00")
        )
        r_fresh = await rec.verify(
            ["orders"],
            replay_ahead=False,
            max_ahead_age_seconds=60.0,
            now=lambda: entry3_ts + timedelta(seconds=10),
        )
        self.assertTrue(r_fresh.ok)

        r_stale = await rec.verify(
            ["orders"],
            replay_ahead=False,
            max_ahead_age_seconds=60.0,
            now=lambda: entry3_ts + timedelta(seconds=120),
        )
        self.assertFalse(r_stale.ok)
        self.assertIn("producer_ahead_stale", r_stale.ledgers[0].streams[0].reasons[0])

        # Replay ahead publishes v3 to direct-WORM
        r_replay = await rec.verify(["orders"], replay_ahead=True)
        self.assertTrue(r_replay.ok)
        self.assertEqual(r_replay.ledgers[0].streams[0].replayed_versions, [3])

        # Invalid max_ahead_age_seconds
        with self.assertRaises(ValueError):
            await rec.verify(["orders"], max_ahead_age_seconds=-1)

        # Rollback detected
        prod_store.docs["orders"].pop()
        r_rb = await rec.verify(["orders"])
        self.assertFalse(r_rb.ok)
        self.assertEqual(r_rb.ledgers[0].streams[0].status, "rollback_detected")

        # Restore hydrates v3 back from direct-WORM
        r_rest = await rec.restore(["orders"])
        self.assertTrue(r_rest.ok)
        self.assertEqual(r_rest.ledgers[0].streams[0].restored_versions, [3])

        # Tampered WORM event caught automatically on direct-WORM verify
        bad_ev = worm_pub.events[("app1", "orders", "s1", 2)]
        worm_pub.events[("app1", "orders", "s1", 2)] = bad_ev.model_copy(
            update={"entry_hash": "0" * 64}
        )
        r_tamp = await rec.verify(["orders"])
        self.assertFalse(r_tamp.ok)
        self.assertEqual(r_tamp.ledgers[0].streams[0].status, "tampered")

        # Corrupted producer head in direct-WORM verify
        prod_store.docs["orders"][-1]["version"] = "bad"
        r_ch = await rec.verify(["orders"])
        self.assertFalse(r_ch.ok)
        self.assertEqual(r_ch.ledgers[0].streams[0].reasons, ["corrupted_head"])

    async def test_full_verify_and_fast_path_ahead_policy(self) -> None:
        prod_store = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod_store,
            signer=self.signer,
            publisher=pub,
        )
        await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
        await ledger.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
        await ledger.flush()

        class _LedgerCheckpointReader(InMemoryCheckpointStorage):
            async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[Any]:
                return [
                    c
                    for c in await self.list_cursors()
                    if c.app_id == app_id and c.ledger_id == ledger_id
                ]

        cp_store = _LedgerCheckpointReader()
        rcv = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
        for ev in pub.events:
            await rcv.handle_event(ev.model_dump(mode="json"))

        # Add un-checkpointed v3
        await ledger.append({"seq": 3}, actor="a", notes="v3", stream_key="s1")
        rec = Reconciler(
            app_id="app1",
            producer_storage=prod_store,
            worm_reader=cp_store,
            key_resolver=self.resolver,
            publisher=None,
            policy=self.policy,
        )
        r_ahead = await rec.verify(["orders"], replay_ahead=False, fail_on_ahead=True)
        self.assertFalse(r_ahead.ok)

        # Fast-path replay_ahead with dry_run=True reports replayed without publishing
        dry_rec = Reconciler(
            app_id="app1",
            producer_storage=prod_store,
            worm_reader=cp_store,
            key_resolver=self.resolver,
            publisher=pub,
            policy=self.policy,
        )
        pub_count_before = len(pub.events)
        r_dry = await dry_rec.verify(["orders"], replay_ahead=True, dry_run=True)
        self.assertTrue(r_dry.ok)
        self.assertEqual(r_dry.ledgers[0].streams[0].replayed_versions, [3])
        self.assertEqual(len(pub.events), pub_count_before)

        # Corrupt intermediate checkpoint v1; full_verify catches it
        cp1_key = checkpoint_blob_name("app1", "orders", "s1", 1)
        cp1 = CheckpointRecord.model_validate_json(cp_store.checkpoints[cp1_key])
        cp_store.checkpoints[cp1_key] = cp1.model_copy(
            update={"checkpoint_hash": "f" * 64}
        ).model_dump_json()
        r_full = await rec.verify(["orders"], full_verify=True)
        self.assertFalse(r_full.ok)
        self.assertEqual(r_full.ledgers[0].streams[0].status, "tampered")

        # full_verify on a halted stream
        cp_store.checkpoints[cp1_key] = cp1.model_dump_json()
        fork_store = InMemoryLedgerStorage()
        fork_pub = InMemoryEventPublisher()
        fork_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=fork_store,
            signer=self.signer,
            publisher=fork_pub,
        )
        await fork_ledger.append({"seq": 999}, actor="a", notes="forked v1", stream_key="s1")
        await fork_ledger.flush()
        # Full-verify fork detection (different validly signed v1 in producer vs WORM)
        fork_rec = Reconciler(
            app_id="app1",
            producer_storage=fork_store,
            worm_reader=cp_store,
            key_resolver=self.resolver,
            publisher=None,
            policy=self.policy,
        )
        r_fork = await fork_rec.verify(["orders"], full_verify=True)
        self.assertFalse(r_fork.ok)
        self.assertEqual(r_fork.ledgers[0].streams[0].status, "fork_detected")
        self.assertTrue(any("fork_detected:v1" in r for r in r_fork.ledgers[0].streams[0].reasons))

        # Now halt stream via signed conflict and verify full_verify reports halted
        await rcv.handle_event(fork_pub.events[0].model_dump(mode="json"))
        r_halted = await rec.verify(["orders"], full_verify=True)
        self.assertFalse(r_halted.ok)
        self.assertEqual(r_halted.ledgers[0].streams[0].status, "halted")
        # Clear halt marker so subsequent timestamp check runs cleanly
        cp_store.halts.clear()
        cur_key = next(iter(cp_store.cursors))
        cur_raw, _ = cp_store.cursors[cur_key]
        cur_obj = StreamCursor.model_validate_json(cur_raw)
        cp_store.cursors[cur_key] = (
            cur_obj.model_copy(
                update={"status": "active", "halted_reason": None}
            ).model_dump_json(),
            "reset",
        )

        # Invalid timestamp is caught as tampered before ahead-policy evaluation
        prod_store.docs["orders"][2]["timestamp"] = "not-a-timestamp"
        cp_store.checkpoints[cp1_key] = cp1.model_dump_json()
        rec_ts = Reconciler(
            app_id="app1",
            producer_storage=prod_store,
            worm_reader=cp_store,
            key_resolver=self.resolver,
            publisher=None,
            policy=self.policy,
        )
        r_ts = await rec_ts.verify(["orders"], replay_ahead=False, max_ahead_age_seconds=10.0)
        self.assertFalse(r_ts.ok)
        self.assertIn("timestamp_missing_or_invalid", r_ts.ledgers[0].streams[0].reasons[0])

        # Unit test defensive invalid timestamp handling in check_ahead_policy
        self.assertEqual(
            check_ahead_policy(
                ahead=[],
                prod_by_ver={},
                fail_on_ahead=True,
                max_ahead_age_seconds=None,
                now_fn=datetime.now,
            ),
            (True, []),
        )
        ok, reasons = check_ahead_policy(
            ahead=[3],
            prod_by_ver={3: {"timestamp": "bad"}},
            fail_on_ahead=False,
            max_ahead_age_seconds=10.0,
            now_fn=datetime.now,
        )
        self.assertFalse(ok)
        self.assertEqual(reasons, ["producer_ahead_invalid_timestamp:v3"])

    async def test_config_and_open_gate_resources_for_new_backends(self) -> None:
        base_env = {
            "APP_ID": "app1",
            "LEDGER_IDS": "orders",
            "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
        }
        # Invalid choices and bounds
        for bad_args in (
            ["--publisher-backend", "bad"],
            ["--max-ahead-age", "-5"],
            ["--max-ahead-age", "nan"],
        ):
            with self.assertRaises((ValueError, SystemExit)):
                ReconcileGateConfig.from_env_and_args(bad_args, environ=base_env)

        # Invalid env RECONCILE_PUBLISHER_BACKEND
        with self.assertRaises(ValueError):
            ReconcileGateConfig.from_env_and_args(
                [], environ={**base_env, "RECONCILE_PUBLISHER_BACKEND": "nope"}
            )

        # Explicit WORM_KEY_PREFIX=""
        cfg_empty = ReconcileGateConfig.from_env_and_args(
            ["--worm-source", "dapr", "--worm-statestore", "ws", "--publisher-backend", "none"],
            environ={**base_env, "WORM_KEY_PREFIX": ""},
        )
        self.assertIsInstance(cfg_empty.worm, DaprStateWormSpec)
        self.assertEqual(cfg_empty.worm.worm_key_prefix, "")
        self.assertIsNotNone(cfg_empty.dapr)

        # --worm-key-prefix CLI flag
        cfg_flag = ReconcileGateConfig.from_env_and_args(
            ["--worm-source", "dapr", "--worm-key-prefix", "custom", "--full-verify"],
            environ=base_env,
        )
        self.assertIsInstance(cfg_flag.worm, DaprStateWormSpec)
        self.assertEqual(cfg_flag.worm.worm_key_prefix, "custom")
        self.assertTrue(cfg_flag.full_verify)

        # open_gate_resources with WORM_SOURCE=dapr + auto publisher -> DaprStateWormPublisher
        cfg_dapr = ReconcileGateConfig.from_env_and_args(
            [
                "--worm-source",
                "dapr",
                "--dapr-url",
                "http://127.0.0.1:3500",
                "--fail-on-ahead",
            ],
            environ=base_env,
        )
        sidecar = FakeDaprSidecar("worm-statestore")
        async with open_gate_resources(
            cfg_dapr, transports=GateTransports(dapr=sidecar.transport())
        ) as res:
            self.assertIsInstance(res.publisher, DaprStateWormPublisher)
            self.assertIsInstance(res.worm_reader, DaprStateWormReader)

        # open_gate_resources publisher_backend=file
        worm_file = self.root / "w.jsonl"
        worm_file.write_text("")
        cfg_file = ReconcileGateConfig.from_env_and_args(
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(worm_file),
                "--publisher-backend",
                "file",
            ],
            environ=base_env,
        )
        async with open_gate_resources(
            cfg_file, transports=GateTransports(postgres_pool=object())
        ) as res:
            self.assertIsInstance(res.publisher, FileWormPublisher)
            self.assertIsInstance(res.worm_reader, FileWormReader)

        # open_gate_resources publisher_backend=azure-blob
        cfg_az = ReconcileGateConfig.from_env_and_args(
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "azure",
                "--azure-account-url",
                "https://acct.blob.core.windows.net",
                "--publisher-backend",
                "azure-blob",
            ],
            environ=base_env,
        )
        async with open_gate_resources(
            cfg_az,
            transports=GateTransports(
                postgres_pool=object(),
                blob_service_client=FakeBlobServiceClient(),
            ),
        ) as res:
            self.assertIsInstance(res.publisher, AzureBlobWormPublisher)
            self.assertIs(res.publisher._blobs, res.worm_reader._blobs)

        # Missing required args for explicit publisher backends fail eagerly
        for bad_cfg_args in (
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(worm_file),
                "--publisher-backend",
                "azure-blob",
            ],
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "azure",
                "--azure-account-url",
                "https://acct.blob.core.windows.net",
                "--publisher-backend",
                "file",
            ],
        ):
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args(bad_cfg_args, environ=base_env)

        # Cross-spec __post_init__ rejects Dapr publishers without dapr sidecar spec
        for dapr_pub_args in (
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(worm_file),
                "--publisher-backend",
                "pubsub",
            ],
            [
                "--storage-backend",
                "postgres",
                "--postgres-dsn",
                "postgresql://u:p@localhost/db",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(worm_file),
                "--publisher-backend",
                "dapr-state",
            ],
        ):
            dapr_pub_cfg = ReconcileGateConfig.from_env_and_args(dapr_pub_args, environ=base_env)
            with self.assertRaisesRegex(ValueError, "requires ReconcileGateConfig.dapr"):
                dataclasses.replace(dapr_pub_cfg, dapr=None)

        # async_main smoke check with empty JSONL and mocked producer storage
        with patch(
            "dapr_ledger.reconcile_io.PostgresLedgerStorage",
            return_value=InMemoryLedgerStorage(),
        ):
            code, payload = await async_main(
                [
                    "--storage-backend",
                    "postgres",
                    "--postgres-dsn",
                    "postgresql://u:p@localhost/db",
                    "--worm-source",
                    "jsonl",
                    "--worm-jsonl",
                    str(worm_file),
                    "--publisher-backend",
                    "none",
                    "--fail-on-ahead",
                    "--full-verify",
                ],
                environ=base_env,
            )
        self.assertEqual(code, 0)
        self.assertTrue(payload["ok"])

        # Ensure json dumps cleanly for helper sanity
        self.assertEqual(json.loads(json.dumps({"ok": True})), {"ok": True})

    async def test_sparse_probe_span_fails_fast_and_jsonl_loads_off_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(root / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            store = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
            await ledger.flush()
            ev1 = pub.events[0]
            ev_far = ev1.model_copy(
                update={"entry": ev1.entry.model_copy(update={"version": 10_000_000})}
            )
            by_ver = {1: ev1, 10_000_000: ev_far}
            calls: list[int] = []

            async def _fetch(ver: int):
                calls.append(ver)
                return by_ver.get(ver)

            with self.assertRaises(StorageUnavailableError):
                await probe_full_stream(
                    _fetch,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    seed_versions=(1, 10_000_000),
                    max_probes=5,
                )
            self.assertLessEqual(len(calls), 5)

            # FileWormReader offloads decoding and deduplicates concurrent callers
            log = root / "events.jsonl"
            log.write_text(ev1.model_dump_json() + "\n", encoding="utf-8")
            reader = FileWormReader(log)
            to_thread_calls = 0
            orig_to_thread = asyncio.to_thread
            entered = asyncio.Event()
            release = asyncio.Event()

            async def _spy_to_thread(fn, *args, **kwargs):
                nonlocal to_thread_calls
                to_thread_calls += 1
                entered.set()
                await release.wait()
                return await orig_to_thread(fn, *args, **kwargs)

            with patch("dapr_ledger.worm_readers.asyncio.to_thread", side_effect=_spy_to_thread):
                t1 = asyncio.create_task(reader.discover_streams("app1", "orders"))
                await entered.wait()
                t2 = asyncio.create_task(reader.get_halt("app1", "orders", "s1"))
                t3 = asyncio.create_task(reader.load_stream("app1", "orders", "s1"))
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                release.set()
                results = await asyncio.gather(t1, t2, t3)
                self.assertEqual(to_thread_calls, 1)
                self.assertEqual(results[0].stream_keys, ("s1",))
                self.assertIsNone(results[1])
                self.assertEqual(len(results[2].records), 1)
                # Cached second call does not spawn another thread
                await reader.get_halt("app1", "orders", "s1")
                self.assertEqual(to_thread_calls, 1)

                # verify_worm_jsonl also offloads decode_worm_jsonl
                rep = await verify_worm_jsonl(log, key_resolver=resolver)
                self.assertTrue(rep.valid)
                self.assertEqual(to_thread_calls, 2)


if __name__ == "__main__":
    unittest.main()
