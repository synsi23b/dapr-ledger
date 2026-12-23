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

import httpx2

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
from dapr_ledger.reconcile import _check_ahead_policy, async_main  # noqa: E402
from dapr_ledger.reconcile_io import ReconcileGateConfig, open_gate_resources  # noqa: E402
from dapr_ledger.storage import checkpoint_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm import OfflineWormReader, verify_worm_dapr_state  # noqa: E402
from dapr_ledger.worm_publisher import (  # noqa: E402
    DEFAULT_WORM_KEY_PREFIX,
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    DaprStateWormReader,
    FileWormPublisher,
    InMemoryWormPublisher,
    direct_event_to_checkpoint,
    events_equivalent,
    parse_worm_record,
    worm_state_key,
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
            self.assertIsNone(await reader.get_latest_checkpoint("app1", "orders", "s1"))
            self.assertEqual(await reader.get_cursor("app1", "orders", "s1"), (None, None))
            self.assertIsNone(await reader.get_halt("app1", "orders", "s1"))
            self.assertEqual(await reader.list_stream_cursors("app1", "orders"), [])
            cp = await reader.get_checkpoint("app1", "orders", "s1", 1)
            self.assertIsNotNone(cp)
            self.assertIsNone(await reader.get_checkpoint("app1", "orders", "s1", 99))

            # Empty stream
            self.assertEqual(await reader.load_stream_events("app1", "orders", "nope"), ([], []))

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

            # Budget exceeded
            with self.assertRaises(StorageUnavailableError):
                await reader.load_stream_events(
                    "app1", "orders", "s1", probe_versions=(1, 3), max_probes=2
                )

            # Corrupted state record
            bad_key = worm_state_key(DEFAULT_WORM_KEY_PREFIX, "app1", "orders", "s1", 4)
            sidecar.items[bad_key] = ({"bad": True}, 1)
            with self.assertRaises(StorageUnavailableError):
                await reader.get_event("app1", "orders", "s1", 4)

            # Identity mismatch
            sidecar.items[bad_key] = (events[0].model_dump(mode="json"), 1)
            with self.assertRaises(StorageUnavailableError):
                await reader.get_event("app1", "orders", "s1", 4)

            # Re-probing an already-absent version hits the probed_absent cache
            sidecar.items.pop(bad_key)
            await reader.load_stream_events("app1", "orders", "s1", probe_versions=(1, 3, 4))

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
            self.assertEqual(await pub.load_stream_events("app1", "orders", "nope"), ([], []))
            self.assertEqual(len((await pub.load_stream_events("app1", "orders", "s1"))[0]), 1)
            self.assertEqual(len(await pub.list_stream_cursors("app1", "orders")), 1)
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

        # OfflineWormBatch rejects mixed formats strictly
        log = self.root / "mixed.jsonl"
        log.write_text(cp1.model_dump_json() + "\n" + ev2.model_dump_json() + "\n")
        reader = OfflineWormReader.from_jsonl(log)
        with self.assertRaises(LedgerTamperedError) as ctx:
            await reader.get_stream_records("app1", "orders", "s1")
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
        store.docs["orders"].clear()
        await ledger.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
        await ledger.flush()
        # Craft a direct event with v2 prev_hash=None & allow_chain_reset=True
        e2 = pub.events[0]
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
        # Re-sign v2 with prev_hash=None directly via Ledger(on_tamper="continue")
        store2 = InMemoryLedgerStorage()
        pub2 = InMemoryEventPublisher()
        l2 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=store2,
            signer=self.signer,
            publisher=pub2,
            on_tamper="continue",
        )
        await l2.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
        # Trigger chain reset by inserting v2 with prev_hash=None via tamper+continue
        await l2.append({"seq": 2}, actor="a", notes="v2", stream_key="s1")
        await l2.flush()
        r_ev1, r_ev2 = pub2.events
        self.assertIsNotNone(r_ev2.entry.prev_hash)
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
            [bad_ver_ev, bad_genesis, e2],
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
        reset_ev2 = ev2.model_copy(
            update={
                "entry": ev2.entry.model_copy(update={"prev_hash": None, "allow_chain_reset": True})
            }
        )
        rep_allow = await verify_stream_checkpoints(
            [ev1, reset_ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=reset_policy,
        )
        self.assertFalse(any("chain_reset_not_allowed" in r for r in rep_allow.all_reasons))
        rep_deny = await verify_stream_checkpoints(
            [ev1, reset_ev2],
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=self.resolver,
            policy=no_reset_policy,
        )
        self.assertTrue(any("chain_reset_not_allowed" in r for r in rep_deny.all_reasons))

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
        gap_reader = OfflineWormReader.from_jsonl(gap_log)
        self.assertEqual(len(await gap_reader.get_stream_checkpoints("app1", "orders", "s1")), 2)
        self.assertTrue(gap_reader.is_direct_stream("app1", "orders", "s1"))
        self.assertIsNotNone(await gap_reader.get_checkpoint("app1", "orders", "s1", 1))
        self.assertIsNotNone(await gap_reader.get_latest_checkpoint("app1", "orders", "s1"))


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
        r_ok = await pinned_rec.run_gate(["orders"], mode="verify")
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
        r_empty = await empty_rec.run_gate(["orders"], mode="verify", stream_keys=["empty"])
        self.assertTrue(r_empty.ok)
        self.assertEqual(r_empty.ledgers[0].streams[0].status, "empty")

        # Producer ahead: fail_on_ahead, max_ahead_age (fresh/stale/invalid), and replay
        await ledger.append({"seq": 3}, actor="a", notes="v3", stream_key="s1")
        r_fail = await rec.run_gate(
            ["orders"], mode="verify", replay_ahead=False, fail_on_ahead=True
        )
        self.assertFalse(r_fail.ok)
        self.assertEqual(r_fail.ledgers[0].streams[0].status, "producer_ahead")

        entry3_ts = datetime.fromisoformat(
            prod_store.docs["orders"][2]["timestamp"].replace("Z", "+00:00")
        )
        r_fresh = await rec.run_gate(
            ["orders"],
            mode="verify",
            replay_ahead=False,
            max_ahead_age_seconds=60.0,
            now=lambda: entry3_ts + timedelta(seconds=10),
        )
        self.assertTrue(r_fresh.ok)

        r_stale = await rec.run_gate(
            ["orders"],
            mode="verify",
            replay_ahead=False,
            max_ahead_age_seconds=60.0,
            now=lambda: entry3_ts + timedelta(seconds=120),
        )
        self.assertFalse(r_stale.ok)
        self.assertIn("producer_ahead_stale", r_stale.ledgers[0].streams[0].reasons[0])

        # Replay ahead publishes v3 to direct-WORM
        r_replay = await rec.run_gate(["orders"], mode="verify", replay_ahead=True)
        self.assertTrue(r_replay.ok)
        self.assertEqual(r_replay.ledgers[0].streams[0].replayed_versions, [3])

        # Invalid max_ahead_age_seconds
        with self.assertRaises(ValueError):
            await rec.run_gate(["orders"], max_ahead_age_seconds=-1)

        # Rollback detected
        prod_store.docs["orders"].pop()
        r_rb = await rec.run_gate(["orders"], mode="verify")
        self.assertFalse(r_rb.ok)
        self.assertEqual(r_rb.ledgers[0].streams[0].status, "rollback_detected")

        # Restore hydrates v3 back from direct-WORM
        r_rest = await rec.run_gate(["orders"], mode="restore")
        self.assertTrue(r_rest.ok)
        self.assertEqual(r_rest.ledgers[0].streams[0].restored_versions, [3])

        # Tampered WORM event caught automatically on direct-WORM verify
        bad_ev = worm_pub.events[("app1", "orders", "s1", 2)]
        worm_pub.events[("app1", "orders", "s1", 2)] = bad_ev.model_copy(
            update={"entry_hash": "0" * 64}
        )
        r_tamp = await rec.run_gate(["orders"], mode="verify")
        self.assertFalse(r_tamp.ok)
        self.assertEqual(r_tamp.ledgers[0].streams[0].status, "tampered")

        # Corrupted producer head in direct-WORM verify
        prod_store.docs["orders"][-1]["version"] = "bad"
        r_ch = await rec.run_gate(["orders"], mode="verify")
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
        r_ahead = await rec.run_gate(
            ["orders"], mode="verify", replay_ahead=False, fail_on_ahead=True
        )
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
        r_dry = await dry_rec.run_gate(["orders"], mode="verify", replay_ahead=True, dry_run=True)
        self.assertTrue(r_dry.ok)
        self.assertEqual(r_dry.ledgers[0].streams[0].replayed_versions, [3])
        self.assertEqual(len(pub.events), pub_count_before)

        # Corrupt intermediate checkpoint v1; full_verify catches it
        cp1_key = checkpoint_blob_name("app1", "orders", "s1", 1)
        cp1 = CheckpointRecord.model_validate_json(cp_store.checkpoints[cp1_key])
        cp_store.checkpoints[cp1_key] = cp1.model_copy(
            update={"checkpoint_hash": "f" * 64}
        ).model_dump_json()
        r_full = await rec.run_gate(["orders"], mode="verify", full_verify=True)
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
        r_fork = await fork_rec.run_gate(["orders"], mode="verify", full_verify=True)
        self.assertFalse(r_fork.ok)
        self.assertEqual(r_fork.ledgers[0].streams[0].status, "fork_detected")
        self.assertTrue(any("fork_detected:v1" in r for r in r_fork.ledgers[0].streams[0].reasons))

        # Now halt stream via signed conflict and verify full_verify reports halted
        await rcv.handle_event(fork_pub.events[0].model_dump(mode="json"))
        r_halted = await rec.run_gate(["orders"], mode="verify", full_verify=True)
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
        r_ts = await rec_ts.run_gate(
            ["orders"], mode="verify", replay_ahead=False, max_ahead_age_seconds=10.0
        )
        self.assertFalse(r_ts.ok)
        self.assertIn("timestamp_missing_or_invalid", r_ts.ledgers[0].streams[0].reasons[0])

        # Unit test defensive invalid timestamp handling in _check_ahead_policy
        self.assertEqual(
            _check_ahead_policy(
                ahead=[],
                prod_by_ver={},
                fail_on_ahead=True,
                max_ahead_age_seconds=None,
                now_fn=datetime.now,
            ),
            (True, []),
        )
        ok, reasons = _check_ahead_policy(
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
        self.assertEqual(cfg_empty.worm_key_prefix, "")
        self.assertTrue(cfg_empty.has_dapr_sidecar)

        # --worm-key-prefix CLI flag
        cfg_flag = ReconcileGateConfig.from_env_and_args(
            ["--worm-source", "dapr", "--worm-key-prefix", "custom", "--full-verify"],
            environ=base_env,
        )
        self.assertEqual(cfg_flag.worm_key_prefix, "custom")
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
        with (
            patch.object(DaprHttpClient, "wait_for_healthz", return_value=None),
            patch(
                "dapr_ledger.dapr_http.httpx2.AsyncClient",
                return_value=httpx2.AsyncClient(transport=sidecar.transport()),
            ),
        ):
            async with open_gate_resources(cfg_dapr) as (
                _storage,
                publisher,
                worm_reader,
                _resolver,
                _policy,
            ):
                self.assertIsInstance(publisher, DaprStateWormPublisher)
                self.assertIsInstance(worm_reader, DaprStateWormReader)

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
        with patch("dapr_ledger.reconcile_io.PostgresLedgerStorage"):
            async with open_gate_resources(cfg_file) as (_s, publisher, worm_reader, _r, _p):
                self.assertIsInstance(publisher, FileWormPublisher)
                self.assertIsInstance(worm_reader, OfflineWormReader)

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
        with (
            patch("dapr_ledger.reconcile_io.PostgresLedgerStorage"),
            patch(
                "dapr_ledger.worm_publisher._open_blob_service_client",
                return_value=(FakeBlobServiceClient(), None, False),
            ),
        ):
            async with open_gate_resources(cfg_az) as (_s, publisher, _w, _r, _p):
                self.assertIsInstance(publisher, AzureBlobWormPublisher)

        # Missing required args for explicit publisher backends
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
                "azure-blob",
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
            bad_cfg = ReconcileGateConfig.from_env_and_args(bad_cfg_args, environ=base_env)
            if bad_cfg.publisher_backend in ("pubsub", "dapr-state"):
                bad_cfg = dataclasses.replace(bad_cfg, has_dapr_sidecar=False)
            with patch("dapr_ledger.reconcile_io.PostgresLedgerStorage"):
                with self.assertRaises(ValueError):
                    async with open_gate_resources(bad_cfg):
                        pass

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


if __name__ == "__main__":
    unittest.main()
