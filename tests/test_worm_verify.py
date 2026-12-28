from __future__ import annotations

import asyncio
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_azure import FakeBlobServiceClient as _FakeBlobService  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    Ledger,
    LocalPemKeyResolver,
    LocalSigner,
    verify_checkpoint_chain,
    verify_stream_checkpoints,
    verify_worm_azure_blob,
    verify_worm_jsonl,
)
from dapr_ledger.azure import (
    AzureBlobCheckpointStorage,  # noqa: E402
    AzureBlobClient,  # noqa: E402
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import compute_checkpoint_hash  # noqa: E402
from dapr_ledger.worm_readers import decode_worm_azure_blobs  # noqa: E402


async def _make_checkpoints(
    signer: LocalSigner,
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_counts: dict[str, int] | None = None,
) -> tuple[list[CheckpointRecord], LocalPemKeyResolver, AllowlistPolicy]:
    counts = stream_counts or {"s1": 3}
    pub = InMemoryEventPublisher()
    ledger_store = InMemoryLedgerStorage()
    ledger = Ledger(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key="stream_key",
        storage=ledger_store,
        signer=signer,
        publisher=pub,
    )
    for stream_key, count in counts.items():
        for i in range(1, count + 1):
            await ledger.append(
                {"seq": i}, actor="tester", notes=f"step {i}", stream_key=stream_key
            )
    await ledger.flush()

    resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    policy = AllowlistPolicy(
        AllowlistConfig(
            apps={app_id: AppAllowlistEntry(ledgers=[ledger_id], key_ids=[signer.key_id])}
        )
    )
    cp_store = InMemoryCheckpointStorage()
    receiver = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=policy)
    for ev in pub.events:
        res = await receiver.handle_event(ev.model_dump(mode="json"))
        assert res.action == "SUCCESS"

    records = [CheckpointRecord.model_validate_json(raw) for raw in cp_store.checkpoints.values()]
    return records, resolver, policy


def _rehash_checkpoint(
    rec: CheckpointRecord, *, prev_cp_hash: str | None = None
) -> CheckpointRecord:
    cp_hash = compute_checkpoint_hash(
        entry_hash=rec.entry_hash,
        prev_checkpoint_hash=prev_cp_hash,
        start_version=rec.start_version,
        key_id=rec.key_id,
        algorithm=rec.algorithm,
        signature=rec.signature,
    )
    return rec.model_copy(update={"prev_checkpoint_hash": prev_cp_hash, "checkpoint_hash": cp_hash})


class TestOfflineWormVerifier(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "key.pem", public_key_export_path=self.root / "key.pub.pem"
        )
        self.other_signer = LocalSigner(
            self.root / "other.pem", public_key_export_path=self.root / "other.pub.pem"
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_valid_multi_stream_chain_and_non_v1_start_version(self) -> None:
        records, resolver, policy = await _make_checkpoints(
            self.signer, stream_counts={"s1": 3, "s2": 2}
        )
        report = await verify_checkpoint_chain(
            list(reversed(records)),  # out-of-order input must still sort and verify cleanly
            key_resolver=resolver,
            policy=policy,
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_records, 5)
        self.assertEqual(report.total_streams, 2)
        self.assertEqual(report.corrupted_records, 0)
        self.assertEqual([s.last_version for s in report.streams], [3, 2])

        # Non-v1 start_version (e.g. pinned start_version=5)
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
        )
        for i in range(1, 7):
            await ledger.append({"seq": i}, actor="tester", notes=f"n{i}", stream_key="pinned")
        await ledger.flush()
        pinned_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/pinned": 5},
            )
        )
        cp_store = InMemoryCheckpointStorage()
        receiver = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=pinned_policy)
        for ev in pub.events[4:]:
            res = await receiver.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")
        pinned_records = [
            CheckpointRecord.model_validate_json(raw) for raw in cp_store.checkpoints.values()
        ]
        pinned_report = await verify_checkpoint_chain(
            pinned_records, key_resolver=resolver, policy=pinned_policy
        )
        self.assertTrue(pinned_report.valid)
        self.assertEqual(pinned_report.streams[0].start_version, 5)
        self.assertEqual(pinned_report.streams[0].last_version, 6)

    async def test_detects_tampering_gaps_forks_and_policy_violations(self) -> None:
        records, resolver, policy = await _make_checkpoints(self.signer, stream_counts={"s1": 3})
        by_ver = {r.entry.version: r for r in records}

        # 1. Tampered payload (entry_hash_mismatch)
        bad_payload = by_ver[2].model_copy(
            update={"entry": by_ver[2].entry.model_copy(update={"payload": {"seq": 999}})}
        )
        r1 = await verify_checkpoint_chain(
            [by_ver[1], bad_payload, by_ver[3]], key_resolver=resolver
        )
        self.assertFalse(r1.valid)
        self.assertIn("entry_hash_mismatch", r1.streams[0].issues[0].reasons)

        # 2. Tampered checkpoint_hash
        bad_cp = by_ver[2].model_copy(update={"checkpoint_hash": "0" * 64})
        r2 = await verify_checkpoint_chain([by_ver[1], bad_cp, by_ver[3]], key_resolver=resolver)
        self.assertFalse(r2.valid)
        self.assertIn("checkpoint_hash_mismatch", r2.streams[0].issues[0].reasons)
        self.assertIn("prev_checkpoint_hash_mismatch", r2.streams[0].issues[1].reasons)

        # 3. Broken prev_checkpoint_hash link
        bad_link = _rehash_checkpoint(by_ver[2], prev_cp_hash="f" * 64)
        r3 = await verify_checkpoint_chain([by_ver[1], bad_link], key_resolver=resolver)
        self.assertFalse(r3.valid)
        self.assertIn("prev_checkpoint_hash_mismatch", r3.streams[0].issues[0].reasons)

        # 4. Version gap (missing v2)
        r4 = await verify_checkpoint_chain([by_ver[1], by_ver[3]], key_resolver=resolver)
        self.assertFalse(r4.valid)
        self.assertTrue(
            any(rs.startswith("version_gap:") for rs in r4.streams[0].issues[0].reasons)
        )

        # 5. Fork at v2 (two different records for v2)
        fork_v2 = by_ver[2].model_copy(update={"entry_hash": "a" * 64})
        r5 = await verify_checkpoint_chain(
            [by_ver[1], by_ver[2], fork_v2, by_ver[3]], key_resolver=resolver
        )
        self.assertFalse(r5.valid)
        self.assertIn("fork_detected:v2", r5.streams[0].issues[0].reasons)

        # 6. Duplicate identical v2
        r6 = await verify_checkpoint_chain(
            [by_ver[1], by_ver[2], by_ver[2], by_ver[3]], key_resolver=resolver
        )
        self.assertFalse(r6.valid)
        self.assertIn("duplicate_version:v2", r6.streams[0].issues[0].reasons)

        # 7. Disallowed key_id via allowed_key_ids / policy
        r7 = await verify_checkpoint_chain(
            records, key_resolver=resolver, allowed_key_ids=["other-key"]
        )
        self.assertFalse(r7.valid)
        self.assertIn("unauthorized_key_id", r7.streams[0].issues[0].reasons)

        wrong_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["other-key"])}
            )
        )
        r8 = await verify_checkpoint_chain(records, key_resolver=resolver, policy=wrong_policy)
        self.assertFalse(r8.valid)
        self.assertTrue(
            any(rs.startswith("unauthorized_key_id:") for rs in r8.streams[0].issues[0].reasons)
        )

        # 8. Corrupted raw record dict
        r9 = await verify_checkpoint_chain([{"broken": True}, by_ver[1]], key_resolver=resolver)
        self.assertFalse(r9.valid)
        self.assertEqual(r9.corrupted_records, 1)
        self.assertEqual(r9.global_issues[0].reasons, ["invalid_checkpoint_record"])

        # 9. Invalid signature
        bad_sig = by_ver[1].model_copy(update={"signature": "A" * 86 + "=="})
        r10 = await verify_checkpoint_chain(
            [_rehash_checkpoint(bad_sig, prev_cp_hash=None)], key_resolver=resolver
        )
        self.assertFalse(r10.valid)
        self.assertIn("signature_invalid", r10.streams[0].issues[0].reasons)

    async def test_verify_worm_jsonl_end_to_end_without_cursors(self) -> None:
        cp_dir = self.root / "worm"
        storage = FileCheckpointStorage(cp_dir)
        await storage.ensure_containers()
        resolver = LocalPemKeyResolver(key_path=self.root / "key.pub.pem")
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )
        receiver = CheckpointReceiver(storage=storage, key_resolver=resolver, policy=policy)
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
        )
        for i in range(1, 4):
            await ledger.append({"n": i}, actor="alice", notes=f"v{i}", stream_key="s1")
        await ledger.flush()
        for ev in pub.events:
            self.assertEqual(
                (await receiver.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
            )

        # Delete mutable cursors entirely — offline verifier must still pass!
        shutil.rmtree(cp_dir / "cursors")

        report = await verify_worm_jsonl(
            storage.checkpoints_path, key_resolver=resolver, policy=policy
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_records, 3)
        self.assertEqual(report.streams[0].last_version, 3)

        # Append a torn / corrupted JSONL line -> must fail loudly
        with storage.checkpoints_path.open("ab") as fh:
            fh.write(b'{"corrupt": true')
        bad_report = await verify_worm_jsonl(
            storage.checkpoints_path, key_resolver=resolver, policy=policy
        )
        self.assertFalse(bad_report.valid)
        self.assertEqual(bad_report.corrupted_records, 1)
        self.assertEqual(bad_report.global_issues[0].reasons, ["corrupted_jsonl_line"])

    async def test_verify_worm_azure_blob(self) -> None:
        service = _FakeBlobService()
        storage = AzureBlobCheckpointStorage(blob_service_client=service)
        await storage.ensure_containers()
        records, resolver, policy = await _make_checkpoints(
            self.signer, stream_counts={"s1": 2, "s2": 1}
        )
        for rec in records:
            await storage.put_checkpoint_if_absent(rec)

        report = await verify_worm_azure_blob(
            blob_service_client=service, key_resolver=resolver, policy=policy
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_records, 3)
        self.assertEqual(report.total_streams, 2)

        # Stream filter
        s2_report = await verify_worm_azure_blob(
            blob_service_client=service,
            key_resolver=resolver,
            app_id="app1",
            ledger_id="orders",
            stream_key="s2",
        )
        self.assertTrue(s2_report.valid)
        self.assertEqual(s2_report.total_records, 1)

        # Misplaced blob path (valid record stored under wrong blob name)
        s2_rec = next(r for r in records if r.entry.stream_key == "s2")
        service.containers["checkpoints"]["app1/orders/s2/0000000099.json"] = (
            s2_rec.model_dump_json().encode("utf-8"),
            '"99"',
        )
        misplaced = await verify_worm_azure_blob(
            blob_service_client=service,
            key_resolver=resolver,
            app_id="app1",
            ledger_id="orders",
            stream_key="s2",
        )
        self.assertFalse(misplaced.valid)
        self.assertTrue(
            any(
                rs.startswith("blob_path_mismatch:")
                for issue in misplaced.streams[0].issues
                for rs in issue.reasons
            )
        )

        # Corrupted blob
        service.containers["checkpoints"]["app1/orders/s1/0000000099.json"] = (b"{bad", '"100"')
        corrupt = await verify_worm_azure_blob(
            blob_service_client=service, key_resolver=resolver, app_id="app1"
        )
        self.assertFalse(corrupt.valid)
        self.assertEqual(corrupt.corrupted_records, 1)
        self.assertEqual(corrupt.global_issues[0].reasons, ["corrupted_checkpoint_blob"])

        # Check context mismatch if entry carries unexpected app_id
        sample = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.1.1",
            stream_key="s1",
            version=1,
            actor="a",
            notes="n",
            timestamp="2026-01-01T00:00:00Z",
            prev_hash=None,
            payload={},
        )
        self.assertEqual(sample.app_id, "app1")
        mismatch = await verify_checkpoint_chain(
            records, key_resolver=resolver, expected_app_id="other-app"
        )
        self.assertFalse(mismatch.valid)
        self.assertIn("context_mismatch:app_id", mismatch.streams[0].issues[0].reasons)

        # Clean JSON check for report serialization
        dumped = json.loads(report.model_dump_json())
        self.assertTrue(dumped["valid"])

    async def test_verify_checkpoint_chain_genesis_and_metadata_branches(self) -> None:
        records, resolver, policy = await _make_checkpoints(self.signer, stream_counts={"s1": 2})
        by_ver = {r.entry.version: r for r in records}
        v1 = by_ver[1]
        v2 = by_ver[2]

        # Unsupported format_version
        bad_fmt = v1.model_copy(update={"format_version": 2})
        r_fmt = await verify_checkpoint_chain([bad_fmt], key_resolver=resolver)
        self.assertFalse(r_fmt.valid)
        self.assertIn("unsupported_format_version:2", r_fmt.streams[0].issues[0].reasons)

        # Genesis: version != start_version, non-null prev_checkpoint_hash, v1 non-null prev_hash,
        # pinned start_version mismatch, blank actor/notes, invalid timestamp & accepted_at
        bad_genesis_entry = v1.entry.model_copy(
            update={
                "actor": "   ",
                "notes": "   ",
                "timestamp": "not-a-timestamp",
                "prev_hash": "0" * 64,
            }
        )
        bad_genesis = v1.model_copy(
            update={
                "entry": bad_genesis_entry,
                "start_version": 2,
                "prev_checkpoint_hash": "f" * 64,
                "accepted_at": "also-bad",
            }
        )
        pinned = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/s1": 3},
            )
        )
        r_gen = await verify_checkpoint_chain([bad_genesis], key_resolver=resolver, policy=pinned)
        self.assertFalse(r_gen.valid)
        reasons = r_gen.streams[0].issues[0].reasons
        for expected in (
            "start_version_mismatch:expected_2_got_1",
            "invalid_genesis_prev_checkpoint_hash",
            "invalid_genesis_prev_hash",
            "start_version_below_pin:expected_3_got_2",
            "actor_missing_or_invalid",
            "notes_missing_or_invalid",
            "timestamp_missing_or_invalid",
            "accepted_at_missing_or_invalid",
        ):
            self.assertIn(expected, reasons)

        # Genesis with start_version > 1 missing entry.prev_hash
        bad_non_v1 = v2.model_copy(
            update={
                "start_version": 2,
                "prev_checkpoint_hash": None,
                "entry": v2.entry.model_copy(update={"prev_hash": None}),
            }
        )
        r_non_v1 = await verify_checkpoint_chain([bad_non_v1], key_resolver=resolver)
        self.assertFalse(r_non_v1.valid)
        self.assertIn("invalid_non_genesis_prev_hash", r_non_v1.streams[0].issues[0].reasons)

        # Mid-stream start_version change (idx > 0)
        changed_start = v2.model_copy(update={"start_version": 2})
        r_changed = await verify_checkpoint_chain([v1, changed_start], key_resolver=resolver)
        self.assertFalse(r_changed.valid)
        self.assertIn(
            "start_version_changed:expected_1_got_2", r_changed.streams[0].issues[0].reasons
        )

    async def test_verify_worm_azure_blob_connection_paths(self) -> None:
        records, resolver, policy = await _make_checkpoints(self.signer, stream_counts={"s1": 1})

        with patch.dict(sys.modules, {"azure.storage.blob.aio": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[azure\]"):
                await verify_worm_azure_blob(
                    connection_string="UseDevelopmentStorage=true",
                    key_resolver=resolver,
                )

        events: list[str] = []

        class _OwnedFakeService(_FakeBlobService):
            def __init__(self, label: str) -> None:
                super().__init__()
                self._label = label
                self.containers["checkpoints"] = {}

            async def close(self) -> None:
                events.append(f"svc:{self._label}")

        class _FakeAsyncCredential:
            async def close(self) -> None:
                events.append("cred")

        svc_conn = _OwnedFakeService("conn")
        svc_url = _OwnedFakeService("url")
        storage = AzureBlobCheckpointStorage(blob_service_client=svc_conn)
        await storage.put_checkpoint_if_absent(records[0])
        svc_url.containers["checkpoints"] = dict(svc_conn.containers["checkpoints"])

        class _FakeBlobServiceClientFactory:
            @classmethod
            def from_connection_string(cls, conn: str) -> _OwnedFakeService:
                return svc_conn

            def __new__(cls, *, account_url: str, credential: Any) -> _OwnedFakeService:
                if "fail" in account_url:
                    raise RuntimeError("bad account_url")
                return svc_url

        blob_aio_mod = ModuleType("azure.storage.blob.aio")
        blob_aio_mod.BlobServiceClient = _FakeBlobServiceClientFactory  # type: ignore[attr-defined]
        id_aio_mod = ModuleType("azure.identity.aio")
        id_aio_mod.DefaultAzureCredential = _FakeAsyncCredential  # type: ignore[attr-defined]

        with patch.dict(
            sys.modules,
            {
                "azure.storage.blob.aio": blob_aio_mod,
                "azure.identity.aio": id_aio_mod,
            },
        ):
            with self.assertRaisesRegex(ValueError, "Either connection_string, account_url"):
                await verify_worm_azure_blob(key_resolver=resolver)

            rep_conn = await verify_worm_azure_blob(
                connection_string="conn-str",
                key_resolver=resolver,
                policy=policy,
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
            )
            self.assertTrue(rep_conn.valid)
            self.assertEqual(rep_conn.total_records, 1)
            self.assertEqual(events, ["svc:conn"])

            events.clear()
            rep_url = await verify_worm_azure_blob(
                account_url="https://acct.blob.core.windows.net",
                key_resolver=resolver,
                policy=policy,
            )
            self.assertTrue(rep_url.valid)
            self.assertEqual(events, ["svc:url", "cred"])

            events.clear()
            with self.assertRaisesRegex(RuntimeError, "bad account_url"):
                await verify_worm_azure_blob(
                    account_url="https://fail.blob.core.windows.net",
                    key_resolver=resolver,
                )
            await asyncio.sleep(0)
            self.assertEqual(events, ["cred"])

    async def test_verify_stream_checkpoints_direct_and_sources_validation(self) -> None:
        records, resolver, policy = await _make_checkpoints(self.signer, stream_counts={"s1": 2})
        res = await verify_stream_checkpoints(
            records,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=resolver,
            policy=policy,
        )
        self.assertTrue(res.report.valid)
        self.assertEqual(sorted(res.records_by_version), [1, 2])
        self.assertEqual(res.all_reasons, [])

        with self.assertRaisesRegex(ValueError, "sources length"):
            await verify_stream_checkpoints(
                records,
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                key_resolver=resolver,
                sources=["only-one"],
            )

        with self.assertRaisesRegex(ValueError, "sources length"):
            await verify_checkpoint_chain(
                records,
                key_resolver=resolver,
                sources=["only-one"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "cp.jsonl"
            jsonl_path.write_text("\n" + records[0].model_dump_json() + "\n\n", encoding="utf-8")
            filtered = await verify_worm_jsonl(
                jsonl_path,
                key_resolver=resolver,
                app_id="app1",
                ledger_id="orders",
                stream_key="other-stream",
            )
            self.assertEqual(filtered.total_records, 0)
            filtered_ldg = await verify_worm_jsonl(
                jsonl_path,
                key_resolver=resolver,
                app_id="app1",
                ledger_id="other-ledger",
            )
            self.assertEqual(filtered_ldg.total_records, 0)

        bad_ctx = await verify_stream_checkpoints(
            records,
            app_id="other-app",
            ledger_id="orders",
            stream_key="s1",
            key_resolver=resolver,
        )
        self.assertFalse(bad_ctx.report.valid)
        self.assertIn("context_mismatch:app_id", bad_ctx.reasons_by_version[1])

    async def test_load_worm_azure_blob_single_stream_includes_halt(self) -> None:
        records, _, _ = await _make_checkpoints(self.signer, stream_counts={"s1": 1})
        svc = _FakeBlobService()
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.put_checkpoint_if_absent(records[0])
        halt = SecurityIncident(
            incident_id="inc-s1",
            detected_at="2026-12-12T12:00:00Z",
            reason="fork_detected:v1",
            halted=True,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            raw_event={},
        )
        await storage.put_incident(halt)
        blobs = AzureBlobClient(blob_service_client=svc)
        batch = await decode_worm_azure_blobs(
            blobs,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            include_halts=True,
        )
        self.assertEqual(len(batch.records), 1)
        self.assertEqual(batch.halts.get(("app1", "orders", "s1")), halt)

        from dapr_ledger.worm_readers import AzureBlobWormReader

        async with AzureBlobWormReader(blob_service_client=svc) as reader:
            loaded = await reader.load_stream("app1", "orders", "s1")
            self.assertEqual(len(loaded.records), 1)
            self.assertIsNone(loaded.cursor)
            self.assertEqual(loaded.halt, halt)

        # Corrupt and misplaced halt blobs recorded as parse_issues in offline batch
        from _fake_azure import FakeBlobServiceClient

        bad_halt_svc = FakeBlobServiceClient(
            {
                "checkpoints": {},
                "incidents": {
                    "halts/app1/orders/corrupt.json": b"{bad",
                    "halts/app1/orders/wrong.json": halt.model_dump_json().encode(),
                },
            }
        )
        bad_batch = await decode_worm_azure_blobs(
            AzureBlobClient(blob_service_client=bad_halt_svc),
            app_id="app1",
            ledger_id="orders",
            include_halts=True,
        )
        self.assertEqual(len(bad_batch.parse_issues), 2)

        # Bare WormStreamReader adapts to CheckpointStreamWormReader (no discovery),
        # while full CheckpointStorage adapts to CheckpointStorageWormReader (auto-discovery).
        from dapr_ledger.worm import (
            CheckpointStorageWormReader,
            CheckpointStreamWormReader,
            as_worm_reader,
        )

        class _MinimalStorage:
            async def get_checkpoint(self, *_a: Any):
                return None

            async def get_latest_checkpoint(self, *_a: Any):
                return None

            async def get_cursor(self, *_a: Any):
                return None, None

            async def get_halt(self, *_a: Any):
                return None

        async with as_worm_reader(_MinimalStorage()) as wrapped:  # type: ignore[arg-type]
            self.assertIsInstance(wrapped, CheckpointStreamWormReader)
            self.assertNotIsInstance(wrapped, CheckpointStorageWormReader)
            with self.assertRaises(NotImplementedError):
                await wrapped.discover_streams("a", "l")

        full_cp = InMemoryCheckpointStorage()
        async with as_worm_reader(full_cp) as full_wrapped:
            self.assertIsInstance(full_wrapped, CheckpointStorageWormReader)
            self.assertEqual((await full_wrapped.discover_streams("a", "l")).stream_keys, ())

        # Reconciler._load_worm with allowlist expected_start_versions="any" (pinned is None)
        from dapr_ledger.allowlist import AllowlistPolicy
        from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
        from dapr_ledger.reconcile import Reconciler
        from dapr_ledger.testing import InMemoryLedgerStorage

        any_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["*"])},
                expected_start_versions={"app1/orders/*": "any"},
            )
        )
        rec = Reconciler(
            app_id="app1",
            producer_storage=InMemoryLedgerStorage(),
            worm_reader=AzureBlobWormReader(blob_service_client=svc),
            key_resolver=LocalPemKeyResolver(inline_pems={}),
            policy=any_policy,
        )
        loaded = await rec.inspect("orders", "s1")
        self.assertEqual(loaded.report.stream_key, "s1")

    async def test_deepened_worm_reader_seam_invariants(self) -> None:
        from dapr_ledger.allowlist import AllowlistPolicy
        from dapr_ledger.checkpoint import CheckpointReceiver
        from dapr_ledger.errors import StorageUnavailableError
        from dapr_ledger.ledger import Ledger
        from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
        from dapr_ledger.reconcile import Reconciler
        from dapr_ledger.testing import InMemoryLedgerStorage
        from dapr_ledger.worm import (
            CursorTipWormReader,
            TailWormReader,
            probe_full_stream,
            probe_stream_tail,
        )
        from dapr_ledger.worm_publisher import InMemoryWormPublisher
        from dapr_ledger.worm_readers import (
            AzureBlobWormReader,
            DaprStateWormReader,
            FileWormReader,
        )

        # 1. Structural seam checks across all adapters
        with tempfile.TemporaryDirectory() as td:
            cp_path = Path(td) / "checkpoints.jsonl"
            cp_path.write_text("", encoding="utf-8")
            file_r = FileWormReader(cp_path)
            self.assertFalse(isinstance(file_r, TailWormReader))
            self.assertFalse(isinstance(file_r, CursorTipWormReader))

            mem_pub = InMemoryWormPublisher()
            self.assertTrue(isinstance(mem_pub, TailWormReader))
            self.assertFalse(isinstance(mem_pub, CursorTipWormReader))

            az_r = AzureBlobWormReader(blob_service_client=_FakeBlobService())
            self.assertTrue(isinstance(az_r, TailWormReader))
            self.assertFalse(isinstance(az_r, CursorTipWormReader))

            dapr_r = DaprStateWormReader(dapr_http_url="http://127.0.0.1:3500")
            self.assertTrue(isinstance(dapr_r, TailWormReader))
            self.assertFalse(isinstance(dapr_r, CursorTipWormReader))
            await dapr_r.close()

            # 2. Single strict total max_probes budget on probe_full_stream & probe_stream_tail
            records, resolver, _ = await _make_checkpoints(self.signer, stream_counts={"s1": 3})
            by_ver = {r.entry.version: r for r in records}

            async def _fetch(v: int) -> CheckpointRecord | None:
                return by_ver.get(v)

            with self.assertRaises(StorageUnavailableError):
                await probe_stream_tail(_fetch, after_version=0, through_version=2, max_probes=2)
            with self.assertRaises(StorageUnavailableError):
                await probe_stream_tail(_fetch, after_version=0, through_version=4, max_probes=3)
            with self.assertRaises(StorageUnavailableError):
                await probe_full_stream(
                    _fetch,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    seed_versions=(1,),
                    max_probes=2,
                )
            # Fail fast before gap backfill when remaining budget cannot cover missing span
            sparse = {
                1: records[0],
                5: records[2].model_copy(
                    update={"entry": records[2].entry.model_copy(update={"version": 5})}
                ),
            }

            async def _fetch_sparse(v: int) -> CheckpointRecord | None:
                return sparse.get(v)

            with self.assertRaises(StorageUnavailableError):
                await probe_full_stream(
                    _fetch_sparse,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    seed_versions=(1, 5),
                    max_probes=3,
                    check_checkpoint_bounds=True,
                )
            # Corrupt single-stream halt blob recorded as parse_issue in decode_worm_azure_blobs
            corrupt_halt_svc = _FakeBlobService()
            corrupt_halt_svc.containers.setdefault("incidents", {})["halts/app1/orders/s1.json"] = (
                b"{bad"
            )
            corrupt_batch = await decode_worm_azure_blobs(
                AzureBlobClient(blob_service_client=corrupt_halt_svc),
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                include_halts=True,
            )
            self.assertEqual(len(corrupt_batch.parse_issues), 1)

            # Valid halt blob in multi-stream prefix scan (include_halts=True, stream_key=None)
            valid_halt = SecurityIncident(
                incident_id="inc-ms",
                detected_at="2026-12-12T12:00:00Z",
                reason="fork_detected:v1",
                halted=True,
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                raw_event={},
            )
            ms_svc = _FakeBlobService()
            ms_svc.containers.setdefault("incidents", {})["halts/app1/orders/s1.json"] = (
                valid_halt.model_dump_json().encode()
            )
            ms_batch = await decode_worm_azure_blobs(
                AzureBlobClient(blob_service_client=ms_svc),
                app_id="app1",
                ledger_id="orders",
                include_halts=True,
            )
            self.assertEqual(ms_batch.halts.get(("app1", "orders", "s1")), valid_halt)

            # Prefix backfill budget overflow (min_rec_start < start_ver)
            cp_v5 = records[2].model_copy(
                update={
                    "entry": records[2].entry.model_copy(update={"version": 5}),
                    "start_version": 5,
                }
            )
            cp_v6 = records[2].model_copy(
                update={
                    "entry": records[2].entry.model_copy(update={"version": 6}),
                    "start_version": 1,
                }
            )
            prefix_map = {1: records[0], 5: cp_v5, 6: cp_v6}

            async def _fetch_prefix(v: int) -> CheckpointRecord | None:
                return prefix_map.get(v)

            with self.assertRaises(StorageUnavailableError):
                await probe_full_stream(
                    _fetch_prefix,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    initial_records=[cp_v5, cp_v6],
                    seed_versions=(),
                    max_probes=3,
                    check_checkpoint_bounds=True,
                )

            # 3. CheckpointStorageWormReader auto-discovers on plain InMemoryCheckpointStorage;
            #    bare WormStreamReader raises ValueError on verify()/restore()
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])
                    }
                )
            )
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=self.signer,
                publisher=pub,
            )
            await ledger.append({"v": 1}, actor="a", notes="v1", stream_key="s1")
            await ledger.flush()
            cp_store = InMemoryCheckpointStorage()
            rx = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=policy)
            await rx.handle_event(pub.events[0].model_dump(mode="json"))

            gate_rep = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp_store,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertTrue(gate_rep.ok)
            self.assertEqual([s.stream_key for s in gate_rep.ledgers[0].streams], ["s1"])

            class _BareStreamReader:
                async def get_checkpoint(self, *_a: Any):
                    return None

                async def get_latest_checkpoint(self, *_a: Any):
                    return None

                async def get_cursor(self, *_a: Any):
                    return None, None

                async def get_halt(self, *_a: Any):
                    return None

            bare_rec = Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=_BareStreamReader(),  # type: ignore[arg-type]
                key_resolver=resolver,
            )
            with self.assertRaisesRegex(ValueError, "stream discovery"):
                await bare_rec.verify(["orders"])
            with self.assertRaisesRegex(ValueError, "stream discovery"):
                await bare_rec.restore(["orders"])

            # 4. Shared AzureBlobClient reuse between verify_worm_azure_blob and AzureBlobWormReader
            svc = _FakeBlobService()
            az_cp = AzureBlobCheckpointStorage(blob_service_client=svc)
            await az_cp.put_checkpoint_if_absent(records[0])
            async with AzureBlobClient(blob_service_client=svc) as shared_blobs:
                offline_rep = await verify_worm_azure_blob(
                    blobs=shared_blobs, key_resolver=resolver
                )
                self.assertTrue(offline_rep.valid)
                async with AzureBlobWormReader(blobs=shared_blobs) as live_reader:
                    live_loaded = await live_reader.load_stream("app1", "orders", "s1")
                    self.assertEqual(len(live_loaded.records), 1)
                    self.assertIsNone(live_loaded.cursor)


if __name__ == "__main__":
    unittest.main()
