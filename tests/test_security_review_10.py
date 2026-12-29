from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock

import httpx2
from pydantic import ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.file_storage import FileCheckpointStorage
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerPolicyRecord,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner, NoopKeyResolver
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import (
    DaprStateWatermarkStore,
    FileWatermarkStore,
    VerificationWatermark,
    WatermarkAnchor,
    validate_watermark_advance,
    verify_against_watermark,
)
from dapr_ledger.worm import (
    CursorTipWormReader,
    DiscoveredStreams,
    LoadedWormTail,
    parse_worm_record,
    probe_stream_tail,
)
from dapr_ledger.worm_readers import AzureBlobWormReader, FileWormReader


class TestFinding1UntrustedIncidentIds(unittest.IsolatedAsyncioTestCase):
    async def test_rejected_event_caps_untrusted_app_and_ledger_ids(self) -> None:
        storage = InMemoryCheckpointStorage()
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "orders-app": AppAllowlistEntry(
                        ledgers=["orders"],
                        key_ids=["k1"],
                    )
                },
                expected_start_versions={"orders-app/orders/*": 1},
            )
        )
        receiver = CheckpointReceiver(
            storage=storage,
            key_resolver=NoopKeyResolver(),
            policy=policy,
        )
        oversized = "a" * 500
        res = await receiver.handle_event(
            {
                "type": "com.dapr.ledger.entry.appended.v1",
                "entry": {
                    "app_id": oversized,
                    "ledger_id": "l" * 500,
                    "stream_key": "s" * 500,
                },
            }
        )
        self.assertEqual(res.action, "DROP")
        assert res.incident is not None
        self.assertLessEqual(len(res.app_id or ""), 256)
        self.assertLessEqual(len(res.ledger_id or ""), 256)
        self.assertIn("truncated", res.app_id or "")
        self.assertIn("truncated", res.ledger_id or "")

    async def test_record_incident_caps_fallback_ids_when_entry_is_none(self) -> None:
        storage = InMemoryCheckpointStorage()
        tracker = IncidentTracker(storage)
        incident = await tracker.record_incident(
            reason="invalid_signature",
            raw_event={"bad": True},
            app_id="a" * 500,
            ledger_id="l" * 500,
            stream_key="s" * 500,
        )
        self.assertLessEqual(len(incident.app_id or ""), 256)
        self.assertLessEqual(len(incident.ledger_id or ""), 256)
        self.assertLessEqual(len(incident.stream_key or ""), 256)
        self.assertIn("truncated", incident.app_id or "")
        self.assertIn("truncated", incident.ledger_id or "")
        self.assertIn("truncated", incident.stream_key or "")

    def test_security_incident_rejects_oversized_ids(self) -> None:
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-1",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                app_id="a" * 257,
                raw_event={},
            )
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-2",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                ledger_id="l" * 257,
                raw_event={},
            )
        with self.assertRaises(ValidationError):
            SecurityIncident(
                incident_id="inc-3",
                detected_at="2026-01-01T00:00:00Z",
                reason="test",
                stream_key="s" * 257,
                raw_event={},
            )


class TestFinding2FilePolicyLogAndConfig(unittest.IsolatedAsyncioTestCase):
    async def test_corrupted_policy_log_raises_storage_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()
            storage.policies_path.write_text("{not valid json\n", encoding="utf-8")
            with self.assertRaises(StorageUnavailableError):
                await storage.get_ledger_policy("app1", "orders")

    async def test_duplicate_policy_append_is_idempotent_under_precheck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            storage = FileCheckpointStorage(root)
            await storage.ensure_containers()
            rec = LedgerPolicyRecord(
                app_id="app1",
                ledger_id="orders",
                marker="sealed",
                recorded_at="2026-01-01T00:00:00Z",
            )
            await storage.put_ledger_policy_if_absent(rec)
            await storage.put_ledger_policy_if_absent(rec)
            lines = [
                line
                for line in storage.policies_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(lines), 1)
            self.assertEqual(
                await storage.get_ledger_policy("app1", "orders"), frozenset({"sealed"})
            )

    @unittest.skipIf(
        importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("jwt") is None,
        "fastapi/pyjwt not installed",
    )
    def test_reference_config_exposes_checkpoint_policies_file_and_autodetects(self) -> None:
        from dapr_ledger.reference.config import ReferenceConfig

        with tempfile.TemporaryDirectory() as tmp:
            policies = Path(tmp) / "custom-policies.jsonl"
            cfg = ReferenceConfig.from_env({"CHECKPOINT_POLICIES_FILE": str(policies)})
            self.assertEqual(cfg.storage_backend, "file")
            self.assertEqual(cfg.checkpoint_policies_file, policies)
            storage = cfg.build_storage()
            self.assertIsInstance(storage, FileCheckpointStorage)
            assert isinstance(storage, FileCheckpointStorage)
            self.assertEqual(storage.policies_path, policies)

            incidents = Path(tmp) / "custom-incidents.jsonl"
            cfg_inc = ReferenceConfig.from_env({"CHECKPOINT_INCIDENTS_FILE": str(incidents)})
            self.assertEqual(cfg_inc.storage_backend, "file")


class _DictWormReader(CursorTipWormReader):
    def __init__(self, storage: InMemoryCheckpointStorage) -> None:
        self._storage = storage

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        return await self._storage.get_cursor(app_id, ledger_id, stream_key)

    async def get_checkpoint(self, app_id: str, ledger_id: str, stream_key: str, version: int):
        return await self._storage.get_checkpoint(app_id, ledger_id, stream_key, version)

    async def get_halt(self, app_id: str, ledger_id: str, stream_key: str):
        return await self._storage.get_halt(app_id, ledger_id, stream_key)


class TestFinding3CursorRecoveryAndIsolation(unittest.IsolatedAsyncioTestCase):
    async def test_get_cursor_recovers_deleted_cursor_with_pinned_start_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryCheckpointStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            for i in range(1, 6):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["orders"],
                            key_ids=[signer.key_id],
                        )
                    },
                    expected_start_versions={"app1/orders/s1": 5},
                )
            )
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
            )
            res = await receiver.handle_event(pub.events[4].model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS", res.detail)

            # Delete mutable cursor and disable get_latest_checkpoint to force pinned recovery
            storage.cursors.clear()
            storage.get_latest_checkpoint = AsyncMock(return_value=None)  # type: ignore[method-assign]

            cur = await receiver.get_cursor("app1", "orders", "s1")
            assert cur is not None
            self.assertEqual(cur.start_version, 5)
            self.assertEqual(cur.last_version, 5)

    async def test_worm_reader_ignores_tampered_cursor_and_preserves_halt_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = InMemoryCheckpointStorage()
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            entry = await ledger.append({"n": 1}, actor="u", notes="ok", stream_key="s1")
            await ledger.flush()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["orders"],
                            key_ids=[signer.key_id],
                        )
                    },
                    expected_start_versions={"app1/orders/*": 1},
                )
            )
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=resolver,
                policy=policy,
            )
            await receiver.handle_event(pub.events[-1].model_dump(mode="json"))

            # Tamper mutable cursor with bogus metadata/status
            tampered = StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                start_version=999,
                last_version=1,
                last_entry_hash="0" * 64,
                last_checkpoint_hash="0" * 64,
                status="halted",
                updated_at="2026-01-01T00:00:00Z",
            )
            _, etag = await storage.get_cursor("app1", "orders", "s1")
            await storage.put_cursor(tampered, etag)
            reader = _DictWormReader(storage)
            loaded = await reader.load_stream("app1", "orders", "s1")
            self.assertEqual(loaded.missing_versions, ())
            assert loaded.cursor is not None
            self.assertEqual(loaded.cursor.start_version, 1)
            self.assertEqual(loaded.cursor.last_version, 1)
            self.assertEqual(loaded.cursor.last_entry_hash, entry.entry_hash)
            self.assertEqual(loaded.cursor.status, "active")

            # Halt-only stream (no checkpoints) should synthesize a halted cursor
            halt_storage = InMemoryCheckpointStorage()
            await halt_storage.put_incident(
                SecurityIncident(
                    incident_id="h1",
                    detected_at="2026-01-01T00:00:00Z",
                    reason="fork_detected",
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s2",
                    version=1,
                    halted=True,
                    raw_event={},
                )
            )
            halt_reader = _DictWormReader(halt_storage)
            halt_loaded = await halt_reader.load_stream("app1", "orders", "s2")
            assert halt_loaded.cursor is not None
            self.assertEqual(halt_loaded.cursor.status, "halted")
            self.assertEqual(halt_loaded.cursor.stream_key, "s2")

    async def test_receiver_client_get_cursor_validates_schema_and_identity(self) -> None:
        bad_schema_transport = httpx2.MockTransport(
            lambda _req: httpx2.Response(200, json={"not": "a cursor"})
        )
        async with CheckpointReceiverClient(
            "http://receiver.local",
            transport=bad_schema_transport,
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_cursor("app1", "orders", "s1")

        mismatch_payload = StreamCursor(
            app_id="other-app",
            ledger_id="orders",
            stream_key="s1",
            start_version=1,
            last_version=1,
            last_entry_hash="a" * 64,
            last_checkpoint_hash="b" * 64,
            updated_at="2026-01-01T00:00:00Z",
        ).model_dump()
        mismatch_transport = httpx2.MockTransport(
            lambda _req: httpx2.Response(200, json=mismatch_payload)
        )
        async with CheckpointReceiverClient(
            "http://receiver.local",
            transport=mismatch_transport,
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_cursor("app1", "orders", "s1")


class _TailWormReader(_DictWormReader):
    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        keys = {
            c.stream_key
            for c in await self._storage.list_cursors()
            if c.app_id == app_id and c.ledger_id == ledger_id
        }
        return DiscoveredStreams.from_keys(keys)

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = 10_000,
    ) -> LoadedWormTail:
        recs = []
        for ver in range(after_version + 1, through_version + 1):
            rec = await self._storage.get_checkpoint(app_id, ledger_id, stream_key, ver)
            if rec is not None:
                recs.append(rec)
        return LoadedWormTail(records=tuple(recs), missing_versions=())


class TestFinding4OfflineAndChainReset(unittest.IsolatedAsyncioTestCase):
    async def test_file_worm_reader_returns_cursor_less_full_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp_path = Path(tmp) / "checkpoints.jsonl"
            cp_path.write_text("", encoding="utf-8")
            reader = FileWormReader(cp_path)
            loaded = await reader.load_stream("app1", "orders", "s1")
            self.assertEqual(loaded.records, ())
            self.assertIsNone(loaded.cursor)
            self.assertFalse(isinstance(reader, CursorTipWormReader))

    async def test_incremental_gate_loads_worm_tail_first_and_allows_worm_chain_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(
                            ledgers=["orders"],
                            key_ids=[signer.key_id],
                            chain_reset_ledgers=["orders"],
                        )
                    }
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
                on_tamper="continue",
            )
            await ledger.append({"n": 1}, actor="u", notes="v1", stream_key="s1")
            await ledger.flush()
            res1 = await rx.handle_event(pub.events[-1].model_dump(mode="json"))
            self.assertEqual(res1.action, "SUCCESS", res1.detail)
            cp1 = await cp.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1 is not None

            # Record watermark at v1
            wm_store = FileWatermarkStore(Path(tmp) / "watermarks")
            await wm_store.put_watermark(
                VerificationWatermark(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    verified_version=1,
                    verified_entry_hash=cp1.entry_hash,
                    verified_checkpoint_hash=cp1.checkpoint_hash,
                    verified_at="2026-01-01T00:00:00Z",
                )
            )

            # Tamper v1 in producer storage and append a Chain Reset v2
            prod.docs["orders"][0]["notes"] = "tampered-v1"
            await ledger.append({"n": 2}, actor="u", notes="reset-v2", stream_key="s1")
            await ledger.flush()
            res2 = await rx.handle_event(pub.events[-1].model_dump(mode="json"))
            self.assertEqual(res2.action, "SUCCESS", res2.detail)

            tail_reader = _TailWormReader(cp)
            reconciler = Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            )
            res_gate = await reconciler.verify(["orders"])
            self.assertTrue(res_gate.ok, res_gate.ledgers[0].streams)
            updated_wm = await wm_store.get_watermark("app1", "orders", "s1")
            assert updated_wm is not None
            self.assertEqual(updated_wm.verified_version, 2)

            # Also verify reset_at_next on incremental gate (v3 is uncheckpointed Chain Reset)
            prod.docs["orders"][1]["notes"] = "tampered-v2"
            await ledger.append({"n": 3}, actor="u", notes="reset-v3", stream_key="s1")
            await ledger.flush()
            replay_pub = InMemoryEventPublisher()
            res_next = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
                publisher=replay_pub,
                watermark_store=wm_store,
            ).verify(["orders"])
            self.assertTrue(res_next.ok, res_next.ledgers[0].streams)
            self.assertEqual(res_next.ledgers[0].streams[0].replayed_versions, [3])

            # Full-load gate with accepted WORM chain reset supersedes earlier producer tamper
            res_full = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"], full_verify=True)
            self.assertTrue(res_full.ok, res_full.ledgers[0].streams)

            # Ingest v3 so prod_ver == worm_ver with reset_superseded -> in_sync
            res3 = await rx.handle_event(pub.events[-1].model_dump(mode="json"))
            self.assertEqual(res3.action, "SUCCESS", res3.detail)
            res_full_sync = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"], full_verify=True)
            self.assertTrue(res_full_sync.ok, res_full_sync.ledgers[0].streams)
            self.assertEqual(res_full_sync.ledgers[0].streams[0].status, "in_sync")

            # Incremental with wm at v1 skips superseded v2 in worm_by_ver (ver < verify_start)
            res_inc_reset = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            ).verify(["orders"])
            self.assertTrue(res_inc_reset.ok, res_inc_reset.ledgers[0].streams)

            # Full-load gate catches vanishing producer head (empty WORM -> missing_version)
            class _VanishingProd(InMemoryLedgerStorage):
                async def get_history(self, *args, **kwargs):
                    return []

            van = _VanishingProd()
            van.docs["orders"] = list(prod.docs["orders"])
            empty_cp = InMemoryCheckpointStorage()
            res_van = await Reconciler(
                app_id="app1",
                producer_storage=van,
                worm_reader=_TailWormReader(empty_cp),
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"], full_verify=True)
            self.assertFalse(res_van.ok)
            self.assertEqual(res_van.ledgers[0].streams[0].status, "tampered")

            # Incremental gate catches missing WORM version in producer (ver not in prod_by_ver)
            # when producer has v1 and v3 (v2 deleted in producer, WORM has v1..v3 with v2 reset)
            del_v2_prod = InMemoryLedgerStorage()
            del_v2_prod.docs["orders"] = [d for d in prod.docs["orders"] if d["version"] != 2]
            del_v2_wm = FileWatermarkStore(Path(tmp) / "watermarks_del")
            await del_v2_wm.put_watermark(
                VerificationWatermark(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    verified_version=1,
                    verified_entry_hash=cp1.entry_hash,
                    verified_checkpoint_hash=cp1.checkpoint_hash,
                    verified_at="2026-01-01T00:00:00Z",
                )
            )
            res_del_v2 = await Reconciler(
                app_id="app1",
                producer_storage=del_v2_prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
                watermark_store=del_v2_wm,
            ).verify(["orders"])
            self.assertTrue(res_del_v2.ok, res_del_v2.ledgers[0].streams)

            # Exercise `ver < verify_start` directly with wm at v1 and WORM containing v2 + reset v3
            wm_v1_again = FileWatermarkStore(Path(tmp) / "watermarks_v1")
            await wm_v1_again.put_watermark(
                VerificationWatermark(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    verified_version=1,
                    verified_entry_hash=cp1.entry_hash,
                    verified_checkpoint_hash=cp1.checkpoint_hash,
                    verified_at="2026-01-01T00:00:00Z",
                )
            )
            res_skip = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=tail_reader,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_v1_again,
            ).verify(["orders"])
            self.assertTrue(res_skip.ok, res_skip.ledgers[0].streams)

            # Exercise cursor-tip fast-path branches
            class _FastWormReader(_DictWormReader):
                async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
                    return DiscoveredStreams.from_keys(["s1"])

            fast_reader = _FastWormReader(cp)
            # 1) Fast path with tampered producer policy snapshot -> policy_reasons
            from dapr_ledger.models import POLICY_STREAM_KEY

            bad_pol_prod = InMemoryLedgerStorage()
            bad_pol_prod.docs["orders"] = list(prod.docs["orders"])
            snap = prod.snapshots[("orders", POLICY_STREAM_KEY)]
            bad_pol_prod.snapshots[("orders", POLICY_STREAM_KEY)] = snap.model_copy(
                update={"signature": "A" * 88}
            )
            res_fast_pol = await Reconciler(
                app_id="app1",
                producer_storage=bad_pol_prod,
                worm_reader=fast_reader,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res_fast_pol.ok)

            # 2) Fast path with prod_ver == worm_ver and tampered producer entry -> tampered
            tamp_prod = InMemoryLedgerStorage()
            tamp_prod.docs["orders"] = [dict(d) for d in prod.docs["orders"]]
            tamp_prod.docs["orders"][-1]["notes"] = "tampered"
            res_fast_tamp = await Reconciler(
                app_id="app1",
                producer_storage=tamp_prod,
                worm_reader=fast_reader,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res_fast_tamp.ok)

            # 3) Fast path _verify_producer_slice with mismatched reset candidate v3
            fake_reset_prod = InMemoryLedgerStorage()
            fake_reset_prod.docs["orders"] = [dict(d) for d in prod.docs["orders"]]
            fake_reset_prod.docs["orders"][2] = {
                **fake_reset_prod.docs["orders"][2],
                "prev_hash": None,
                "allow_chain_reset": True,
                "entry_hash": "f" * 64,
            }
            _, _, slice_reasons, _, _, _ = await Reconciler(
                app_id="app1",
                producer_storage=fake_reset_prod,
                worm_reader=fast_reader,
                key_resolver=resolver,
                policy=policy,
            )._verify_producer_slice(
                "orders",
                "s1",
                worm_reader=fast_reader,
                worm_ver=3,
                can_reset_ahead=True,
            )
            self.assertTrue(slice_reasons)


class TestFinding5WatermarksAndRestore(unittest.IsolatedAsyncioTestCase):
    def test_format_version_strict_and_reject_checkpoint_hash_downgrade(self) -> None:
        with self.assertRaises(ValidationError):
            VerificationWatermark(
                format_version=True,  # type: ignore[arg-type]
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                verified_version=1,
                verified_entry_hash="a" * 64,
                verified_at="2026-01-01T00:00:00Z",
            )
        existing = VerificationWatermark(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            verified_version=1,
            verified_entry_hash="a" * 64,
            verified_checkpoint_hash="c" * 64,
            verified_at="2026-01-01T00:00:00Z",
        )
        incoming = existing.model_copy(
            update={"verified_version": 2, "verified_checkpoint_hash": None}
        )
        with self.assertRaises(LedgerTamperedError) as ctx:
            validate_watermark_advance(existing, incoming)
        self.assertIn("mixed_worm_record_formats", ctx.exception.reasons)

    async def test_file_watermark_store_recursion_and_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wm_path = Path(tmp) / "wm.json"
            wm_path.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
            store = FileWatermarkStore(wm_path)
            with self.assertRaises(LedgerTamperedError):
                await store.get_watermark("app1", "orders", "s1")

            # Directory in place of file triggers OSError -> StorageUnavailableError
            dir_path = Path(tmp) / "wm_dir"
            dir_path.mkdir()
            bad_store = FileWatermarkStore(dir_path)
            wm = VerificationWatermark(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                verified_version=1,
                verified_entry_hash="a" * 64,
                verified_at="2026-01-01T00:00:00Z",
            )
            with self.assertRaises(StorageUnavailableError):
                await bad_store.get_watermark("app1", "orders", "s1")
            with self.assertRaises(StorageUnavailableError):
                await bad_store.put_watermark(wm)
            with self.assertRaises(StorageUnavailableError):
                await bad_store.list_watermarks("app1", "orders")

    async def test_dapr_watermark_store_missing_indexed_key_fails_closed(self) -> None:
        from unittest.mock import patch

        store = DaprStateWatermarkStore(store_name="wm-store", dapr_http_url="http://dapr.local")
        with (
            patch.object(store._http, "state_get", AsyncMock(return_value=(["s1"], "e1"))),
            patch.object(store._http, "state_bulk_get", AsyncMock(return_value={})),
            self.assertRaises(LedgerTamperedError),
        ):
            await store.list_watermarks("app1", "orders")

    async def test_check_watermark_match_and_restore_stream_gate_enforcement(self) -> None:
        wm = VerificationWatermark(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            verified_version=2,
            verified_entry_hash="a" * 64,
            verified_checkpoint_hash="c" * 64,
            verified_at="2026-01-01T00:00:00Z",
        )
        fail = verify_against_watermark(
            wm,
            worm_head_version=2,
            producer_head_version=2,
            anchor=WatermarkAnchor(version=2, entry_hash="a" * 64, checkpoint_hash=None),
            is_direct_records=True,
        )
        self.assertFalse(fail.ok)
        self.assertEqual(fail.issue_kind, "tampered")
        self.assertIn("mixed_worm_record_formats", fail.reasons)

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rx = CheckpointReceiver(storage=cp, key_resolver=resolver, policy=policy)
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"n": 1}, actor="u", notes="v1", stream_key="s1")
            await ledger.flush()
            await rx.handle_event(pub.events[-1].model_dump(mode="json"))

            # Rollback against watermark blocks restore
            wm_store = FileWatermarkStore(Path(tmp) / "wm.json")
            await wm_store.put_watermark(wm.model_copy(update={"verified_version": 5}))
            res_rb = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            ).restore(["orders"])
            self.assertFalse(res_rb.ok)
            self.assertEqual(res_rb.ledgers[0].streams[0].status, "rollback_detected")

            # Fork against watermark blocks restore
            cp1 = await cp.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1 is not None
            wm_fork = FileWatermarkStore(Path(tmp) / "wm_fork.json")
            await wm_fork.put_watermark(
                wm.model_copy(update={"verified_version": 1, "verified_entry_hash": "0" * 64})
            )
            res_fk = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_fork,
            ).restore(["orders"])
            self.assertFalse(res_fk.ok)

            # Clean restore persists watermark on restore_from_worm, retry_unpublished, and in_sync
            wm_ok = FileWatermarkStore(Path(tmp) / "wm_ok.json")
            empty_prod = InMemoryLedgerStorage()
            res_restored = await Reconciler(
                app_id="app1",
                producer_storage=empty_prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_ok,
            ).restore(["orders"], stream_keys=["s1"])
            self.assertTrue(res_restored.ok)
            persisted = await wm_ok.get_watermark("app1", "orders", "s1")
            assert persisted is not None
            self.assertEqual(persisted.verified_version, 1)

            res_sync = await Reconciler(
                app_id="app1",
                producer_storage=empty_prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_ok,
            ).restore(["orders"], stream_keys=["s1"])
            self.assertTrue(res_sync.ok)

            await ledger.append({"n": 2}, actor="u", notes="v2", stream_key="s1")
            await ledger.flush()
            res_ahead = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_ok,
            ).restore(["orders"], stream_keys=["s1"], replay_ahead=False)
            self.assertTrue(res_ahead.ok)

            # Empty stream restore skips watermark persistence cleanly
            res_empty = await Reconciler(
                app_id="app1",
                producer_storage=empty_prod,
                worm_reader=_TailWormReader(cp),
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_ok,
            ).restore(["orders"], stream_keys=["empty-stream"])
            self.assertTrue(res_empty.ok)


class TestFinding6ForbidUnsignedAndUnusedReceiverUrl(unittest.TestCase):
    def test_allowlist_policy_rejects_allow_unsigned_on_load_and_hot_reload(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            signed_cfg = {"apps": {"app1": {"ledgers": ["orders"], "key_ids": ["k1"]}}}
            unsigned_cfg = {
                "apps": {
                    "app1": {
                        "ledgers": ["orders"],
                        "key_ids": ["k1"],
                        "allow_unsigned": True,
                    }
                }
            }
            path.write_text(json.dumps(unsigned_cfg), encoding="utf-8")
            with self.assertRaises(ValueError):
                AllowlistPolicy.from_env({"ALLOWLIST_PATH": str(path)}, forbid_unsigned=True)

            # Start valid, then flip allow_unsigned=true on disk -> reload fails closed
            path.write_text(json.dumps(signed_cfg), encoding="utf-8")
            pol = AllowlistPolicy.from_env(
                {"ALLOWLIST_PATH": str(path)},
                forbid_unsigned=True,
                reload_interval_seconds=0.0,
            )
            path.write_text(json.dumps(unsigned_cfg), encoding="utf-8")
            self.assertFalse(pol.reload(force=True))
            self.assertFalse(pol.config.apps["app1"].allow_unsigned)

    @unittest.skipIf(
        importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("jwt") is None,
        "fastapi/pyjwt not installed",
    )
    def test_reference_config_sets_forbid_unsigned_outside_insecure_dev(self) -> None:
        import json

        from dapr_ledger.reference.config import ReferenceConfig

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            path.write_text(
                json.dumps(
                    {
                        "apps": {
                            "app1": {
                                "ledgers": ["orders"],
                                "key_ids": ["k1"],
                                "allow_unsigned": True,
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            cfg = ReferenceConfig.from_env({"ALLOWLIST_PATH": str(path)})
            with self.assertRaises(ValueError):
                cfg.build_policy()

    def test_reconcile_io_skips_unused_receiver_url_validation(self) -> None:
        from dapr_ledger.reconcile_io import JsonlWormSpec, ReconcileGateConfig

        with tempfile.TemporaryDirectory() as tmp:
            worm = Path(tmp) / "checkpoints.jsonl"
            worm.write_text("", encoding="utf-8")
            key = Path(tmp) / "k.pem"
            LocalSigner(key)
            cfg = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--worm-source",
                    "jsonl",
                    "--worm-jsonl",
                    str(worm),
                ],
                environ={
                    "LEDGER_STORAGE_BACKEND": "dapr",
                    "DAPR_HTTP_URL": "http://127.0.0.1:3500",
                    "CHECKPOINT_WORM_FILE": str(worm),
                    "LOCAL_PUBLIC_KEY_PATH": str(key),
                    "RECEIVER_URL": "ftp://invalid-unused-scheme.example",
                },
            )
            self.assertIsInstance(cfg.worm, JsonlWormSpec)


class TestFinding7WormParsingProbeBudgetAndAzureHalt(unittest.IsolatedAsyncioTestCase):
    def test_parse_worm_record_converts_recursion_error_to_value_error(self) -> None:
        from unittest.mock import patch

        with (
            patch("dapr_ledger.worm.json.loads", side_effect=RecursionError("max depth")),
            self.assertRaisesRegex(ValueError, "maximum nesting depth"),
        ):
            parse_worm_record("{}")

    async def test_probe_stream_tail_enforces_max_probes(self) -> None:
        async def _always_none(_v: int):
            return None

        with self.assertRaises(StorageUnavailableError):
            await probe_stream_tail(_always_none, after_version=0, through_version=5, max_probes=3)

        signer_tmp = tempfile.TemporaryDirectory()
        try:
            signer = LocalSigner(Path(signer_tmp.name) / "k.pem")
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"n": 1}, actor="u", notes="v1", stream_key="s1")
            await ledger.flush()
            ev = pub.events[0]

            calls = 0

            async def _always_ev(_v: int):
                nonlocal calls
                calls += 1
                return ev

            # Single strict total budget across range + upward rollback scan (ADR 0002)
            with self.assertRaises(StorageUnavailableError):
                await probe_stream_tail(
                    _always_ev, after_version=0, through_version=1, max_probes=2
                )
            self.assertEqual(calls, 2)

            calls = 0

            async def _two_evs(v: int):
                nonlocal calls
                calls += 1
                return ev if v <= 2 else None

            tail = await probe_stream_tail(
                _two_evs, after_version=0, through_version=1, max_probes=3
            )
            self.assertEqual(len(tail.records), 2)
            self.assertEqual(tail.missing_versions, ())
            self.assertEqual(calls, 3)
        finally:
            signer_tmp.cleanup()

    async def test_azure_blob_worm_reader_get_halt_point_reads_without_stale_cache(self) -> None:
        import sys

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from _fake_azure import FakeBlobServiceClient

        from dapr_ledger.storage import halt_blob_name

        svc = FakeBlobServiceClient()
        reader = AzureBlobWormReader(
            blob_service_client=svc,
            checkpoints_container="checkpoints",
            incidents_container="incidents",
        )
        # Discover streams with empty halts (no stale cache retained)
        self.assertEqual((await reader.discover_streams("app1", "orders")).stream_keys, ())
        self.assertIsNone(await reader.get_halt("app1", "orders", "s1"))

        # Write a halt marker directly after cache was populated
        inc = SecurityIncident(
            incident_id="h1",
            detected_at="2026-01-01T00:00:00Z",
            reason="fork_detected",
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            version=1,
            halted=True,
            raw_event={},
        )
        blob_name = halt_blob_name("app1", "orders", "s1")
        incidents = svc.containers.setdefault("incidents", {})
        incidents[blob_name] = inc.model_dump_json().encode("utf-8")

        # Direct point-read sees the new halt immediately
        got = await reader.get_halt("app1", "orders", "s1")
        assert got is not None
        self.assertEqual(got.incident_id, "h1")

        # Corrupted halt blob -> LedgerTamperedError
        incidents[blob_name] = b"{bad json"
        with self.assertRaises(LedgerTamperedError):
            await reader.get_halt("app1", "orders", "s1")

        # Mismatched halt identity -> LedgerTamperedError
        wrong = inc.model_copy(update={"stream_key": "other"})
        incidents[blob_name] = wrong.model_dump_json().encode("utf-8")
        with self.assertRaises(LedgerTamperedError):
            await reader.get_halt("app1", "orders", "s1")


class TestFinding8StorageAdapterFixes(unittest.IsolatedAsyncioTestCase):
    async def test_interleave_round_robin_limit_below_one(self) -> None:
        from dapr_ledger.storage import interleave_round_robin

        self.assertEqual(interleave_round_robin([[1, 2], [3, 4]], limit=0), [])
        self.assertEqual(interleave_round_robin([[1, 2], [3, 4]], limit=-1), [])

    async def test_file_worm_publisher_wraps_oserror(self) -> None:
        from unittest.mock import patch

        from dapr_ledger.worm_publisher import FileWormPublisher

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"n": 1}, actor="u", notes="v1", stream_key="s1")
            await ledger.flush()
            fpub = FileWormPublisher(Path(tmp) / "worm.jsonl")
            with (
                patch.object(fpub, "_publish_sync", side_effect=OSError("disk full")),
                self.assertRaises(StorageUnavailableError),
            ):
                await fpub.publish("ledger-entries", pub.events[0])

    async def test_postgres_get_pool_closes_and_clears_owned_pool_on_open_failure(self) -> None:
        from unittest.mock import patch

        from dapr_ledger.postgres import PostgresLedgerStorage

        class _FailOpenPool:
            def __init__(self, **_kwargs):
                self.closed = False

            async def open(self, wait: bool = True):
                raise RuntimeError("connect failed")

            async def close(self):
                self.closed = True

        store = PostgresLedgerStorage(conninfo="postgresql://unused")
        with (
            patch(
                "dapr_ledger.postgres._require_psycopg",
                return_value=(None, None, _FailOpenPool),
            ),
            self.assertRaisesRegex(RuntimeError, "connect failed"),
        ):
            await store._get_pool()
        self.assertIsNone(store._pool)

        # Injected pool (self._owns_pool=False) is NOT closed on failed open()
        injected = _FailOpenPool()
        store_inj = PostgresLedgerStorage(pool=injected)
        store_inj._pool_opened = False
        with self.assertRaisesRegex(RuntimeError, "connect failed"):
            await store_inj._get_pool()
        self.assertFalse(injected.closed)
        self.assertIs(store_inj._pool, injected)

    async def test_mongo_iter_unpublished_batches_validates_limit_eagerly(self) -> None:
        from dapr_ledger.mongo import MongoLedgerStorage

        store = MongoLedgerStorage(database=object(), auto_create_indexes=False)
        with self.assertRaises(ValueError):
            store.iter_unpublished_batches("orders", limit=0)

    async def test_dapr_state_halt_identity_and_history_with_gaps(self) -> None:
        import sys
        from unittest.mock import patch

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from _fake_dapr import FakeDaprSidecar

        from dapr_ledger.dapr_state import DaprStateCheckpointStorage, DaprStateLedgerStorage

        sidecar = FakeDaprSidecar("statestore")
        cp = DaprStateCheckpointStorage(
            store_name="statestore",
            dapr_http_url="http://dapr.local",
            transport=sidecar.transport(),
        )
        try:
            bad_inc = SecurityIncident(
                incident_id="h-bad",
                detected_at="2026-01-01T00:00:00Z",
                reason="fork_detected",
                app_id="other-app",
                ledger_id="orders",
                stream_key="s1",
                version=1,
                halted=True,
                raw_event={},
            )
            good_inc = bad_inc.model_copy(update={"incident_id": "h-good", "app_id": "app1"})
            good_key = cp._halt_key("app1", "orders", "s1")
            bad_key = cp._halt_key("app1", "orders", "s2")
            with patch.object(
                cp._http, "state_get", AsyncMock(return_value=(bad_inc.model_dump(), "e1"))
            ):
                with self.assertRaises(StorageUnavailableError):
                    await cp.get_halt("app1", "orders", "s1")

            with (
                patch.object(
                    cp._http,
                    "state_get",
                    AsyncMock(return_value=([good_key, bad_key], "e1")),
                ),
                patch.object(
                    cp._http,
                    "state_bulk_get",
                    AsyncMock(
                        return_value={
                            good_key: good_inc.model_dump(),
                            bad_key: bad_inc.model_dump(),
                        }
                    ),
                ),
            ):
                halts = await cp.list_halts()
                self.assertEqual([h.incident_id for h in halts], ["h-good"])
        finally:
            await cp.close()

        # get_history with limit skips missing v1 and still returns v2
        ls = DaprStateLedgerStorage(
            store_name="statestore",
            dapr_http_url="http://dapr.local",
            transport=sidecar.transport(),
        )
        try:
            v2_key = ls.entry_key("orders", "s1", 2)
            with (
                patch.object(ls._http, "state_get", AsyncMock(return_value=({"version": 2}, "e1"))),
                patch.object(
                    ls._http,
                    "state_bulk_get",
                    AsyncMock(return_value={v2_key: {"version": 2, "stream_key": "s1"}}),
                ),
            ):
                hist = await ls.get_history("orders", "s1", limit=1)
                self.assertEqual(len(hist), 1)
                self.assertEqual(hist[0]["version"], 2)
        finally:
            await ls.close()


class TestFinding9CiCheckShAndDockerfile(unittest.TestCase):
    def test_check_sh_ci_ghcr_and_dockerfile_hardening(self) -> None:
        root = Path(__file__).resolve().parents[1]
        check_sh = (root / "scripts" / "check.sh").read_text(encoding="utf-8")
        self.assertIn("from dapr_ledger.reference.app import load_dashboard_template", check_sh)
        self.assertNotIn("dapr_ledger.reference.dashboard", check_sh)

        ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for test_file in (
            "tests/test_storage_contract.py",
            "tests/test_unsigned_mode.py",
            "tests/test_security_review_10.py",
        ):
            self.assertIn(test_file, ci)

        for wf in (ci, (root / ".github" / "workflows" / "publish-ghcr.yml").read_text("utf-8")):
            self.assertIn("from dapr_ledger.reference.app import load_dashboard_template", wf)
            self.assertIn("dapr-ledger-reconcile", wf)
            self.assertIn("/dashboard", wf)

        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("ProxyHandler({})", dockerfile)


class TestFinding10LoadtestCheckGapsAndRunSh(unittest.TestCase):
    def test_check_gaps_uses_azure_blob_worm_reader_and_fails_closed(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for rel in (
            "playground/loadtest/check_gaps.py",
            "playground/loadtest_dapr_store_combined/check_gaps.py",
        ):
            src = (root / rel).read_text(encoding="utf-8")
            self.assertNotIn("OfflineWormReader.from_azure_blob", src)
            self.assertIn("async with AzureBlobWormReader(", src)
            self.assertIn("if not db_streams:", src)
            self.assertIn('p.get("errors")', src)
            self.assertIn("stream_keys=db_streams", src)
            self.assertIn("isinstance(db_ver, bool)", src)

    def test_run_sh_checks_coordinator_exit_code(self) -> None:
        root = Path(__file__).resolve().parents[1]
        run_sh = (root / "playground/loadtest_dapr_store_combined/run.sh").read_text("utf-8")
        self.assertIn("{{.State.ExitCode}}", run_sh)
        self.assertIn("COORD_EXIT", run_sh)


class TestFinding11CliAndBumpVersion(unittest.TestCase):
    def test_bump_version_pep440_regex_and_right_boundary(self) -> None:
        root = Path(__file__).resolve().parents[1]
        src = (root / "scripts" / "bump_version.sh").read_text(encoding="utf-8")
        self.assertIn("((a|b|rc)[0-9]+)?(\\.post[0-9]+)?(\\.dev[0-9]+)?", src)
        self.assertIn("([^0-9A-Za-z.-]|$)", src)

    def test_cli_attacks_and_verify_worm_validation(self) -> None:
        root = Path(__file__).resolve().parents[1]
        attacks = (root / "tools/ledger-cli/ledger_cli/attacks.py").read_text("utf-8")
        self.assertIn("public_key_export_path=cfg.public_key_export_path", attacks)
        self.assertIn("1 if version is None else version", attacks)
        self.assertIn("cfg.ledger_id if target_ledger is None else target_ledger", attacks)

        client = (root / "tools/ledger-cli/ledger_cli/client.py").read_text("utf-8")
        self.assertIn("--key-vault-allowed-hosts must not be blank", client)


class TestFinding12PlaygroundHardening(unittest.TestCase):
    def test_playground_scripts_helpers_workers_coordinators_and_benchmark(self) -> None:
        root = Path(__file__).resolve().parents[1]
        create_sh = (
            root / "playground/failure-modes/fm9-cursors-vs-worm/create_fault.sh"
        ).read_text("utf-8")
        self.assertIn('fm_compose "${COMPOSE_FILE}" stop producer', create_sh)

        fix_sh = (root / "playground/failure-modes/fm9-cursors-vs-worm/fix_fault.sh").read_text(
            "utf-8"
        )
        self.assertIn(
            "CHECKPOINT_INCIDENTS_FILE=/data/checkpoint-store/gen1/incidents.jsonl", fix_sh
        )

        wizard_sh = (root / "playground/failure-modes/wizard.sh").read_text("utf-8")
        self.assertIn("read --stream orders-fm1 --history --unverified", wizard_sh)

        lab = (root / "playground/failure-modes/common/lab_helper.py").read_text("utf-8")
        self.assertIn("contextlib.AsyncExitStack", lab)
        self.assertIn("elif resp.status_code != 404:", lab)

        bench = (root / "playground/benchmark/benchmark.py").read_text("utf-8")
        self.assertIn("{diff['overhead_ms']:+.3f}ms", bench)

        for coord_rel in (
            "playground/loadtest/coordinator.py",
            "playground/loadtest_dapr_store_combined/coordinator.py",
        ):
            coord = (root / coord_rel).read_text("utf-8")
            self.assertIn("latencies_ms entries must be finite and >= 0", coord)
        self.assertIn(
            '"workers_drain"', (root / "playground/loadtest/coordinator.py").read_text("utf-8")
        )


if __name__ == "__main__":
    unittest.main()
