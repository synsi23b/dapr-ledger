from __future__ import annotations

import hashlib
import json
import tempfile
import time
import unittest
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerEntryAppendedEvent,
    SecurityIncident,
)
from dapr_ledger.ops import (
    CapabilityConfig,
    CommandCenterConfig,
    DiagnosticsService,
    ManagedAppRegistry,
    OpsAuditTrail,
    OpsTransports,
    WormBrowserService,
)
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
)
from dapr_ledger.publisher import NullPublisher
from dapr_ledger.reconcile import GateResources, async_main
from dapr_ledger.reconcile_io import AzureBlobWatermarkSpec, FileWatermarkSpec
from dapr_ledger.reconcile_reports import (
    AzureBlobReportStore,
    FileReportStore,
    InMemoryReportStore,
    StoredVerificationRun,
    build_verification_run,
    maybe_save_gate_run,
)
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner, NoopKeyResolver
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import InMemoryWatermarkStore, VerificationWatermark
from dapr_ledger.worm import DiscoveredStreams, LoadedWormStream, WormReader
from dapr_ledger.worm_publisher import AzureBlobWormPublisher, FileWormPublisher
from dapr_ledger.worm_readers import AzureBlobWormReader, FileWormReader
from tests._fake_azure import FakeBlobServiceClient


def _sample_report(
    app_id: str = "app-a",
    *,
    ok: bool = True,
    mode: str = "verify",
    stream_ok: bool = True,
) -> Any:
    stream = SimpleNamespace(ok=stream_ok, stream_key="s1")
    ledger = SimpleNamespace(ledger_id="orders", ok=stream_ok, streams=[stream])
    data = {
        "app_id": app_id,
        "mode": mode,
        "dry_run": False,
        "ok": ok,
        "ledgers": [
            {
                "app_id": app_id,
                "ledger_id": "orders",
                "ok": stream_ok,
                "streams": [{"stream_key": "s1", "status": "in_sync", "ok": stream_ok}],
            }
        ],
    }
    return SimpleNamespace(
        app_id=app_id,
        mode=mode,
        ok=ok,
        ledgers=[ledger],
        model_dump=lambda mode="json": data,
    )


def _make_run(
    app_id: str = "app-a",
    run_id: str = "run-1",
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    *,
    ok: bool = True,
    exit_code: int = 0,
) -> StoredVerificationRun:
    start = started_at or datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
    finish = finished_at or (start + timedelta(milliseconds=250))
    return build_verification_run(
        app_id=app_id,
        trigger="cron",
        triggered_by="dapr-ledger-reconcile",
        mode="verify",
        full_verify=False,
        started_at=start,
        finished_at=finish,
        report=_sample_report(app_id, ok=ok, stream_ok=ok),
        exit_code=exit_code,
        run_id=run_id,
    )


class _CountingSubjectStore(InMemorySubjectStore):
    def __init__(self) -> None:
        super().__init__()
        self.batch_calls = 0

    async def get_many_by_subject_ids(self, subject_ids: Any) -> dict[str, Any]:
        self.batch_calls += 1
        return await super().get_many_by_subject_ids(subject_ids)


class _StubWormReader(WormReader):
    def __init__(
        self,
        streams: dict[tuple[str, str, str], LoadedWormStream] | None = None,
        *,
        discover_keys: dict[tuple[str, str], tuple[str, ...]] | None = None,
        halts: dict[tuple[str, str, str], SecurityIncident] | None = None,
    ) -> None:
        self._streams = streams or {}
        self._discover_keys = discover_keys or {}
        self._halts = halts or {}

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        keys = self._discover_keys.get((app_id, ledger_id), ())
        return DiscoveredStreams.from_keys(keys)

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        return self._halts.get((app_id, ledger_id, stream_key))

    async def load_stream(
        self, app_id: str, ledger_id: str, stream_key: str, *, probe_versions: Any = ()
    ) -> LoadedWormStream:
        return self._streams.get(
            (app_id, ledger_id, stream_key),
            LoadedWormStream(
                records=(),
                cursor=None,
                halt=self._halts.get((app_id, ledger_id, stream_key)),
                missing_versions=(),
            ),
        )


class TestVerificationReportStores(unittest.IsolatedAsyncioTestCase):
    async def test_in_memory_report_store_lifecycle_and_validation(self) -> None:
        store = InMemoryReportStore(max_runs_per_app=2)
        t0 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
        r1 = _make_run("app-a", "r1", t0)
        r2 = _make_run("app-a", "r2", t0 + timedelta(seconds=10))
        r3 = _make_run("app-a", "r3", t0 + timedelta(seconds=20))
        r_naive = _make_run("app-b", "rb1", datetime(2027, 1, 1, 1, 0, 0))

        self.assertIsNone(await store.latest_run("app-a"))
        self.assertIsNone(await store.get_run("app-a", "missing"))
        self.assertEqual(await store.save_run(r1), "r1")
        self.assertEqual(await store.save_run(r2), "r2")
        self.assertEqual(await store.save_run(r3), "r3")
        await store.save_run(r_naive)

        runs = await store.list_runs("app-a", limit=10)
        self.assertEqual([r.run_id for r in runs], ["r3", "r2"])
        self.assertIsNone(await store.get_run("app-a", "r1"))
        fetched = await store.get_run("app-a", "r2")
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched.run_id, "r2")
        latest = await store.latest_run("app-a")
        assert latest is not None
        self.assertEqual(latest.run_id, "r3")

        with self.assertRaises(ValueError):
            await store.get_run("app-a", "../escape")
        with self.assertRaises(ValueError):
            await store.get_run("app-a", ".hidden")
        with self.assertRaises(ValueError):
            await store.get_run("app-a", "a/b")
        await store.close()

    def test_build_verification_run_defaults_and_problem_counts(self) -> None:
        start = datetime(2027, 1, 1, 10, 0, 0)
        rep = _sample_report("app-a", ok=False, stream_ok=False)
        run = build_verification_run(
            app_id="app-a",
            trigger="manual",
            triggered_by="alice",
            mode="verify",
            full_verify=True,
            started_at=start,
            report=rep,
            exit_code=2,
        )
        self.assertEqual(len(run.run_id), 32)
        self.assertEqual(run.total_streams, 1)
        self.assertEqual(run.problem_streams, 1)
        self.assertFalse(run.ok)
        self.assertEqual(run.exit_code, 2)
        self.assertGreaterEqual(run.duration_ms, 0.0)

    async def test_file_report_store_atomic_pruning_and_bad_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FileReportStore(tmp, max_runs_per_app=2)
            self.assertEqual(await store.list_runs("app-a"), [])
            self.assertIsNone(await store.get_run("app-a", "r1"))
            self.assertIsNone(await store.latest_run("app-a"))

            t0 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
            for idx in range(3):
                await store.save_run(_make_run("app-a", f"r{idx}", t0 + timedelta(seconds=idx)))

            app_dir = Path(tmp) / "app-a"
            (app_dir / "notes.txt").write_text("ignore", encoding="utf-8")
            (app_dir / "99999999T000000000000Z_bad.json").write_text("{broken", encoding="utf-8")
            (app_dir / "nounderscore.json").write_text("{}", encoding="utf-8")

            with self.assertLogs("dapr_ledger.reconcile_reports", level="WARNING"):
                listed = await store.list_runs("app-a", limit=1)
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].run_id, "r2")

            self.assertIsNone(await store.get_run("app-a", "r0"))
            self.assertIsNotNone(await store.get_run("app-a", "r1"))
            self.assertIsNone(await store.get_run("app-a", "nonexistent"))
            await store.close()

    async def test_azure_blob_report_store_pruning_and_missing_container(self) -> None:
        fake_svc = FakeBlobServiceClient()
        blobs = AzureBlobClient(blob_service_client=fake_svc)
        store = AzureBlobReportStore(
            blobs=blobs, container_name="reconcile-state", max_runs_per_app=2
        )

        with self.assertRaises(ValueError):
            AzureBlobReportStore(blobs=blobs, container_name="   ")

        self.assertEqual(await store.list_runs("app-a"), [])
        self.assertIsNone(await store.get_run("app-a", "r1"))
        self.assertIsNone(await store.latest_run("app-a"))

        t0 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
        for idx in range(3):
            await store.save_run(_make_run("app-a", f"r{idx}", t0 + timedelta(seconds=idx)))

        listed = await store.list_runs("app-a", limit=10)
        self.assertEqual([r.run_id for r in listed], ["r2", "r1"])
        fetched = await store.get_run("app-a", "r1")
        assert fetched is not None
        self.assertEqual(fetched.run_id, "r1")
        self.assertIsNone(await store.get_run("app-a", "r0"))
        latest = await store.latest_run("app-a")
        assert latest is not None
        self.assertEqual(latest.run_id, "r2")

        # Simulate concurrent deletion between list and download
        orig_dl = blobs.download_blobs

        async def _dl_with_none(
            container: str, names: Any, **kw: Any
        ) -> list[tuple[str, bytes | None]]:
            res = await orig_dl(container, names, **kw)
            return [(n, None if i == 0 else raw) for i, (n, raw) in enumerate(res)]

        with patch.object(blobs, "download_blobs", side_effect=_dl_with_none):
            partial = await store.list_runs("app-a", limit=10)
        self.assertEqual(len(partial), 1)

        # Injected blobs must stay open on close; owned blobs must close.
        await store.close()
        self.assertFalse(fake_svc.closed)

        fake_owned = AzureBlobClient(blob_service_client=FakeBlobServiceClient())
        with patch("dapr_ledger.reconcile_reports.AzureBlobClient", return_value=fake_owned):
            owned_store = AzureBlobReportStore(account_url="https://example.blob.core.windows.net")
        with patch.object(fake_owned, "close", wraps=fake_owned.close) as close_spy:
            await owned_store.close()
        close_spy.assert_awaited_once()

    async def test_maybe_save_gate_run_backends_and_error_isolation(self) -> None:
        t0 = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
        rep = _sample_report("app-a")

        # Disabled by default
        cfg_none = SimpleNamespace(
            app_id="app-a", mode="verify", full_verify=False, watermark=None, azure=None
        )
        self.assertIsNone(
            await maybe_save_gate_run(cfg_none, rep, exit_code=0, started_at=t0, environ={})
        )

        # Enabled but no matching backend
        with self.assertLogs("dapr_ledger.reconcile_reports", level="WARNING"):
            self.assertIsNone(
                await maybe_save_gate_run(
                    cfg_none,
                    rep,
                    exit_code=0,
                    started_at=t0,
                    environ={"RECONCILE_SAVE_REPORTS": "1"},
                )
            )

        with tempfile.TemporaryDirectory() as tmp:
            # Explicit RECONCILE_REPORT_DIR
            rid = await maybe_save_gate_run(
                cfg_none,
                rep,
                exit_code=0,
                started_at=t0,
                environ={"RECONCILE_SAVE_REPORTS": "1", "RECONCILE_REPORT_DIR": tmp},
            )
            self.assertIsNotNone(rid)
            assert rid is not None
            self.assertIsNotNone(await FileReportStore(tmp).get_run("app-a", rid))

            # FileWatermarkSpec derived reports directory
            wm_path = Path(tmp) / "state" / "watermarks.json"
            cfg_fw = SimpleNamespace(
                app_id="app-a",
                mode="verify",
                full_verify=False,
                watermark=FileWatermarkSpec(wm_path),
                azure=None,
            )
            rid_fw = await maybe_save_gate_run(
                cfg_fw, rep, exit_code=0, started_at=t0, environ={"RECONCILE_SAVE_REPORTS": "true"}
            )
            assert rid_fw is not None
            self.assertIsNotNone(
                await FileReportStore(wm_path.parent / "reports").get_run("app-a", rid_fw)
            )

        # Azure via RECONCILE_REPORT_CONTAINER + resources.azure_blobs
        fake_svc = FakeBlobServiceClient()
        blobs = AzureBlobClient(blob_service_client=fake_svc)
        res = SimpleNamespace(azure_blobs=blobs)
        rid_az = await maybe_save_gate_run(
            cfg_none,
            rep,
            exit_code=0,
            started_at=t0,
            environ={"RECONCILE_SAVE_REPORTS": "1", "RECONCILE_REPORT_CONTAINER": "custom-reports"},
            resources=res,
        )
        assert rid_az is not None
        self.assertIsNotNone(
            await AzureBlobReportStore(blobs=blobs, container_name="custom-reports").get_run(
                "app-a", rid_az
            )
        )

        # Azure via AzureBlobWatermarkSpec + cfg.azure
        cfg_aw = SimpleNamespace(
            app_id="app-a",
            mode="verify",
            full_verify=False,
            watermark=AzureBlobWatermarkSpec(container="wm-reports"),
            azure=SimpleNamespace(
                connection_string=None, account_url="https://example.blob.core.windows.net"
            ),
        )
        fake_owned = AzureBlobClient(blob_service_client=fake_svc)
        with patch("dapr_ledger.reconcile_reports.AzureBlobClient", return_value=fake_owned):
            rid_aw = await maybe_save_gate_run(
                cfg_aw, rep, exit_code=0, started_at=t0, environ={"RECONCILE_SAVE_REPORTS": "1"}
            )
        assert rid_aw is not None
        self.assertIsNotNone(
            await AzureBlobReportStore(blobs=blobs, container_name="wm-reports").get_run(
                "app-a", rid_aw
            )
        )

        # Azure fallback when watermark=None and resources.azure_blobs is present
        rid_fb = await maybe_save_gate_run(
            cfg_none,
            rep,
            exit_code=0,
            started_at=t0,
            environ={"RECONCILE_SAVE_REPORTS": "1"},
            resources=res,
        )
        assert rid_fb is not None

        # Azure fallback when watermark is another spec (e.g. DaprWatermarkSpec)
        cfg_dw = SimpleNamespace(
            app_id="app-a",
            mode="verify",
            full_verify=False,
            watermark=SimpleNamespace(statestore="statestore"),
            azure=None,
        )
        rid_dw = await maybe_save_gate_run(
            cfg_dw,
            rep,
            exit_code=0,
            started_at=t0,
            environ={"RECONCILE_SAVE_REPORTS": "1"},
            resources=res,
        )
        assert rid_dw is not None

        # Transient save failure does not raise
        with (
            patch.object(
                blobs, "upload_blob_if_absent", side_effect=StorageUnavailableError("boom")
            ),
            self.assertLogs("dapr_ledger.reconcile_reports", level="WARNING"),
        ):
            self.assertIsNone(
                await maybe_save_gate_run(
                    cfg_none,
                    rep,
                    exit_code=0,
                    started_at=t0,
                    environ={"RECONCILE_SAVE_REPORTS": "1"},
                    resources=res,
                )
            )

    async def test_reconcile_async_main_persists_report_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(root / "k.pem", public_key_export_path=root / "k.pub.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            storage = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="id",
                storage=storage,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"id": "s1", "val": 1}, actor="alice", notes="init")
            await ledger.flush()
            worm_path = root / "worm.jsonl"
            worm_pub = FileWormPublisher(worm_path)
            for ev in pub.events:
                await worm_pub.publish("ledger-entries", ev)

            @asynccontextmanager
            async def _open(_cfg: Any) -> Any:
                yield GateResources(
                    storage=storage,
                    publisher=pub,
                    worm_reader=FileWormReader(worm_path),
                    key_resolver=resolver,
                    policy=None,
                    watermark_store=None,
                )

            report_dir = root / "reports"
            env = {
                "APP_ID": "app1",
                "LEDGER_IDS": "orders",
                "DAPR_HTTP_URL": "http://127.0.0.1:3500",
                "PUBLISHER_BACKEND": "none",
                "WORM_SOURCE": "jsonl",
                "CHECKPOINT_WORM_FILE": str(worm_path),
                "KEY_RESOLVER_BACKEND": "local",
                "LOCAL_PUBLIC_KEY_PATH": str(root / "k.pub.pem"),
                "RECONCILE_SAVE_REPORTS": "1",
                "RECONCILE_REPORT_DIR": str(report_dir),
            }
            code, payload = await async_main([], environ=env, open_resources=_open)
            self.assertEqual(code, 0, payload)
            self.assertTrue(payload["ok"])
            runs = await FileReportStore(report_dir).list_runs("app1")
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0].exit_code, 0)
            self.assertEqual(runs[0].trigger, "cron")


class TestDiagnosticsService(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "key.pem", public_key_export_path=self.root / "key.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def _build_registry(
        self,
        cfg_dict: dict[str, Any],
        transports: OpsTransports,
    ) -> ManagedAppRegistry:
        cfg = CommandCenterConfig.model_validate(cfg_dict)
        reg = ManagedAppRegistry(cfg, transports=transports)
        await reg.open()
        return reg

    async def test_fleet_overview_healthy_degraded_overdue_and_audit(self) -> None:
        s1 = InMemoryLedgerStorage()
        s2 = InMemoryLedgerStorage()
        s3 = InMemoryLedgerStorage()
        audit_storage = InMemoryLedgerStorage()
        audit = OpsAuditTrail(storage=audit_storage, publisher=NullPublisher())
        reports = InMemoryReportStore()
        now = datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC)

        # app-healthy: fresh ok run, 1 unpublished entry
        l1 = Ledger(
            app_id="app-healthy",
            ledger_id="orders",
            stream_key="id",
            storage=s1,
            signer=self.signer,
            publisher=NullPublisher(),
        )
        await l1.append({"id": "o1"}, actor="a", notes="create")
        s1.leases[("orders", "o1")] = ("worker-1", time.time() + 300)
        await reports.save_run(
            _make_run(
                "app-healthy",
                "ok-1",
                now - timedelta(seconds=60),
                now - timedelta(seconds=30),
                ok=True,
            )
        )

        # app-failed: latest run failed
        await reports.save_run(
            _make_run(
                "app-failed",
                "fail-1",
                now - timedelta(seconds=20),
                now - timedelta(seconds=10),
                ok=False,
                exit_code=2,
            )
        )

        # app-overdue: verify_interval_seconds=60, no run yet
        cfg = {
            "apps": [
                {
                    "app_id": "app-healthy",
                    "display_name": "Healthy App",
                    "ledgers": [{"ledger_id": "orders"}],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                    "verify_interval_seconds": 60,
                },
                {
                    "app_id": "app-failed",
                    "ledgers": [{"ledger_id": "orders"}],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                },
                {
                    "app_id": "app-overdue",
                    "ledgers": [{"ledger_id": "orders"}],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                    "verify_interval_seconds": 60,
                },
            ]
        }
        transports = OpsTransports(
            storages_by_app={"app-healthy": s1, "app-failed": s2, "app-overdue": s3},
            worm_readers_by_app={
                "app-healthy": _StubWormReader(),
                "app-failed": _StubWormReader(),
                "app-overdue": _StubWormReader(),
            },
        )
        async with await self._build_registry(cfg, transports) as reg:
            svc = DiagnosticsService(
                reg, report_store=reports, audit_trail=audit, clock=lambda: now
            )
            overview = await svc.get_fleet_overview()
            self.assertEqual(overview.healthy_apps, 1)
            self.assertEqual(overview.degraded_apps, 2)
            self.assertEqual(overview.total_unpublished, 1)
            self.assertTrue(overview.audit_enabled)
            self.assertEqual(overview.audit_stream_count, 0)
            by_id = {a.app_id: a for a in overview.apps}
            self.assertTrue(by_id["app-healthy"].ok)
            self.assertEqual(by_id["app-healthy"].active_leases, 1)
            self.assertFalse(by_id["app-healthy"].verify_overdue)
            self.assertFalse(by_id["app-failed"].ok)
            self.assertTrue(by_id["app-overdue"].verify_overdue)
            self.assertFalse(by_id["app-overdue"].ok)

            # Without report_store or audit_trail
            svc_bare = DiagnosticsService(reg)
            bare = await svc_bare.get_fleet_overview()
            self.assertFalse(bare.audit_enabled)
            self.assertEqual(bare.audit_stream_count, 0)

    async def test_get_ledger_streams_joins_filters_batch_and_tamper_propagation(self) -> None:
        storage = InMemoryLedgerStorage()
        wm_store = InMemoryWatermarkStore()
        subj_store = _CountingSubjectStore()
        kek = LocalAesKeyWrapper(b"\x11" * 32, active_key_id="k1")
        privacy = PrivacyManager(subj_store, key_wrapper=kek)
        policy = PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("email",))

        ledger = Ledger(
            app_id="app-u",
            ledger_id="users",
            stream_key="id",
            storage=storage,
            signer=self.signer,
            publisher=NullPublisher(),
            privacy=privacy,
            privacy_policy=policy,
        )
        e1 = await ledger.append(
            {"id": "alice@example.com", "email": "alice@example.com"},
            actor="alice@example.com",
            notes="signup",
        )
        await ledger.append(
            {"id": "bob@example.com", "email": "bob@example.com"},
            actor="bob@example.com",
            notes="signup",
        )
        # Mark alice published & add watermark; cut alice to .e2 so base is retired
        alice_rec = await subj_store.get_by_external_id("alice@example.com")
        assert alice_rec is not None
        await storage.mark_published("users", alice_rec.subject_id, 1)
        await subj_store.set_stream_epoch(
            alice_rec.subject_id, "users", f"{alice_rec.subject_id}.e2"
        )
        await wm_store.put_watermark(
            VerificationWatermark(
                app_id="app-u",
                ledger_id="users",
                stream_key=alice_rec.subject_id,
                verified_version=1,
                verified_entry_hash=e1.entry_hash,
                verified_at="2027-01-01T00:00:00Z",
            )
        )
        # Add synthetic snapshot_gap, rollback_suspected, and ahead_of_watermark streams
        bob_rec = await subj_store.get_by_external_id("bob@example.com")
        assert bob_rec is not None
        # Make a leased active stream with version 120 and no snapshot
        storage.docs.setdefault("users", []).append(
            {
                "app_id": "app-u",
                "ledger_id": "users",
                "stream_key": "big-stream",
                "version": 120,
                "entry_hash": "h120",
            }
        )
        storage.pub_cursors[("users", "big-stream")] = {"published_through": 120, "extra": []}
        storage.leases[("users", "big-stream")] = ("lease-bot", time.time() + 600)
        await wm_store.put_watermark(
            VerificationWatermark(
                app_id="app-u",
                ledger_id="users",
                stream_key="big-stream",
                verified_version=10,
                verified_entry_hash="h10",
                verified_at="2027-01-01T00:00:00Z",
            )
        )
        # Rollback suspected (head 1 < watermark 5)
        storage.docs.setdefault("users", []).append(
            {
                "app_id": "app-u",
                "ledger_id": "users",
                "stream_key": "rb-stream",
                "version": 1,
                "entry_hash": "h1",
            }
        )
        await storage.mark_published("users", "rb-stream", 1)
        await wm_store.put_watermark(
            VerificationWatermark(
                app_id="app-u",
                ledger_id="users",
                stream_key="rb-stream",
                verified_version=5,
                verified_entry_hash="h5",
                verified_at="2027-01-01T00:00:00Z",
            )
        )
        # Empty stream via cursor only
        storage.pub_cursors[("users", "empty-stream")] = {"published_through": 0, "extra": []}

        cfg = {
            "apps": [
                {
                    "app_id": "app-u",
                    "ledgers": [
                        {
                            "ledger_id": "users",
                            "privacy_policy": "user_ledger",
                            "encrypt_fields": ["email"],
                        }
                    ],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                    "privacy_enabled": True,
                },
                {
                    "app_id": "app-plain",
                    "ledgers": [{"ledger_id": "events"}],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                },
            ]
        }
        plain_storage = InMemoryLedgerStorage()
        plain_l = Ledger(
            app_id="app-plain",
            ledger_id="events",
            stream_key="id",
            storage=plain_storage,
            signer=self.signer,
            publisher=NullPublisher(),
        )
        await plain_l.append({"id": "ev1"}, actor="sys", notes="init")
        transports = OpsTransports(
            storages_by_app={"app-u": storage, "app-plain": plain_storage},
            worm_readers_by_app={"app-u": _StubWormReader(), "app-plain": _StubWormReader()},
            watermarks_by_app={"app-u": wm_store},
            subject_stores_by_app={"app-u": subj_store},
        )
        async with await self._build_registry(cfg, transports) as reg:
            svc = DiagnosticsService(reg)
            # Validation errors
            with self.assertRaises(ValueError):
                await svc.get_ledger_streams("app-u", "users", offset=-1)
            with self.assertRaises(ValueError):
                await svc.get_ledger_streams("app-u", "users", status_filter="bogus")
            with self.assertRaises(KeyError):
                await svc.get_ledger_streams("app-u", "unknown")

            page = await svc.get_ledger_streams("app-u", "users", limit=2, offset=0)
            self.assertEqual(subj_store.batch_calls, 1)  # Single bulk fetch, zero N+1
            self.assertEqual(page.total, 5)
            self.assertTrue(page.has_more)
            self.assertEqual(page.total_unpublished, 1)

            all_rows = {
                r.stream_key: r for r in (await svc.get_ledger_streams("app-u", "users")).items
            }
            self.assertEqual(all_rows[alice_rec.subject_id].epoch_label, "retired")
            self.assertEqual(all_rows[alice_rec.subject_id].external_id, "alice@example.com")
            self.assertEqual(all_rows[alice_rec.subject_id].in_sync_hint, "in_sync")
            self.assertEqual(all_rows[bob_rec.subject_id].epoch_label, "active")
            self.assertEqual(all_rows[bob_rec.subject_id].in_sync_hint, "behind")
            self.assertEqual(all_rows["big-stream"].in_sync_hint, "ahead_of_watermark")
            self.assertEqual(all_rows["rb-stream"].in_sync_hint, "rollback_suspected")
            self.assertEqual(all_rows["empty-stream"].in_sync_hint, "empty")

            # Filters & search
            self.assertEqual(
                len((await svc.get_ledger_streams("app-u", "users", status_filter="behind")).items),
                1,
            )
            self.assertEqual(
                len((await svc.get_ledger_streams("app-u", "users", status_filter="leased")).items),
                1,
            )
            self.assertEqual(
                len(
                    (
                        await svc.get_ledger_streams("app-u", "users", status_filter="snapshot_gap")
                    ).items
                ),
                1,
            )
            self.assertEqual(
                len(
                    (
                        await svc.get_ledger_streams("app-u", "users", status_filter="no_watermark")
                    ).items
                ),
                2,
            )
            self.assertEqual(
                len(
                    (
                        await svc.get_ledger_streams(
                            "app-u", "users", status_filter="retired_epoch"
                        )
                    ).items
                ),
                1,
            )
            self.assertEqual(
                len(
                    (
                        await svc.get_ledger_streams("app-u", "users", search="alice@example.com")
                    ).items
                ),
                1,
            )
            self.assertEqual(
                len(
                    (
                        await svc.get_ledger_streams(
                            "app-u", "users", search=bob_rec.subject_id[:8]
                        )
                    ).items
                ),
                1,
            )
            self.assertEqual(
                len((await svc.get_ledger_streams("app-u", "users", search="no-match-xyz")).items),
                0,
            )

            # Plain ledger without privacy/watermark
            plain_page = await svc.get_ledger_streams("app-plain", "events")
            self.assertEqual(plain_page.items[0].in_sync_hint, "behind")
            self.assertIsNone(plain_page.items[0].subject_id)
            self.assertFalse(plain_page.has_more)
            # Mark published -> no_watermark
            await plain_storage.mark_published("events", "ev1", 1)
            plain_page2 = await svc.get_ledger_streams("app-plain", "events")
            self.assertEqual(plain_page2.items[0].in_sync_hint, "no_watermark")

            # Corrupted watermark propagates LedgerTamperedError
            wm_store._items[("app-u", "users", "bad")] = "not-a-watermark"  # type: ignore[assignment]
            with self.assertRaises(LedgerTamperedError):
                await svc.get_ledger_streams("app-u", "users")

    async def test_inspect_stream_all_recommended_actions(self) -> None:
        storage = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        cp_storage = InMemoryCheckpointStorage()
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )
        receiver = CheckpointReceiver(storage=cp_storage, key_resolver=self.resolver, policy=policy)
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="id",
            storage=storage,
            signer=self.signer,
            publisher=pub,
        )
        await ledger.append({"id": "s1", "n": 1}, actor="a", notes="init")
        await ledger.flush()
        for ev in pub.events:
            await receiver.handle_event(ev.model_dump(mode="json"))

        cfg = {
            "apps": [
                {
                    "app_id": "app1",
                    "ledgers": [{"ledger_id": "orders"}],
                    "storage_backend": "memory",
                    "worm_source": "jsonl",
                    "watermark_backend": "none",
                }
            ]
        }
        transports = OpsTransports(
            storages_by_app={"app1": storage},
            worm_readers_by_app={"app1": cp_storage},
            key_resolvers_by_app={"app1": self.resolver},
        )
        async with await self._build_registry(cfg, transports) as reg:
            svc = DiagnosticsService(reg)
            # in_sync
            v_sync = await svc.inspect_stream("app1", "orders", "s1")
            self.assertEqual(v_sync.status, "in_sync")
            self.assertEqual(v_sync.recommended_actions, ())

            # producer_ahead
            await ledger.append({"id": "s1", "n": 2}, actor="a", notes="next")
            v_ahead = await svc.inspect_stream("app1", "orders", "s1")
            self.assertEqual(v_ahead.status, "producer_ahead")
            self.assertEqual(v_ahead.recommended_actions[0]["action"], "replay_ahead")

            # rollback_detected (not halted -> worm_restore)
            rb_storage = InMemoryLedgerStorage()
            rb_cfg = CommandCenterConfig.model_validate(cfg)
            async with ManagedAppRegistry(
                rb_cfg,
                transports=OpsTransports(
                    storages_by_app={"app1": rb_storage},
                    worm_readers_by_app={"app1": cp_storage},
                    key_resolvers_by_app={"app1": self.resolver},
                ),
            ) as rb_reg:
                v_rb = await DiagnosticsService(rb_reg).inspect_stream("app1", "orders", "s1")
            self.assertEqual(v_rb.status, "rollback_detected")
            self.assertEqual(v_rb.recommended_actions[0]["action"], "worm_restore")

            # Mocked halt/fork/tampered recommendations directly through inspect_stream
            inc = SecurityIncident(
                incident_id="inc-1",
                detected_at="2027-01-01T00:00:00Z",
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                version=1,
                reason="rollback_detected:test",
                raw_event={},
            )
            for status, halt, problems, expected_actions in [
                ("rollback_detected", inc, ["rollback_detected:missing_v1"], ["epoch_cutover"]),
                ("fork_detected", None, ["fork_detected:v1"], ["epoch_cutover"]),
                ("halted", inc, ["halted"], ["epoch_cutover"]),
                ("tampered", None, ["entry_hash_mismatch"], ["investigate"]),
                ("tampered", None, ["watermark_fork:v1"], ["investigate", "watermark_reset"]),
            ]:
                fake_insp = SimpleNamespace(
                    report=SimpleNamespace(
                        status=status,
                        ok=False,
                        producer_head_version=1,
                        worm_head_version=1,
                        problems=problems,
                        missing_worm_versions=[],
                        missing_in_producer_versions=[],
                        forked_versions=[],
                        diffs=[],
                    ),
                    halt_incident=halt,
                    is_direct_records=False,
                )
                with patch(
                    "dapr_ledger.ops.diagnostics.Reconciler.inspect", return_value=fake_insp
                ):
                    view = await svc.inspect_stream("app1", "orders", "s1")
                self.assertEqual([a["action"] for a in view.recommended_actions], expected_actions)
                if halt is not None:
                    self.assertIsNotNone(view.halt_incident)


class TestWormBrowserService(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "key.pem", public_key_export_path=self.root / "key.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_path_validation_and_azure_prefix_isolation(self) -> None:
        fake_svc = FakeBlobServiceClient()
        blobs = AzureBlobClient(blob_service_client=fake_svc)
        az_pub = AzureBlobWormPublisher(blobs=blobs, container_name="shared-cp")
        az_reader = AzureBlobWormReader(blobs=blobs, checkpoints_container="shared-cp")

        sa = InMemoryLedgerStorage()
        sb = InMemoryLedgerStorage()
        pa = InMemoryEventPublisher()
        pb = InMemoryEventPublisher()
        la = Ledger(
            app_id="app-a",
            ledger_id="orders",
            stream_key="id",
            storage=sa,
            signer=self.signer,
            publisher=pa,
        )
        lb = Ledger(
            app_id="app-b",
            ledger_id="orders",
            stream_key="id",
            storage=sb,
            signer=self.signer,
            publisher=pb,
        )
        ea1 = await la.append({"id": "ord-1", "x": 1}, actor="alice", notes="order1")
        await la.flush()
        await lb.append({"id": "ord-b", "x": 2}, actor="bob", notes="order2")
        await lb.flush()
        for ev in pa.events:
            await az_pub.publish("t", ev)
        for ev in pb.events:
            await az_pub.publish("t", ev)

        # Add a non-canonical blob inside app-a prefix
        non_canon = "app-a/readme.txt"
        await blobs.upload_blob_if_absent("shared-cp", non_canon, b'{"hello": "world"}')
        # Add invalid version / non-json paths for parser coverage
        await blobs.upload_blob_if_absent("shared-cp", "app-a/orders/ord-1/0000000000.json", b"{}")
        await blobs.upload_blob_if_absent("shared-cp", "app-a/orders/ord-1/abc.json", b"{}")

        cfg = CommandCenterConfig.model_validate(
            {
                "apps": [
                    {
                        "app_id": "app-a",
                        "ledgers": [{"ledger_id": "orders"}],
                        "storage_backend": "memory",
                        "worm_source": "azure",
                        "checkpoints_container": "shared-cp",
                        "azure_account_url": "https://acct.blob.core.windows.net",
                        "watermark_backend": "none",
                    },
                    {
                        "app_id": "app-b",
                        "ledgers": [{"ledger_id": "orders"}],
                        "storage_backend": "memory",
                        "worm_source": "azure",
                        "checkpoints_container": "shared-cp",
                        "azure_account_url": "https://acct.blob.core.windows.net",
                        "watermark_backend": "none",
                    },
                ]
            }
        )
        transports = OpsTransports(
            storages_by_app={"app-a": sa, "app-b": sb},
            blob_clients_by_url={"https://acct.blob.core.windows.net": blobs},
            worm_readers_by_app={"app-a": az_reader, "app-b": az_reader},
        )
        async with ManagedAppRegistry(cfg, transports=transports) as reg:
            browser = WormBrowserService(reg)
            root_view = await browser.browse_prefix("app-a", "")
            self.assertEqual(root_view["folders"], ["orders/"])
            self.assertEqual([b["relative_path"] for b in root_view["blobs"]], ["readme.txt"])
            self.assertEqual(root_view["breadcrumbs"], [{"label": "root", "prefix": ""}])

            sub_view = await browser.browse_prefix("app-a", "orders/ord-1")
            self.assertEqual(sub_view["prefix"], "orders/ord-1/")
            self.assertEqual(len(sub_view["breadcrumbs"]), 3)
            parsed_vers = [b["parsed"]["version"] for b in sub_view["blobs"] if b["parsed"]]
            self.assertEqual(parsed_vers, [1])

            # Invalid paths rejected
            for bad in ("/abs", "a\\b", "../etc", "a//b", "a/./b", "bad\x00path", "x" * 513):
                with self.assertRaises(ValueError):
                    await browser.browse_prefix("app-a", bad)
            with self.assertRaises(ValueError):
                await browser.read_blob("app-a", "")
            with self.assertRaises(ValueError):
                await browser.read_blob("app-a", "orders/ord-1/")
            with self.assertRaises(ValueError):
                await browser.read_blob("app-a", "app-b/orders/ord-b/0000000001.json")
            with self.assertRaises(ValueError):
                await browser.read_blob("app-a", 123)  # type: ignore[arg-type]

            # Read blob (relative & full path), verify SHA-256, truncation, and DB compare
            rel_path = "orders/ord-1/0000000001.json"
            full_path = checkpoint_blob_name("app-a", "orders", "ord-1", 1)
            raw_bytes = await blobs.download_blob("shared-cp", full_path)
            assert raw_bytes is not None
            info = await browser.read_blob("app-a", rel_path, max_wire_bytes=16)
            self.assertEqual(info["sha256"], hashlib.sha256(raw_bytes).hexdigest())
            self.assertTrue(info["raw_wire_truncated"])
            self.assertEqual(info["db_compare"]["status"], "in_sync")

            info_full = await browser.read_blob("app-a", full_path, include_db_compare=False)
            self.assertIsNone(info_full["db_compare"])
            self.assertIsNone(info_full["decrypted_entry"])

            # Non-canonical blob -> not_applicable
            nc = await browser.read_blob("app-a", "readme.txt")
            self.assertEqual(nc["db_compare"]["status"], "not_applicable")

            # Missing in DB
            sa.docs["orders"] = [
                d for d in sa.docs.get("orders", []) if d.get("stream_key") != "ord-1"
            ]
            miss = await browser.read_blob("app-a", rel_path)
            self.assertEqual(miss["db_compare"]["status"], "missing_in_db")

            # Hash mismatch in DB
            sa.docs.setdefault("orders", []).append(
                {
                    "app_id": "app-a",
                    "ledger_id": "orders",
                    "stream_key": "ord-1",
                    "version": 1,
                    "entry_hash": "deadbeef",
                }
            )
            mismatch = await browser.read_blob("app-a", rel_path)
            self.assertEqual(mismatch["db_compare"]["status"], "hash_mismatch")
            self.assertEqual(mismatch["db_compare"]["worm_entry_hash"], ea1.entry_hash)

            # Missing blob
            with self.assertRaises(FileNotFoundError):
                await browser.read_blob("app-a", "orders/ord-1/0000000099.json")

            # Missing worm_blobs client guard
            no_blobs_app = reg.app("app-a")
            with patch.object(
                reg,
                "app",
                return_value=SimpleNamespace(**{**no_blobs_app.__dict__, "worm_blobs": None}),
            ):
                with self.assertRaises(ValueError):
                    await browser.browse_prefix("app-a", "")
                with self.assertRaises(ValueError):
                    await browser.read_blob("app-a", rel_path)

    async def test_jsonl_dapr_and_receiver_browsing(self) -> None:
        worm_path = self.root / "worm.jsonl"
        # Missing JSONL file returns empty
        sa = InMemoryLedgerStorage()
        pa = InMemoryEventPublisher()
        la = Ledger(
            app_id="app-j",
            ledger_id="orders",
            stream_key="id",
            storage=sa,
            signer=self.signer,
            publisher=pa,
        )
        await la.append({"id": "s1", "v": 1}, actor="a", notes="n1")
        await la.append({"id": "s2", "v": 2}, actor="a", notes="n2")
        await la.flush()
        other_ev = LedgerEntryAppendedEvent.model_validate(pa.events[0].model_dump())
        other_data = other_ev.model_dump()
        other_data["entry"]["app_id"] = "other-app"
        worm_path.write_text(
            "\n".join(
                [
                    "",
                    "{corrupt",
                    json.dumps(other_data),
                    *(ev.model_dump_json() for ev in pa.events),
                ]
            ),
            encoding="utf-8",
        )

        # Build stub reader for dapr/receiver mode
        ev0 = pa.events[0]
        dapr_data = ev0.model_dump()
        dapr_data["entry"]["app_id"] = "app-d"
        dapr_ev = LedgerEntryAppendedEvent.model_validate(dapr_data)
        sd = InMemoryLedgerStorage()
        sd.docs.setdefault("orders", []).append(dapr_ev.entry.model_dump(mode="json"))
        dapr_reader = _StubWormReader(
            streams={
                ("app-d", "orders", "s1"): LoadedWormStream(
                    records=(dapr_ev,), cursor=None, halt=None, missing_versions=()
                )
            }
        )

        cfg = CommandCenterConfig.model_validate(
            {
                "apps": [
                    {
                        "app_id": "app-j",
                        "ledgers": [{"ledger_id": "orders"}],
                        "storage_backend": "memory",
                        "worm_source": "jsonl",
                        "worm_jsonl": str(worm_path),
                        "watermark_backend": "none",
                    },
                    {
                        "app_id": "app-d",
                        "ledgers": [{"ledger_id": "orders"}],
                        "storage_backend": "memory",
                        "worm_source": "dapr",
                        "watermark_backend": "none",
                    },
                    {
                        "app_id": "app-r",
                        "ledgers": [{"ledger_id": "orders"}],
                        "storage_backend": "memory",
                        "worm_source": "receiver",
                        "receiver_url": "https://receiver.example",
                        "watermark_backend": "none",
                    },
                ]
            }
        )
        r_ev_data = ev0.model_dump()
        r_ev_data["entry"]["app_id"] = "app-r"
        r_ev = LedgerEntryAppendedEvent.model_validate(r_ev_data)
        recv_reader = _StubWormReader(
            streams={
                ("app-r", "orders", "s1"): LoadedWormStream(
                    records=(r_ev,), cursor=None, halt=None, missing_versions=()
                )
            },
            discover_keys={("app-r", "orders"): ("s1",)},
        )
        transports = OpsTransports(
            storages_by_app={"app-j": sa, "app-d": sd, "app-r": InMemoryLedgerStorage()},
            worm_readers_by_app={
                "app-j": FileWormReader(worm_path),
                "app-d": dapr_reader,
                "app-r": recv_reader,
            },
        )
        async with ManagedAppRegistry(cfg, transports=transports) as reg:
            browser = WormBrowserService(reg)
            # JSONL browse + truncation on folder & blob
            j_root = await browser.browse_prefix("app-j", "")
            self.assertEqual(j_root["folders"], ["orders/"])
            j_streams = await browser.browse_prefix("app-j", "orders/", limit=1)
            self.assertTrue(j_streams["truncated"])
            j_blobs_trunc = await browser.browse_prefix("app-j", "orders/s1/", limit=1)
            self.assertEqual(len(j_blobs_trunc["blobs"]), 1)
            j_read = await browser.read_blob("app-j", "orders/s1/0000000001.json")
            self.assertEqual(j_read["db_compare"]["status"], "in_sync")

            # Missing JSONL file path handled cleanly
            missing_file = self.root / "missing.jsonl"
            orig_j = reg.app("app-j")
            with patch.object(
                reg,
                "app",
                return_value=SimpleNamespace(
                    **{
                        **orig_j.__dict__,
                        "config": orig_j.config.model_copy(update={"worm_jsonl": missing_file}),
                    }
                ),
            ):
                self.assertEqual((await browser.browse_prefix("app-j", ""))["blobs"], [])
            with patch.object(
                reg,
                "app",
                return_value=SimpleNamespace(
                    **{
                        **orig_j.__dict__,
                        "config": orig_j.config.model_copy(update={"worm_jsonl": None}),
                    }
                ),
            ):
                with self.assertRaises(ValueError):
                    await browser.browse_prefix("app-j", "")
                with self.assertRaises(ValueError):
                    await browser.read_blob("app-j", "orders/s1/0000000001.json")

            # Dapr browse (falls back to storage.list_stream_keys), read, and missing cases
            d_view = await browser.browse_prefix("app-d", "orders/s1/")
            self.assertEqual(len(d_view["blobs"]), 1)
            self.assertEqual(
                (await browser.read_blob("app-d", "orders/s1/0000000001.json"))["parsed"][
                    "version"
                ],
                1,
            )
            with self.assertRaises(FileNotFoundError):
                await browser.read_blob("app-d", "orders/s1/0000000099.json")
            with self.assertRaises(FileNotFoundError):
                await browser.read_blob("app-d", "misc.txt")

            # Receiver browse (uses discover_streams)
            r_view = await browser.browse_prefix("app-r", "orders/s1/")
            self.assertEqual(len(r_view["blobs"]), 1)

            # Truncation when >1 blob matches prefix
            ev_b_data = ev0.model_dump()
            ev_b_data["entry"]["app_id"] = "app-r"
            ev_b_data["entry"]["version"] = 2
            r_ev2 = LedgerEntryAppendedEvent.model_validate(ev_b_data)
            recv_reader._streams[("app-r", "orders", "s1")] = LoadedWormStream(
                records=(r_ev, r_ev2), cursor=None, halt=None, missing_versions=()
            )
            r_trunc = await browser.browse_prefix("app-r", "orders/s1/", limit=1)
            self.assertTrue(r_trunc["truncated"])

    async def test_decrypt_view_capability_audit_and_erased_subject(self) -> None:
        fake_svc = FakeBlobServiceClient()
        blobs = AzureBlobClient(blob_service_client=fake_svc)
        az_pub = AzureBlobWormPublisher(blobs=blobs, container_name="priv-cp")
        az_reader = AzureBlobWormReader(blobs=blobs, checkpoints_container="priv-cp")

        storage = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        subj_store = InMemorySubjectStore()
        kek = LocalAesKeyWrapper(b"\x22" * 32, active_key_id="k1")
        privacy = PrivacyManager(subj_store, key_wrapper=kek)
        policy = PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("email",))
        ledger = Ledger(
            app_id="app-p",
            ledger_id="users",
            stream_key="id",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            privacy=privacy,
            privacy_policy=policy,
        )
        e1 = await ledger.append(
            {"id": "alice@example.com", "email": "alice@example.com"},
            actor="alice@example.com",
            notes="secret note",
        )
        await ledger.flush()
        for ev in pub.events:
            await az_pub.publish("t", ev)
        await blobs.upload_blob_if_absent("priv-cp", "app-p/note.json", b'{"foo": "bar"}')
        await blobs.upload_blob_if_absent(
            "priv-cp", "app-p/users/x/0000000001.json", b'{"foo": "bar"}'
        )
        await blobs.upload_blob_if_absent(
            "priv-cp", "app-p/unknown/s/0000000001.json", b'{"foo": "bar"}'
        )

        audit_storage = InMemoryLedgerStorage()
        audit = OpsAuditTrail(storage=audit_storage, publisher=NullPublisher())

        cfg = CommandCenterConfig.model_validate(
            {
                "apps": [
                    {
                        "app_id": "app-p",
                        "ledgers": [
                            {
                                "ledger_id": "users",
                                "privacy_policy": "user_ledger",
                                "encrypt_fields": ["email"],
                            }
                        ],
                        "storage_backend": "memory",
                        "worm_source": "azure",
                        "checkpoints_container": "priv-cp",
                        "azure_account_url": "https://acct.blob.core.windows.net",
                        "watermark_backend": "none",
                        "privacy_enabled": True,
                    }
                ]
            }
        )
        transports = OpsTransports(
            storages_by_app={"app-p": storage},
            blob_clients_by_url={"https://acct.blob.core.windows.net": blobs},
            worm_readers_by_app={"app-p": az_reader},
            subject_stores_by_app={"app-p": subj_store},
            key_wrappers_by_app={"app-p": kek},
        )
        sid = pub.events[0].entry.stream_key
        self.assertEqual(e1.stream_key, "alice@example.com")
        rel_path = f"users/{sid}/0000000001.json"
        async with ManagedAppRegistry(cfg, transports=transports) as reg:
            # Denied when capability off or None
            with self.assertRaises(PermissionError):
                await WormBrowserService(reg, audit_trail=audit).read_blob(
                    "app-p", rel_path, decrypt=True
                )
            with self.assertRaises(PermissionError):
                await WormBrowserService(
                    reg, audit_trail=audit, capabilities=CapabilityConfig(enable_decrypt_view=False)
                ).read_blob("app-p", rel_path, decrypt=True)

            browser = WormBrowserService(
                reg, audit_trail=audit, capabilities=CapabilityConfig(enable_decrypt_view=True)
            )
            # Validation failures
            with self.assertRaises(ValueError):
                await browser.read_blob("app-p", "note.json", decrypt=True)
            with self.assertRaises(ValueError):
                await browser.read_blob("app-p", "users/x/0000000001.json", decrypt=True)
            with self.assertRaises(ValueError):
                await browser.read_blob("app-p", "unknown/s/0000000001.json", decrypt=True)

            # Successful decrypt view logs GDPR-safe audit entry with UUID only (no email!)
            dec = await browser.read_blob(
                "app-p",
                rel_path,
                decrypt=True,
                actor="operator-1",
                roles=("privacy-reader",),
            )
            self.assertEqual(dec["decrypted_entry"]["notes"], "secret note")
            self.assertEqual(dec["decrypted_entry"]["payload"]["email"], "alice@example.com")
            self.assertEqual(dec["shredded_subject_ids"], [])
            entries = (await audit.list_entries(app_id="app-p", action="decrypt_read"))["items"]
            self.assertEqual(len(entries), 1)
            payload_json = json.dumps(entries[0])
            self.assertNotIn("alice@example.com", payload_json)
            self.assertEqual(entries[0]["payload"]["target_ref"], sid)

            # Erase subject -> redacted fields + shredded_subject_ids, no audit_trail case
            await subj_store.delete_by_external_id("alice@example.com")
            erased = await WormBrowserService(
                reg, audit_trail=None, capabilities=CapabilityConfig(enable_decrypt_view=True)
            ).read_blob("app-p", rel_path, decrypt=True)
            self.assertEqual(erased["decrypted_entry"]["notes"], "[REDACTED]")
            self.assertEqual(erased["decrypted_entry"]["payload"]["email"], "[REDACTED]")
            self.assertEqual(erased["shredded_subject_ids"], [sid])
            self.assertIn("email", erased["redacted_payload_paths"])

            # Direct call guard on _decrypt_record_entry with disabled capability
            with self.assertRaises(PermissionError):
                await WormBrowserService(reg)._decrypt_record_entry(
                    reg.app("app-p"), None, {}, actor=None, roles=()
                )
            # Suppress unused resolver warning while asserting NoopKeyResolver is importable
            self.assertIsNotNone(NoopKeyResolver())
