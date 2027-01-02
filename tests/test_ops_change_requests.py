from __future__ import annotations

import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.ledger import Ledger
from dapr_ledger.ops import (
    AzureBlobChangeRequestStore,
    CapabilityConfig,
    CommandCenterConfig,
    ConfirmationTokenManager,
    FileChangeRequestStore,
    InMemoryChangeRequestStore,
    ManagedAppConfig,
    ManagedAppRegistry,
    ManagedLedgerConfig,
    OpsAuditTrail,
    OpsScheduler,
    OpsTransports,
    PrivacyOpsService,
    RecoveryOpsService,
    SubjectChangeRequest,
    SubjectChangeRequestService,
)
from dapr_ledger.ops.change_requests import _parse_utc_iso, _rename_aad, _safe_error
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    NoopKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
)
from dapr_ledger.privacy_admin import get_cache_epoch
from dapr_ledger.signing import NoopKeyResolver, NoopSigner
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage
from tests._fake_azure import FakeBlobServiceClient

_SECRET = b"p6-confirm-secret-32-bytes-long!"
_KEK_V0 = b"0" * 32
_KEK_V1 = b"1" * 32
_KEK_V2 = b"2" * 32
_T0 = datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC)


class _Clock:
    def __init__(self, start: datetime = _T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _sample_req(
    request_id: str = "req-1",
    app_id: str = "app-a",
    *,
    status: str = "pending_approval",
    requested_at: str = "2027-01-02T12:00:00Z",
    encrypted_new_external_id: str | None = "enc-tok",
) -> SubjectChangeRequest:
    return SubjectChangeRequest(
        request_id=request_id,
        app_id=app_id,
        action="subject_rename",
        status=status,  # type: ignore[arg-type]
        subject_id="subj-1",
        encrypted_new_external_id=encrypted_new_external_id,
        plan_summary={"subject_id": "subj-1"},
        reason="TICKET-1",
        requested_by="alice.admin@example.com",
        requested_at=requested_at,
        approval_expires_at="2027-01-09T12:00:00Z",
    )


async def _make_env(
    *,
    store: Any | None = None,
    key_wrapper: Any | None = None,
    enable_privacy_write: bool = True,
    with_audit: bool = True,
    approval_ttl_seconds: float = 7 * 86400.0,
    clock: _Clock | None = None,
) -> dict[str, Any]:
    clk = clock or _Clock()
    storage = InMemoryLedgerStorage()
    sub_store = InMemorySubjectStore()
    kw = (
        key_wrapper
        if key_wrapper is not None
        else LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
    )
    app_cfg = ManagedAppConfig(
        app_id="app-a",
        ledgers=(
            ManagedLedgerConfig(
                ledger_id="orders",
                stream_key_field="user_id",
                privacy_policy="user_ledger",
                encrypt_notes=True,
                encrypt_fields=("secret",),
            ),
        ),
        storage_backend="memory",
        worm_source="receiver",
        receiver_url="https://receiver.example.test",
        watermark_backend="none",
        privacy_enabled=True,
    )
    caps = CapabilityConfig(
        enable_privacy_write=enable_privacy_write,
        require_dual_approval=True,
    )
    cfg = CommandCenterConfig(apps=(app_cfg,), capabilities=caps)
    audit = (
        OpsAuditTrail(storage=InMemoryLedgerStorage(), publisher=InMemoryEventPublisher())
        if with_audit
        else None
    )
    cr_store = store if store is not None else InMemoryChangeRequestStore()
    registry = ManagedAppRegistry(
        cfg,
        transports=OpsTransports(
            storages_by_app={"app-a": storage},
            subject_stores_by_app={"app-a": sub_store},
            key_wrappers_by_app={"app-a": kw},
            change_request_store=cr_store,
        ),
    )
    await registry.open()
    tokens = ConfirmationTokenManager(_SECRET, ttl_seconds=300.0)
    privacy_ops = PrivacyOpsService(
        registry, tokens, audit_trail=audit, capabilities=cfg.capabilities
    )
    svc = SubjectChangeRequestService(
        registry,
        privacy_ops,
        cr_store,
        audit_trail=audit,
        capabilities=cfg.capabilities,
        approval_ttl_seconds=approval_ttl_seconds,
        clock=clk,
    )
    recovery_ops = RecoveryOpsService(registry, tokens, capabilities=cfg.capabilities)
    return {
        "registry": registry,
        "storage": storage,
        "subject_store": sub_store,
        "wrapper": kw,
        "audit": audit,
        "store": cr_store,
        "privacy_ops": privacy_ops,
        "recovery_ops": recovery_ops,
        "svc": svc,
        "clock": clk,
    }


def _make_orders_ledger(
    storage: InMemoryLedgerStorage,
    subject_store: InMemorySubjectStore,
    wrapper: LocalAesKeyWrapper,
) -> Ledger[dict[str, Any]]:
    return Ledger(
        app_id="app-a",
        ledger_id="orders",
        stream_key="user_id",
        storage=storage,
        signer=NoopSigner(),
        key_resolver=NoopKeyResolver(),
        publisher=InMemoryEventPublisher(),
        privacy=PrivacyManager(subject_store, key_wrapper=wrapper),
        privacy_policy=PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("secret",)),
    )


class TestChangeRequestStores(unittest.IsolatedAsyncioTestCase):
    async def test_in_memory_file_and_azure_stores_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_svc = FakeBlobServiceClient()
            az_blobs = AzureBlobClient(blob_service_client=fake_svc)
            stores: list[tuple[str, Any]] = [
                ("memory", InMemoryChangeRequestStore()),
                ("file", FileChangeRequestStore(Path(tmp) / "reqs")),
                ("azure", AzureBlobChangeRequestStore(blobs=az_blobs, container_name="state")),
            ]
            for label, store in stores:
                with self.subTest(store=label):
                    # Missing entries and empty listing
                    self.assertIsNone(await store.get("app-a", "missing"))
                    self.assertEqual(await store.list_requests(), [])
                    self.assertEqual(await store.list_requests("app-a"), [])

                    r1 = _sample_req("r1", "app-a", requested_at="2027-01-02T12:00:00.100000Z")
                    r2 = _sample_req("r2", "app-b", requested_at="2027-01-02T12:00:00Z")
                    r3 = _sample_req(
                        "r3",
                        "app-a",
                        status="approved",
                        requested_at="2027-01-02T12:01:00+00:00",
                    )
                    e1 = await store.create(r1)
                    await store.create(r2)
                    await store.create(r3)
                    with self.assertRaises(BlobAlreadyExistsError):
                        await store.create(r1)

                    got = await store.get("app-a", "r1")
                    assert got is not None
                    loaded, etag = got
                    self.assertEqual(loaded, r1)
                    self.assertEqual(etag, e1)

                    # Stale / missing ETag rejected
                    upd = r1.model_copy(
                        update={"status": "rejected", "encrypted_new_external_id": None}
                    )
                    with self.assertRaises(PreconditionFailedError):
                        await store.update_cas(upd, "wrong-etag")
                    with self.assertRaises(PreconditionFailedError):
                        await store.update_cas(_sample_req("ghost"), e1)

                    e1_next = await store.update_cas(upd, e1)
                    self.assertNotEqual(e1_next, e1)
                    with self.assertRaises(PreconditionFailedError):
                        await store.update_cas(upd, e1)

                    # Mixed ISO precision sorts newest-first correctly: r3 > r1 > r2
                    all_reqs = await store.list_requests()
                    self.assertEqual([r.request_id for r in all_reqs], ["r3", "r1", "r2"])
                    self.assertEqual(
                        [r.request_id for r in await store.list_requests("app-a")], ["r3", "r1"]
                    )
                    self.assertEqual(
                        [r.request_id for r in await store.list_requests(status="approved")], ["r3"]
                    )
                    self.assertEqual(len(await store.list_requests(limit=1)), 1)

                    # Invalid request_id rejected against path traversal
                    for bad_id in ("../escape", "a/b", ".hidden", ""):
                        with self.assertRaisesRegex(ValueError, "Invalid request_id"):
                            await store.get("app-a", bad_id)

                    await store.close()

    async def test_file_and_azure_store_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req_dir = Path(tmp) / "reqs"
            fstore = FileChangeRequestStore(req_dir)
            await fstore.create(_sample_req("ok-1", "app-a"))
            # Add a non-dir entry, a non-json file, and a corrupted json file
            (req_dir / "stray.txt").write_text("ignore", encoding="utf-8")
            app_dir = req_dir / "app-a"
            (app_dir / "note.txt").write_text("ignore", encoding="utf-8")
            (app_dir / "bad.json").write_text("{corrupt", encoding="utf-8")
            (req_dir / "empty-dir").mkdir()
            self.assertEqual([r.request_id for r in await fstore.list_requests()], ["ok-1"])
            self.assertEqual(await fstore.list_requests("missing-app"), [])

        with self.assertRaisesRegex(ValueError, "non-empty"):
            AzureBlobChangeRequestStore(container_name="   ")

        fake_svc = FakeBlobServiceClient()
        az_blobs = AzureBlobClient(blob_service_client=fake_svc)
        astore = AzureBlobChangeRequestStore(blobs=az_blobs, container_name="state")
        with self.assertRaises(PreconditionFailedError):
            await astore.update_cas(_sample_req("x"), "")

        # Missing ETag after create raises StorageUnavailableError
        with patch.object(az_blobs, "download_blob_with_etag", return_value=(b"{}", None)):
            with self.assertRaisesRegex(StorageUnavailableError, "Missing ETag"):
                await astore.create(_sample_req("no-etag"))

        # Blob disappearing between list and download is skipped cleanly
        with patch.object(
            az_blobs, "download_blobs", return_value=[("change-requests/app-a/x.json", None)]
        ):
            self.assertEqual(await astore.list_requests(), [])

        # Owned client close path
        with patch("dapr_ledger.ops.change_request_store.AzureBlobClient") as mock_cls:
            owned_inst = mock_cls.return_value

            async def _noop() -> None:
                return None

            owned_inst.close.side_effect = _noop
            owned = AzureBlobChangeRequestStore(connection_string="UseDevelopmentStorage=true")
            await owned.close()
            owned_inst.close.assert_called_once()


class TestSubjectChangeRequestService(unittest.IsolatedAsyncioTestCase):
    async def test_dual_approval_rename_erase_rewrap_and_gdpr_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req_dir = Path(tmp) / "requests"
            file_store = FileChangeRequestStore(req_dir)
            clk = _Clock()
            w1 = LocalAesKeyWrapper(keys={"v1": _KEK_V1}, active_key_id="v1")
            w12 = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
            w0 = LocalAesKeyWrapper(keys={"v0": _KEK_V0}, active_key_id="v0")
            env = await _make_env(store=file_store, key_wrapper=w12, clock=clk)
            svc: SubjectChangeRequestService = env["svc"]
            audit: OpsAuditTrail = env["audit"]
            storage: InMemoryLedgerStorage = env["storage"]
            sub_store: InMemorySubjectStore = env["subject_store"]
            try:
                orders_v1 = _make_orders_ledger(storage, sub_store, w1)
                await orders_v1.append(
                    {"user_id": "alice@example.com", "secret": "s1"},
                    actor="alice@example.com",
                    notes="hello",
                )
                await PrivacyManager(sub_store, key_wrapper=w1).resolve_subject("bob@example.com")
                await PrivacyManager(sub_store, key_wrapper=w0).resolve_subject("old@example.com")
                rec_alice = await sub_store.get_by_external_id("alice@example.com")
                assert rec_alice is not None

                # 1. Create rename request (immediate on approval)
                rn = await svc.create_rename_request(
                    "app-a",
                    "alice@example.com",
                    "alice.new@example.com",
                    reason="TICKET-RN",
                    actor="admin-a@example.com",
                    roles=("privacy",),
                )
                self.assertEqual(rn.status, "pending_approval")
                self.assertEqual(rn.subject_id, rec_alice.subject_id)
                self.assertIsNotNone(rn.encrypted_new_external_id)

                # Verify raw file on disk contains NO plaintext emails
                raw_pending = (req_dir / "app-a" / f"{rn.request_id}.json").read_text("utf-8")
                self.assertNotIn("alice@example.com", raw_pending)
                self.assertNotIn("alice.new@example.com", raw_pending)

                # Self-approval and self-rejection forbidden (case-insensitive)
                with self.assertRaisesRegex(PermissionError, "Self-approve"):
                    await svc.approve_request("app-a", rn.request_id, actor="ADMIN-A@EXAMPLE.COM")
                with self.assertRaisesRegex(PermissionError, "Self-reject"):
                    await svc.reject_request(
                        "app-a", rn.request_id, actor=" admin-a@example.com ", reason="nope"
                    )

                # Second admin approves -> immediate execution & ciphertext scrubbed
                rn_done = await svc.approve_request(
                    "app-a",
                    rn.request_id,
                    actor="admin-b@example.com",
                    roles=("approver",),
                    comment="  LGTM  ",
                )
                self.assertEqual(rn_done.status, "executed")
                self.assertIsNone(rn_done.encrypted_new_external_id)
                self.assertEqual(rn_done.approval_comment, "LGTM")
                self.assertEqual(rn_done.executed_by, "admin-b@example.com")
                self.assertIsNotNone(rn_done.audit_entry_hash)
                self.assertEqual(await get_cache_epoch(sub_store), 1)
                self.assertIsNotNone(await sub_store.get_by_external_id("alice.new@example.com"))

                # Cannot approve/reject/cancel/execute terminal request
                with self.assertRaisesRegex(ValueError, "Cannot approve"):
                    await svc.approve_request("app-a", rn.request_id, actor="admin-c@example.com")
                with self.assertRaisesRegex(ValueError, "Cannot reject"):
                    await svc.reject_request(
                        "app-a", rn.request_id, actor="admin-c@example.com", reason="x"
                    )
                with self.assertRaisesRegex(ValueError, "Cannot cancel"):
                    await svc.cancel_request(
                        "app-a", rn.request_id, actor="admin-a@example.com", reason="x"
                    )
                with self.assertRaisesRegex(ValueError, "Cannot execute"):
                    await svc.execute_request("app-a", rn.request_id, executed_by="scheduler")

                # 2. Scheduled future rewrap request executed via OpsScheduler
                sched_time = (clk.now + timedelta(hours=1)).isoformat()
                rw = await svc.create_rewrap_request(
                    "app-a",
                    source_key_id="v1",
                    batch_size=1,
                    reason="ROT-BATCH-1",
                    scheduled_for=sched_time,
                    actor="admin-a@example.com",
                )
                self.assertTrue(any("Unloaded KEK" in w for w in rw.plan_summary["warnings"]))
                self.assertTrue(any("remain after" in w for w in rw.plan_summary["warnings"]))
                rw_app = await svc.approve_request(
                    "app-a", rw.request_id, actor="admin-b@example.com"
                )
                self.assertEqual(rw_app.status, "approved")
                with self.assertRaisesRegex(ValueError, "not due"):
                    await svc.execute_request("app-a", rw.request_id, executed_by="scheduler")

                scheduler = OpsScheduler(
                    env["registry"], env["recovery_ops"], change_requests=svc, clock=clk
                )
                await scheduler.run_once()
                self.assertEqual(scheduler.stats.requests_executed, 0)
                self.assertEqual((await svc.get_request("app-a", rw.request_id)).status, "approved")

                clk.advance(3600)
                await scheduler.run_once()
                self.assertEqual(scheduler.stats.requests_executed, 1)
                rw_done = await svc.get_request("app-a", rw.request_id)
                self.assertEqual(rw_done.status, "executed")
                assert rw_done.result is not None
                self.assertEqual(rw_done.result["rewrapped"], 1)

                # 3. Scheduled erase request (also checks outbox lag warning)
                er = await svc.create_erase_request(
                    "app-a",
                    external_id="alice.new@example.com",
                    reason="GDPR-ART17",
                    scheduled_for=(clk.now + timedelta(minutes=30)).isoformat(),
                    actor="admin-a@example.com",
                )
                self.assertTrue(any("Outbox lag" in w for w in er.plan_summary["warnings"]))
                er_app = await svc.approve_request(
                    "app-a", er.request_id, actor="admin-b@example.com"
                )
                self.assertEqual(er_app.status, "approved")

                # 4. Scheduled rename whose subject gets erased before due time -> clean failed!
                stale_rn = await svc.create_rename_request(
                    "app-a",
                    "alice.new@example.com",
                    "alice.ghost@example.com",
                    reason="RACE-RN",
                    scheduled_for=(clk.now + timedelta(minutes=60)).isoformat(),
                    actor="admin-a@example.com",
                )
                await svc.approve_request("app-a", stale_rn.request_id, actor="admin-b@example.com")

                clk.advance(1800)
                await scheduler.run_once()
                self.assertEqual((await svc.get_request("app-a", er.request_id)).status, "executed")

                clk.advance(1800)
                await scheduler.run_once()
                self.assertEqual(scheduler.stats.requests_failed, 1)
                failed_rn = await svc.get_request("app-a", stale_rn.request_id)
                self.assertEqual(failed_rn.status, "failed")
                self.assertIsNone(failed_rn.encrypted_new_external_id)
                self.assertIn("erased before scheduled rename", failed_rn.error or "")

                # 5. Reject and cancel scrub encrypted_new_external_id
                rej_rn = await svc.create_rename_request(
                    "app-a",
                    "bob@example.com",
                    "bob.rej@example.com",
                    reason="TEST-REJ",
                    actor="admin-a@example.com",
                )
                rejected = await svc.reject_request(
                    "app-a", rej_rn.request_id, actor="admin-b@example.com", reason="denied"
                )
                self.assertEqual(rejected.status, "rejected")
                self.assertIsNone(rejected.encrypted_new_external_id)

                can_rn = await svc.create_rename_request(
                    "app-a",
                    "bob@example.com",
                    "bob.can@example.com",
                    reason="TEST-CAN",
                    scheduled_for=(clk.now + timedelta(hours=2)).isoformat(),
                    actor="admin-a@example.com",
                )
                await svc.approve_request("app-a", can_rn.request_id, actor="admin-b@example.com")
                cancelled = await svc.cancel_request(
                    "app-a", can_rn.request_id, actor="admin-a@example.com", reason="withdrawn"
                )
                self.assertEqual(cancelled.status, "cancelled")
                self.assertIsNone(cancelled.encrypted_new_external_id)

                # Verify stored JSON files and audit entries have zero plaintext subject emails
                all_files_text = "\n".join(
                    p.read_text("utf-8") for p in (req_dir / "app-a").glob("*.json")
                )
                all_audit_text = json.dumps(await audit.list_entries(limit=200))
                for pii in (
                    "alice@example.com",
                    "alice.new@example.com",
                    "alice.ghost@example.com",
                    "bob@example.com",
                    "bob.rej@example.com",
                    "bob.can@example.com",
                    "old@example.com",
                ):
                    self.assertNotIn(pii, all_files_text)
                    self.assertNotIn(pii, all_audit_text)
            finally:
                await env["registry"].close()

    async def test_expiry_cas_races_validation_and_error_branches(self) -> None:
        clk = _Clock()
        env = await _make_env(approval_ttl_seconds=60.0, clock=clk)
        svc: SubjectChangeRequestService = env["svc"]
        store: InMemoryChangeRequestStore = env["store"]
        sub_store: InMemorySubjectStore = env["subject_store"]
        w2: LocalAesKeyWrapper = env["wrapper"]
        try:
            with self.assertRaisesRegex(ValueError, "approval_ttl_seconds"):
                SubjectChangeRequestService(
                    env["registry"],
                    env["privacy_ops"],
                    store,
                    approval_ttl_seconds=True,
                )
            self.assertEqual(_parse_utc_iso("2027-01-02T12:00:00Z", field_name="t").tzinfo, UTC)
            for bad_ts in ("", "not-a-ts", "2027-01-02T12:00:00"):
                with self.assertRaises(ValueError):
                    _parse_utc_iso(bad_ts, field_name="t")

            pm = PrivacyManager(sub_store, key_wrapper=w2)
            rec = await pm.resolve_subject("carol@example.com")
            await pm.resolve_subject("taken@example.com")

            # Input validations on create_rename_request
            with self.assertRaisesRegex(ValueError, "actor"):
                await svc.create_rename_request(
                    "app-a", "carol@example.com", "c2@example.com", reason="ok", actor="  "
                )
            with self.assertRaisesRegex(ValueError, "future"):
                await svc.create_rename_request(
                    "app-a",
                    "carol@example.com",
                    "c2@example.com",
                    reason="ok",
                    scheduled_for=(clk.now - timedelta(seconds=1)).isoformat(),
                    actor="a",
                )
            with self.assertRaisesRegex(ValueError, "must differ"):
                await svc.create_rename_request(
                    "app-a", "carol@example.com", "carol@example.com", reason="ok", actor="a"
                )
            with self.assertRaises(FileNotFoundError):
                await svc.create_rename_request(
                    "app-a", "ghost@example.com", "c2@example.com", reason="ok", actor="a"
                )
            with self.assertRaisesRegex(ValueError, "already exists"):
                await svc.create_rename_request(
                    "app-a", "carol@example.com", "taken@example.com", reason="ok", actor="a"
                )
            with self.assertRaises(FileNotFoundError):
                await svc.get_request("app-a", "missing")

            # Expiry scrubs encrypted payload across get/list/approve/reject/cancel
            exp_rn = await svc.create_rename_request(
                "app-a", "carol@example.com", "c2@example.com", reason="EXP", actor="a"
            )
            clk.advance(61)
            self.assertEqual(await svc.list_requests(status="pending_approval"), [])
            listed_exp = await svc.list_requests(status="expired")
            self.assertEqual([r.request_id for r in listed_exp], [exp_rn.request_id])
            self.assertIsNone(listed_exp[0].encrypted_new_external_id)
            self.assertEqual(await svc.list_requests(status="executed"), [])

            exp2 = await svc.create_rename_request(
                "app-a", "carol@example.com", "c3@example.com", reason="EXP2", actor="a"
            )
            clk.advance(61)
            with self.assertRaisesRegex(ValueError, "expired"):
                await svc.approve_request("app-a", exp2.request_id, actor="b")

            exp3 = await svc.create_rename_request(
                "app-a", "carol@example.com", "c4@example.com", reason="EXP3", actor="a"
            )
            clk.advance(61)
            with self.assertRaisesRegex(ValueError, "expired"):
                await svc.reject_request("app-a", exp3.request_id, actor="b", reason="late")

            # Concurrent expiry CAS conflict falls back cleanly to latest stored row
            exp4 = await svc.create_rename_request(
                "app-a", "carol@example.com", "c5@example.com", reason="EXP4", actor="a"
            )
            clk.advance(61)
            with patch.object(store, "update_cas", side_effect=PreconditionFailedError("race")):
                reread = await svc.get_request("app-a", exp4.request_id)
                self.assertEqual(reread.request_id, exp4.request_id)

            # list_requests tolerates record disappearing before lazy expiry fetch
            exp5 = await svc.create_rename_request(
                "app-a", "carol@example.com", "c6@example.com", reason="EXP5", actor="a"
            )
            clk.advance(61)
            with patch.object(store, "get", return_value=None):
                expired_ids = [r.request_id for r in await svc.list_requests(status="expired")]
                self.assertNotIn(exp5.request_id, expired_ids)
                self.assertIn(exp_rn.request_id, expired_ids)

            # execute_due_requests skips requests claimed concurrently by another replica
            fut = await svc.create_erase_request(
                "app-a",
                subject_id=rec.subject_id,
                reason="FUT",
                scheduled_for=(clk.now + timedelta(hours=1)).isoformat(),
                actor="a",
            )
            await svc.approve_request("app-a", fut.request_id, actor="b")
            due = await svc.create_erase_request(
                "app-a",
                subject_id=rec.subject_id,
                reason="DUE",
                scheduled_for=(clk.now + timedelta(minutes=1)).isoformat(),
                actor="a",
            )
            await svc.approve_request("app-a", due.request_id, actor="b")
            clk.advance(120)
            with patch.object(
                svc, "execute_request", side_effect=PreconditionFailedError("claimed elsewhere")
            ):
                self.assertEqual(await svc.execute_due_requests(), [])

            # Malformed approved records fail cleanly and scrub secrets from error text
            bad_cases = [
                _sample_req("no-app", status="approved"),
                _sample_req("no-enc", status="approved", encrypted_new_external_id=None).model_copy(
                    update={"approved_by": "b"}
                ),
                SubjectChangeRequest(
                    request_id="no-sid-er",
                    app_id="app-a",
                    action="subject_erase",
                    status="approved",
                    reason="bad",
                    requested_by="a",
                    requested_at="2027-01-02T12:00:00Z",
                    approval_expires_at="2027-01-09T12:00:00Z",
                    approved_by="b",
                ),
                SubjectChangeRequest(
                    request_id="no-bs-rw",
                    app_id="app-a",
                    action="kek_rewrap",
                    status="approved",
                    reason="bad",
                    requested_by="a",
                    requested_at="2027-01-02T12:00:00Z",
                    approval_expires_at="2027-01-09T12:00:00Z",
                    approved_by="b",
                ),
            ]
            for bad in bad_cases:
                await store.create(bad)
                res = await svc.execute_request("app-a", bad.request_id, executed_by="scheduler")
                self.assertEqual(res.status, "failed")
                self.assertIsNone(res.encrypted_new_external_id)

            # Secret scrubbing for non-email external_id values & email regex
            plain_rec = await pm.resolve_subject("secret-ext-id")
            enc_target = await pm.encrypt_text(
                plain_rec.subject_id,
                "new-secret-ext",
                by_subject_id=True,
                aad=_rename_aad("app-a", "scrub-rn"),
            )
            scrub_req = SubjectChangeRequest(
                request_id="scrub-rn",
                app_id="app-a",
                action="subject_rename",
                status="approved",
                subject_id=plain_rec.subject_id,
                encrypted_new_external_id=enc_target,
                reason="scrub",
                requested_by="a",
                requested_at="2027-01-02T12:00:00Z",
                approval_expires_at="2027-01-09T12:00:00Z",
                approved_by="b",
            )
            await store.create(scrub_req)
            self.assertEqual(_safe_error(RuntimeError("oops"), None, ""), "oops")
            with patch.object(
                env["privacy_ops"],
                "apply_approved_rename",
                side_effect=RuntimeError("boom new-secret-ext leak@example.com"),
            ):
                failed = await svc.execute_request("app-a", "scrub-rn", executed_by="scheduler")
                self.assertEqual(failed.status, "failed")
                self.assertNotIn("new-secret-ext", failed.error or "")
                self.assertNotIn("leak@example.com", failed.error or "")

            # Scheduler handles unexpected outer failure from execute_due_requests
            sched = OpsScheduler(
                env["registry"], env["recovery_ops"], change_requests=svc, clock=clk
            )
            with patch.object(svc, "execute_due_requests", side_effect=RuntimeError("outer")):
                await sched.run_once()
            self.assertEqual(sched.stats.requests_failed, 1)

            # Clean erase (no unpublished lag) + clean rewrap (no warnings) with audit_trail=None
            env_na = await _make_env(with_audit=False, key_wrapper=w2, clock=clk)
            try:
                svc_na: SubjectChangeRequestService = env_na["svc"]
                pm_na = PrivacyManager(env_na["subject_store"], key_wrapper=w2)
                await pm_na.resolve_subject("clean@example.com")
                er_clean = await svc_na.create_erase_request(
                    "app-a", external_id="clean@example.com", reason="CLEAN", actor="a"
                )
                self.assertFalse(any("Outbox lag" in w for w in er_clean.plan_summary["warnings"]))
                rw_clean = await svc_na.create_rewrap_request(
                    "app-a", source_key_id="v1", batch_size=5, reason="CLEAN-RW", actor="a"
                )
                self.assertEqual(rw_clean.plan_summary["warnings"], [])
                er_res = await svc_na.approve_request("app-a", er_clean.request_id, actor="b")
                self.assertEqual(er_res.status, "executed")
                self.assertIsNone(er_res.audit_entry_hash)
            finally:
                await env_na["registry"].close()

            # Read-only mode rejects write methods
            env_ro = await _make_env(enable_privacy_write=False, key_wrapper=NoopKeyWrapper())
            try:
                with self.assertRaises(PermissionError):
                    await env_ro["svc"].create_erase_request(
                        "app-a", subject_id="s", reason="ro", actor="a"
                    )
            finally:
                await env_ro["registry"].close()
        finally:
            await env["registry"].close()
