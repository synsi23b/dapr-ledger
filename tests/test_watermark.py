from __future__ import annotations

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
    ResourceModifiedError,
    ResourceNotFoundError,
)
from _fake_dapr import FakeDaprSidecar  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
    verify_stream_checkpoints,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    SecurityIncident,
)
from dapr_ledger.reconcile import async_main  # noqa: E402
from dapr_ledger.reconcile_io import (  # noqa: E402
    AzureBlobWatermarkSpec,
    DaprWatermarkSpec,
    FileWatermarkSpec,
    GateTransports,
    ReconcileGateConfig,
    open_gate_resources,
)
from dapr_ledger.storage import (  # noqa: E402
    checkpoint_blob_name,
    halt_blob_name,
    stream_blob_prefix,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import (  # noqa: E402
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
    InMemoryWatermarkStore,
    VerificationWatermark,
    validate_watermark_advance,
    validate_watermark_identity,
)
from dapr_ledger.worm_publisher import (  # noqa: E402
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    InMemoryWormPublisher,
)
from dapr_ledger.worm_readers import (  # noqa: E402
    AzureBlobWormReader,
    DaprStateWormReader,
)


class HttpResponseError(Exception):
    def __init__(self, message: str, *, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


def _wm(
    version: int = 1,
    entry_hash: str = "h1",
    *,
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    cp_hash: str | None = None,
) -> VerificationWatermark:
    return VerificationWatermark(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        verified_version=version,
        verified_entry_hash=entry_hash,
        verified_at="2026-12-24T00:00:00Z",
        verified_checkpoint_hash=cp_hash,
    )


async def _append_n(
    ledger: Ledger[Any],
    stream_key: str,
    start: int,
    count: int,
) -> None:
    for i in range(start, start + count):
        await ledger.append(
            {"stream_key": stream_key, "seq": i},
            actor="alice",
            notes=f"entry {i}",
            stream_key=stream_key,
        )


def _make_allowlist(*, allow_reset: bool = False, key_id: str | None = None) -> AllowlistPolicy:
    return AllowlistPolicy(
        AllowlistConfig(
            apps={
                "app1": AppAllowlistEntry(
                    ledgers=["orders"],
                    key_ids=[key_id] if key_id else None,
                    chain_reset_ledgers=["orders"] if allow_reset else [],
                )
            }
        )
    )


def _make_halt(
    app_id: str = "app1",
    ledger_id: str = "orders",
    stream_key: str = "s1",
    version: int = 2,
) -> SecurityIncident:
    return SecurityIncident(
        incident_id="inc-1",
        detected_at="2026-12-24T00:00:00Z",
        incident_type="tamper_detected",
        reason="manual_halt",
        halted=True,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        raw_event={},
    )


class TestWatermarkStores(unittest.IsolatedAsyncioTestCase):
    async def test_validation_and_in_memory_store(self) -> None:
        w1 = _wm(1, "h1")
        self.assertIs(validate_watermark_identity(w1, "app1", "orders", "s1"), w1)
        with self.assertRaises(LedgerTamperedError):
            validate_watermark_identity(w1, "other", "orders", "s1")

        self.assertTrue(validate_watermark_advance(None, w1))
        self.assertFalse(validate_watermark_advance(w1, _wm(1, "h1")))
        self.assertTrue(validate_watermark_advance(w1, _wm(2, "h2")))
        with self.assertRaises(LedgerTamperedError):
            validate_watermark_advance(_wm(2, "h2"), w1)
        with self.assertRaises(LedgerTamperedError):
            validate_watermark_advance(w1, _wm(1, "h-fork"))
        with self.assertRaises(LedgerTamperedError):
            validate_watermark_advance(_wm(1, "h1", cp_hash="c1"), _wm(1, "h1", cp_hash="c2"))

        async with InMemoryWatermarkStore() as store:
            self.assertIsNone(await store.get_watermark("app1", "orders", "s1"))
            await store.put_watermark(w1)
            await store.put_watermark(_wm(1, "h1"))  # no-op
            await store.put_watermark(_wm(2, "h2"))
            got = await store.get_watermark("app1", "orders", "s1")
            assert got is not None
            self.assertEqual(got.verified_version, 2)
            listed = await store.list_watermarks("app1", "orders")
            self.assertEqual(list(listed.keys()), ["s1"])

    async def test_file_watermark_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "wm.json"
            async with FileWatermarkStore(path) as store:
                self.assertIsNone(await store.get_watermark("app1", "orders", "s1"))
                self.assertEqual(await store.list_watermarks("app1", "orders"), {})
                await store.put_watermark(_wm(2, "h2", stream_key="s1"))
                await store.put_watermark(_wm(2, "h2", stream_key="s1"))  # no-op
                await store.put_watermark(_wm(1, "h1", stream_key="s2"))
                await store.put_watermark(_wm(1, "h1", ledger_id="other", stream_key="s9"))

            async with FileWatermarkStore(path) as store2:
                listed = await store2.list_watermarks("app1", "orders")
                self.assertEqual(sorted(listed.keys()), ["s1", "s2"])
                self.assertEqual(listed["s1"].verified_version, 2)

            # Corrupt file fails closed
            path.write_text("{bad json", encoding="utf-8")
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).get_watermark("app1", "orders", "s1")

            path.write_text(
                json.dumps(
                    {
                        "format_version": 1,
                        "watermarks": {
                            "app1:orders:s1": _wm(1, "h1", stream_key="s1").model_dump(mode="json"),
                            "app1:orders:s2": None,
                        },
                    }
                ),
                encoding="utf-8",
            )
            s1_wm = await FileWatermarkStore(path).get_watermark("app1", "orders", "s1")
            assert s1_wm is not None
            self.assertEqual(s1_wm.verified_version, 1)
            with self.assertRaises(LedgerTamperedError) as null_get:
                await FileWatermarkStore(path).get_watermark("app1", "orders", "s2")
            self.assertEqual(null_get.exception.stream_key, "s2")
            with self.assertRaises(LedgerTamperedError) as null_put:
                await FileWatermarkStore(path).put_watermark(_wm(1, "h1", stream_key="s2"))
            self.assertEqual(null_put.exception.stream_key, "s2")
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            path.write_text(json.dumps({"format_version": 99, "watermarks": {}}), encoding="utf-8")
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            path.write_text(json.dumps({"format_version": 1, "watermarks": []}), encoding="utf-8")
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            # Mismatched entry shapes inside watermarks dict
            path.write_text(
                json.dumps({"format_version": 1, "watermarks": {"app1:orders:s1": "bad"}}),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            path.write_text(
                json.dumps(
                    {"format_version": 1, "watermarks": {"app1:orders:s1": {"app_id": "a"}}}
                ),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            bad_wm = _wm(1, "h1", stream_key="wrong").model_dump(mode="json")
            path.write_text(
                json.dumps({"format_version": 1, "watermarks": {"app1:orders:s1": bad_wm}}),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).list_watermarks("app1", "orders")

            # Corrupt schema for get_watermark
            path.write_text(
                json.dumps({"format_version": 1, "watermarks": {"app1:orders:s1": {"bad": 1}}}),
                encoding="utf-8",
            )
            with self.assertRaises(LedgerTamperedError):
                await FileWatermarkStore(path).get_watermark("app1", "orders", "s1")

    async def test_azure_blob_watermark_store(self) -> None:
        with self.assertRaises(ValueError):
            AzureBlobWatermarkStore(
                container_name="  ", blob_service_client=FakeBlobServiceClient()
            )
        with self.assertRaises(ValueError):
            AzureBlobWatermarkStore(concurrency=0, blob_service_client=FakeBlobServiceClient())

        svc = FakeBlobServiceClient()
        async with AzureBlobWatermarkStore(blob_service_client=svc) as store:
            await store.ensure_container()
            await store.ensure_container()  # idempotent ResourceExistsError
            self.assertIsNone(await store.get_watermark("app1", "orders", "s1"))
            self.assertEqual(await store.list_watermarks("app1", "orders"), {})

            await store.put_watermark(_wm(1, "h1"))
            await store.put_watermark(_wm(1, "h1"))  # no-op

            # Simulate ETag conflict once on update, retry succeeds
            svc.fail_next = None
            conflict_once = {"done": False}

            async def _on_upload(container: str, name: str, data: bytes) -> None:
                if not conflict_once["done"]:
                    conflict_once["done"] = True
                    raise ResourceModifiedError("conflict")

            svc.on_upload = _on_upload
            await store.put_watermark(_wm(2, "h2"))
            svc.on_upload = None

            got = await store.get_watermark("app1", "orders", "s1")
            assert got is not None
            self.assertEqual(got.verified_version, 2)
            listed = await store.list_watermarks("app1", "orders")
            self.assertEqual(list(listed.keys()), ["s1"])

            # Non-conflict upload failure -> StorageUnavailableError
            async def _on_upload_fail(container: str, name: str, data: bytes) -> None:
                raise RuntimeError("boom")

            svc.on_upload = _on_upload_fail
            with self.assertRaises(StorageUnavailableError):
                await store.put_watermark(_wm(3, "h3"))
            svc.on_upload = None

            # Read error -> StorageUnavailableError
            svc.fail_next = RuntimeError("read boom")
            with self.assertRaises(StorageUnavailableError):
                await store.get_watermark("app1", "orders", "s1")

            # Ensure container non-exists error
            async def _on_create_fail(name: str) -> None:
                raise RuntimeError("create boom")

            svc.on_create_container = _on_create_fail
            with self.assertRaises(StorageUnavailableError):
                await store.ensure_container()
            svc.on_create_container = None

            # Corrupt blob fails closed on list_watermarks
            bad_name = stream_blob_prefix("app1", "orders", "s2", namespace="watermarks", leaf=True)
            svc.containers["reconcile-state"][bad_name] = b"not json"
            with self.assertRaises(LedgerTamperedError):
                await store.list_watermarks("app1", "orders")

            # Path mismatch fails closed on list_watermarks
            svc.containers["reconcile-state"][bad_name] = (
                _wm(1, "h1", stream_key="s3").model_dump_json().encode()
            )
            with self.assertRaises(LedgerTamperedError):
                await store.list_watermarks("app1", "orders")

            # Download failure on list_watermarks -> StorageUnavailableError
            del svc.containers["reconcile-state"][bad_name]
            svc.fail_next = RuntimeError("dl boom")
            with self.assertRaises(StorageUnavailableError):
                await store.list_watermarks("app1", "orders")

        # list_watermarks on missing container returning ResourceNotFoundError -> {}
        class _MissingContainerService:
            def get_container_client(self, name: str) -> Any:
                class _C:
                    async def list_blobs(self, *, name_starts_with: str = ""):
                        raise ResourceNotFoundError(name)
                        yield  # pragma: no cover

                return _C()

        missing_store = AzureBlobWatermarkStore(blob_service_client=_MissingContainerService())
        self.assertEqual(await missing_store.list_watermarks("app1", "orders"), {})

        class _ErrContainerService:
            def get_container_client(self, name: str) -> Any:
                class _C:
                    async def list_blobs(self, *, name_starts_with: str = ""):
                        raise RuntimeError("list boom")
                        yield  # pragma: no cover

                return _C()

        err_store = AzureBlobWatermarkStore(blob_service_client=_ErrContainerService())
        with self.assertRaises(StorageUnavailableError):
            await err_store.list_watermarks("app1", "orders")

    async def test_dapr_state_watermark_store(self) -> None:
        sidecar = FakeDaprSidecar("statestore")
        async with DaprStateWatermarkStore(
            store_name="statestore",
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=sidecar.transport(),
        ) as store:
            self.assertIsNone(await store.get_watermark("app1", "orders", "s1"))
            self.assertEqual(await store.list_watermarks("app1", "orders"), {})
            await store.put_watermark(_wm(1, "h1"))
            await store.put_watermark(_wm(1, "h1"))  # no-op path still ensures index
            await store.put_watermark(_wm(2, "h2"))
            await store.put_watermark(_wm(1, "h1", stream_key="s2"))
            got = await store.get_watermark("app1", "orders", "s1")
            assert got is not None
            self.assertEqual(got.verified_version, 2)
            listed = await store.list_watermarks("app1", "orders")
            self.assertEqual(sorted(listed.keys()), ["s1", "s2"])

        # CAS conflict retries exhaust -> StorageUnavailableError
        def _always_conflict(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                return httpx2.Response(204)
            return httpx2.Response(412)

        bad_http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_always_conflict),
        )
        async with DaprStateWatermarkStore(http=bad_http) as bad_store:
            with self.assertRaises(StorageUnavailableError):
                await bad_store.put_watermark(_wm(1, "h1"))
        await bad_http.close()

        # Index conflict retries exhaust -> StorageUnavailableError
        def _index_conflict(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                return httpx2.Response(204)
            if request.method == "POST":
                body = json.loads(request.content)
                if ":streams:" in body[0]["key"]:
                    return httpx2.Response(412)
                return httpx2.Response(204)
            return httpx2.Response(404)

        idx_http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_index_conflict),
        )
        async with DaprStateWatermarkStore(http=idx_http) as idx_store:
            with self.assertRaises(StorageUnavailableError):
                await idx_store.put_watermark(_wm(1, "h1"))
        await idx_http.close()


class TestAzureBlobWormReaderAndAnchorVerify(unittest.IsolatedAsyncioTestCase):
    async def test_azure_blob_worm_reader_and_anchor_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            svc = FakeBlobServiceClient()
            pub = AzureBlobWormPublisher(blob_service_client=svc)
            store = InMemoryLedgerStorage()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await _append_n(ledger, "s1", 1, 5)
            await ledger.flush()

            with self.assertRaises(ValueError):
                AzureBlobWormReader(checkpoints_container=" ", blob_service_client=svc)
            with self.assertRaises(ValueError):
                AzureBlobWormReader(incidents_container=" ", blob_service_client=svc)
            with self.assertRaises(ValueError):
                AzureBlobWormReader(concurrency=0, blob_service_client=svc)

            async with AzureBlobWormReader(blob_service_client=svc) as reader:
                discovered = await reader.discover_streams("app1", "orders")
                self.assertEqual(discovered.stream_keys, ("s1",))
                self.assertEqual(discovered.cursors, {})
                loaded = await reader.load_stream("app1", "orders", "s1")
                self.assertEqual(len(loaded.records), 5)
                self.assertIsNone(loaded.cursor)
                self.assertIsNone(loaded.halt)
                self.assertEqual(loaded.missing_versions, ())
                self.assertIsNone(await reader.get_halt("app1", "orders", "s1"))

                # Tail bounds validation
                with self.assertRaises(ValueError):
                    await reader.load_stream_tail(
                        "app1", "orders", "s1", after_version=-1, through_version=1
                    )
                with self.assertRaises(ValueError):
                    await reader.load_stream_tail(
                        "app1", "orders", "s1", after_version=3, through_version=2
                    )
                with self.assertRaises(ValueError):
                    await reader.load_stream_tail(
                        "app1", "orders", "s1", after_version=1, through_version=2, max_probes=0
                    )

                # Load tail with upward probe (v3..v5)
                tail = await reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=2, through_version=3
                )
                self.assertEqual([r.entry.version for r in tail.records], [3, 4, 5])
                self.assertEqual(tail.missing_versions, ())

                # Empty tail beyond tip
                empty_tail = await reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=5, through_version=5
                )
                self.assertEqual((empty_tail.records, empty_tail.missing_versions), ((), ()))

                # Anchor verification: empty tail & valid continuation
                v2 = await reader._get_record("app1", "orders", "s1", 2)
                assert v2 is not None
                anchor = (2, v2.entry_hash, None)
                empty_res = await verify_stream_checkpoints(
                    [],
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    key_resolver=resolver,
                    anchor=anchor,
                )
                self.assertTrue(empty_res.report.valid)
                self.assertEqual(empty_res.report.last_version, 2)

                cont_res = await verify_stream_checkpoints(
                    tail.records,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    key_resolver=resolver,
                    anchor=anchor,
                )
                self.assertTrue(cont_res.report.valid)
                self.assertEqual(cont_res.report.last_version, 5)
                self.assertIsNone(cont_res.report.last_checkpoint_hash)

                # Bad anchor arguments
                with self.assertRaises(ValueError):
                    await verify_stream_checkpoints(
                        tail.records,
                        app_id="app1",
                        ledger_id="orders",
                        stream_key="s1",
                        key_resolver=resolver,
                        anchor=(0, "h", None),
                    )
                with self.assertRaises(ValueError):
                    await verify_stream_checkpoints(
                        tail.records,
                        app_id="app1",
                        ledger_id="orders",
                        stream_key="s1",
                        key_resolver=resolver,
                        anchor=(2, "", None),
                    )

                # Bad anchor hash triggers prev_hash_mismatch
                bad_res = await verify_stream_checkpoints(
                    tail.records,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    key_resolver=resolver,
                    anchor=(2, "wrong-hash", None),
                )
                self.assertFalse(bad_res.report.valid)
                self.assertIn("v3:prev_hash_mismatch", bad_res.all_reasons)

                # Gap in tail
                del svc.containers["checkpoints"][checkpoint_blob_name("app1", "orders", "s1", 4)]
                g_tail = await reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=2, through_version=5
                )
                self.assertEqual([r.entry.version for r in g_tail.records], [3, 5])
                self.assertEqual(g_tail.missing_versions, (4,))

                # Corrupt record raises LedgerTamperedError
                svc.containers["checkpoints"][checkpoint_blob_name("app1", "orders", "s1", 4)] = (
                    b"{bad"
                )
                with self.assertRaises(LedgerTamperedError):
                    await reader._get_record("app1", "orders", "s1", 4)
                with self.assertRaises(LedgerTamperedError):
                    await reader.load_stream("app1", "orders", "s1")

                # Identity mismatch on _get_record / load_stream
                v1_raw = svc.containers["checkpoints"][
                    checkpoint_blob_name("app1", "orders", "s1", 1)
                ]
                svc.containers["checkpoints"][checkpoint_blob_name("app1", "orders", "s1", 4)] = (
                    v1_raw
                )
                with self.assertRaises(LedgerTamperedError):
                    await reader._get_record("app1", "orders", "s1", 4)
                with self.assertRaises(LedgerTamperedError):
                    await reader.load_stream("app1", "orders", "s1")

                # Transient error on _get_record
                svc.fail_next = RuntimeError("net down")
                with self.assertRaises(StorageUnavailableError):
                    await reader._get_record("app1", "orders", "s1", 1)

            # Halt marker loading (valid, corrupt, invalid)
            halt = _make_halt()
            svc.containers.setdefault("incidents", {})[halt_blob_name("app1", "orders", "s1")] = (
                halt.model_dump_json().encode()
            )
            async with AzureBlobWormReader(blob_service_client=svc) as reader_h:
                got_halt = await reader_h.get_halt("app1", "orders", "s1")
                assert got_halt is not None
                self.assertTrue(got_halt.halted)

            svc.containers["incidents"][halt_blob_name("app1", "orders", "s1")] = b"bad"
            with self.assertRaises(LedgerTamperedError):
                await AzureBlobWormReader(blob_service_client=svc).get_halt("app1", "orders", "s1")

            bad_halt = _make_halt(stream_key="other")
            svc.containers["incidents"][halt_blob_name("app1", "orders", "s1")] = (
                bad_halt.model_dump_json().encode()
            )
            with self.assertRaises(LedgerTamperedError):
                await AzureBlobWormReader(blob_service_client=svc).get_halt("app1", "orders", "s1")

            # list_blobs fallback when walk_blobs is absent
            class _NoWalkContainer:
                async def list_blobs(self, *, name_starts_with: str = ""):
                    class _P:
                        def __init__(self, name: str) -> None:
                            self.name = name

                    blob = checkpoint_blob_name("app1", "orders", "alpha", 1)
                    if blob.startswith(name_starts_with):
                        yield _P(blob)

            class _NoWalkService:
                def get_blob_client(self, container: str, blob: str) -> Any:
                    class _B:
                        async def download_blob(self):
                            raise ResourceNotFoundError(blob)

                    return _B()

                def get_container_client(self, name: str) -> Any:
                    if name == "incidents":

                        class _Inc:
                            async def list_blobs(self, *, name_starts_with: str = ""):
                                raise ResourceNotFoundError(name)
                                yield  # pragma: no cover

                        return _Inc()
                    return _NoWalkContainer()

            nw_reader = AzureBlobWormReader(blob_service_client=_NoWalkService())
            self.assertEqual(
                (await nw_reader.discover_streams("app1", "orders")).stream_keys, ("alpha",)
            )
            self.assertEqual((await nw_reader.load_stream("app1", "orders", "missing")).records, ())


class TestIncrementalReconcilerAndCLI(unittest.IsolatedAsyncioTestCase):
    async def test_incremental_watermark_flow_and_blob_download_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            svc = FakeBlobServiceClient()
            pub = AzureBlobWormPublisher(blob_service_client=svc)
            store = InMemoryLedgerStorage()
            wm_store = InMemoryWatermarkStore()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await _append_n(ledger, "s1", 1, 3)
            await ledger.flush()

            downloads: list[str] = []

            async def _track(container: str, name: str) -> None:
                if container == "checkpoints":
                    downloads.append(name)

            svc.on_download = _track

            reader = AzureBlobWormReader(blob_service_client=svc)
            reconciler = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=reader,
                key_resolver=resolver,
                watermark_store=wm_store,
            )

            # 1) Dry run does not persist watermark
            r_dry = await reconciler.verify(["orders"], dry_run=True)
            self.assertTrue(r_dry.ok)
            self.assertIsNone(await wm_store.get_watermark("app1", "orders", "s1"))

            # 2) First real run verifies v1..v3 and persists watermark at v3
            downloads.clear()
            r1 = await reconciler.verify(["orders"])
            self.assertTrue(r1.ok)
            wm = await wm_store.get_watermark("app1", "orders", "s1")
            assert wm is not None
            self.assertEqual(wm.verified_version, 3)
            self.assertIsNone(wm.verified_checkpoint_hash)
            self.assertEqual(len(downloads), 3)

            # 3) Second run (idle): verifies watermarked v3 and probes v4 (404); no older reads
            downloads.clear()
            r2 = await reconciler.verify(["orders"])
            self.assertTrue(r2.ok)
            self.assertEqual(
                downloads,
                [
                    checkpoint_blob_name("app1", "orders", "s1", 3),
                    checkpoint_blob_name("app1", "orders", "s1", 4),
                ],
            )

            # 4) Append v4..v6 and flush -> third run downloads v3 anchor + v4..v6 (+ v7 probe)
            await _append_n(ledger, "s1", 4, 3)
            await ledger.flush()
            downloads.clear()
            r3 = await reconciler.verify(["orders"])
            self.assertTrue(r3.ok)
            self.assertEqual(
                downloads,
                [
                    checkpoint_blob_name("app1", "orders", "s1", 3),
                    checkpoint_blob_name("app1", "orders", "s1", 4),
                    checkpoint_blob_name("app1", "orders", "s1", 5),
                    checkpoint_blob_name("app1", "orders", "s1", 6),
                    checkpoint_blob_name("app1", "orders", "s1", 7),
                ],
            )
            wm2 = await wm_store.get_watermark("app1", "orders", "s1")
            assert wm2 is not None
            self.assertEqual(wm2.verified_version, 6)

            # 5) Partial outbox lag: append v7 (flushed) and v8 (not flushed)
            await _append_n(ledger, "s1", 7, 1)
            await ledger.flush()
            await _append_n(ledger, "s1", 8, 1)
            r4 = await reconciler.verify(["orders"], fail_on_ahead=True)
            self.assertFalse(r4.ok)
            self.assertEqual(r4.ledgers[0].streams[0].status, "producer_ahead")
            wm3 = await wm_store.get_watermark("app1", "orders", "s1")
            assert wm3 is not None
            self.assertEqual(wm3.verified_version, 7)

            # Replay ahead with publisher
            reconciler_rep = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=reader,
                key_resolver=resolver,
                publisher=pub,
                watermark_store=wm_store,
            )
            r5 = await reconciler_rep.verify(["orders"], replay_ahead=True)
            self.assertTrue(r5.ok)
            self.assertEqual(r5.ledgers[0].streams[0].replayed_versions, [8])

            # 6) Check max_ahead_age_seconds path on incremental
            await _append_n(ledger, "s1", 9, 1)
            r6 = await reconciler.verify(
                ["orders"],
                max_ahead_age_seconds=60.0,
                now=lambda: datetime.now().astimezone() + timedelta(hours=1),
            )
            self.assertFalse(r6.ok)
            self.assertIn("producer_ahead_stale", r6.ledgers[0].streams[0].reasons[0])

    async def test_incremental_security_detections_and_full_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pub = InMemoryWormPublisher()
            store = InMemoryLedgerStorage()
            wm_store = InMemoryWatermarkStore()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await _append_n(ledger, "s1", 1, 3)
            await ledger.flush()

            reconciler = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            )
            self.assertTrue((await reconciler.verify(["orders"])).ok)

            # A) DB rollback below watermark
            store_rb = InMemoryLedgerStorage()
            store_rb.docs["orders"] = [dict(d) for d in store.docs["orders"][:2]]
            rec_rb = Reconciler(
                app_id="app1",
                producer_storage=store_rb,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            )
            out_rb = await rec_rb.verify(["orders"])
            self.assertFalse(out_rb.ok)
            self.assertEqual(out_rb.ledgers[0].streams[0].status, "rollback_detected")

            # B) DB rollback between ticks caught by prod_ver+1 probe
            await _append_n(ledger, "s1", 4, 1)
            await ledger.flush()
            out_rb2 = await reconciler.verify(["orders"])
            self.assertTrue(out_rb2.ok)  # advances wm to 4
            # Simulate rolling DB back to v3 and wm at v3
            wm_store_3 = InMemoryWatermarkStore()
            await wm_store_3.put_watermark(_wm(3, store.docs["orders"][2]["entry_hash"]))
            store_3 = InMemoryLedgerStorage()
            store_3.docs["orders"] = [dict(d) for d in store.docs["orders"][:3]]
            rec_rb2 = Reconciler(
                app_id="app1",
                producer_storage=store_3,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store_3,
            )
            res_rb2 = await rec_rb2.verify(["orders"])
            self.assertFalse(res_rb2.ok)
            self.assertEqual(res_rb2.ledgers[0].streams[0].status, "rollback_detected")
            key = ("app1", "orders", "s1", 4)
            original = pub.events[key]
            pub.events[key] = original.model_copy(update={"signature": "invalid"})
            tampered = await rec_rb2.verify(["orders"])
            self.assertEqual(tampered.ledgers[0].streams[0].status, "tampered")
            pub.events[key] = original

            # C) DB fork at watermark version (idle)
            wm_fork = InMemoryWatermarkStore()
            await wm_fork.put_watermark(_wm(4, "different-hash"))
            rec_fork = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_fork,
            )
            res_fork = await rec_fork.verify(["orders"])
            self.assertFalse(res_fork.ok)
            self.assertEqual(res_fork.ledgers[0].streams[0].status, "fork_detected")

            # D) Corrupted DB head on incremental
            bad_store = InMemoryLedgerStorage()
            bad_store.docs["orders"] = [
                {"stream_key": "s1", "version": "not-int", "entry_hash": "x"}
            ]
            rec_bad = Reconciler(
                app_id="app1",
                producer_storage=bad_store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            )
            res_bad = await rec_bad.verify(["orders"])
            self.assertFalse(res_bad.ok)
            self.assertEqual(res_bad.ledgers[0].streams[0].status, "tampered")

            # E) Full-verify cross-checks rollback & fork against watermark
            res_full_rb = await rec_rb.verify(["orders"], full_verify=True)
            self.assertFalse(res_full_rb.ok)
            self.assertEqual(res_full_rb.ledgers[0].streams[0].status, "rollback_detected")

            res_full_fork = await rec_fork.verify(["orders"], full_verify=True)
            self.assertFalse(res_full_fork.ok)
            self.assertEqual(res_full_fork.ledgers[0].streams[0].status, "fork_detected")

            # F) Idle tamper in DB tip entry
            tampered_store = InMemoryLedgerStorage()
            tampered_store.docs["orders"] = [dict(d) for d in store.docs["orders"]]
            tampered_store.docs["orders"][-1]["signature"] = "AAAA"
            rec_tamper = Reconciler(
                app_id="app1",
                producer_storage=tampered_store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            )
            res_tamper = await rec_tamper.verify(["orders"])
            self.assertFalse(res_tamper.ok)
            self.assertEqual(res_tamper.ledgers[0].streams[0].status, "tampered")

            # G) Active incremental: WORM missing gap & fork
            await _append_n(ledger, "s1", 5, 2)
            # Publish only v6 (missing v5)
            ev6 = pub.events.get(("app1", "orders", "s1", 6)) or None
            self.assertIsNone(ev6)
            res_gap = await reconciler.verify(["orders"], fail_on_ahead=True)
            self.assertFalse(res_gap.ok)
            self.assertEqual(res_gap.ledgers[0].streams[0].status, "producer_ahead")

            # Flush both v5 and v6, then delete v5 in WORM -> tampered
            await ledger.flush()
            del pub.events[("app1", "orders", "s1", 5)]
            res_wgap = await reconciler.verify(["orders"])
            self.assertFalse(res_wgap.ok)
            self.assertEqual(res_wgap.ledgers[0].streams[0].status, "tampered")

            # H) Halt marker detected on incremental path
            svc_h = FakeBlobServiceClient()
            pub_h = AzureBlobWormPublisher(blob_service_client=svc_h)
            store_h = InMemoryLedgerStorage()
            wm_h = InMemoryWatermarkStore()
            ledger_h = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store_h,
                signer=signer,
                publisher=pub_h,
            )
            await _append_n(ledger_h, "s1", 1, 2)
            await ledger_h.flush()
            rec_h = Reconciler(
                app_id="app1",
                producer_storage=store_h,
                worm_reader=AzureBlobWormReader(blob_service_client=svc_h),
                key_resolver=resolver,
                watermark_store=wm_h,
            )
            self.assertTrue((await rec_h.verify(["orders"])).ok)
            svc_h.containers.setdefault("incidents", {})[halt_blob_name("app1", "orders", "s1")] = (
                _make_halt().model_dump_json().encode()
            )
            rec_h2 = Reconciler(
                app_id="app1",
                producer_storage=store_h,
                worm_reader=AzureBlobWormReader(blob_service_client=svc_h),
                key_resolver=resolver,
                watermark_store=wm_h,
            )
            res_halt = await rec_h2.verify(["orders"])
            self.assertFalse(res_halt.ok)
            self.assertEqual(res_halt.ledgers[0].streams[0].status, "halted")

    async def test_checkpoint_record_anchor_and_incremental_dapr_reader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

            # CheckpointRecord stream with anchor verification
            cp_store = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_store,
                key_resolver=resolver,
                policy=_make_allowlist(key_id=signer.key_id),
            )
            pub_ev = InMemoryEventPublisher()
            store_cp = InMemoryLedgerStorage()
            ledger_cp = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store_cp,
                signer=signer,
                publisher=pub_ev,
            )
            await _append_n(ledger_cp, "s1", 1, 4)
            await ledger_cp.flush()
            for ev in pub_ev.events:
                await receiver.process_raw_event(ev.model_dump(mode="json"))

            cp2 = await cp_store.get_checkpoint("app1", "orders", "s1", 2)
            cp3 = await cp_store.get_checkpoint("app1", "orders", "s1", 3)
            cp4 = await cp_store.get_checkpoint("app1", "orders", "s1", 4)
            assert cp2 is not None and cp3 is not None and cp4 is not None

            ok_cp = await verify_stream_checkpoints(
                [cp3, cp4],
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                key_resolver=resolver,
                anchor=(2, cp2.entry_hash, cp2.checkpoint_hash),
            )
            self.assertTrue(ok_cp.report.valid)
            self.assertEqual(ok_cp.report.last_checkpoint_hash, cp4.checkpoint_hash)

            miss_anchor = await verify_stream_checkpoints(
                [cp3],
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                key_resolver=resolver,
                anchor=(2, cp2.entry_hash, None),
            )
            self.assertIn("v3:missing_anchor_checkpoint_hash", miss_anchor.all_reasons)

            bad_cp_hash = await verify_stream_checkpoints(
                [cp3],
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                key_resolver=resolver,
                anchor=(2, cp2.entry_hash, "wrong-cp"),
            )
            self.assertIn("v3:prev_checkpoint_hash_mismatch", bad_cp_hash.all_reasons)

            # DaprStateWormReader incremental load_stream_tail
            sidecar = FakeDaprSidecar("worm")
            async with DaprHttpClient(
                dapr_http_url="http://dapr.local",
                api_token=None,
                transport=sidecar.transport(),
            ) as http:
                d_pub = DaprStateWormPublisher(store_name="worm", http=http)
                d_reader = DaprStateWormReader(store_name="worm", http=http)
                d_store = InMemoryLedgerStorage()
                d_wm = InMemoryWatermarkStore()
                d_ledger = Ledger(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="stream_key",
                    storage=d_store,
                    signer=signer,
                    publisher=d_pub,
                )
                await _append_n(d_ledger, "s1", 1, 2)
                await d_ledger.flush()
                d_rec = Reconciler(
                    app_id="app1",
                    producer_storage=d_store,
                    worm_reader=d_reader,
                    key_resolver=resolver,
                    watermark_store=d_wm,
                )
                self.assertTrue((await d_rec.verify(["orders"])).ok)
                await _append_n(d_ledger, "s1", 3, 2)
                await d_ledger.flush()
                res_d = await d_rec.verify(["orders"])
                self.assertTrue(res_d.ok)
                wm_d = await d_wm.get_watermark("app1", "orders", "s1")
                assert wm_d is not None
                self.assertEqual(wm_d.verified_version, 4)

    async def test_config_open_watermark_store_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wm_file = Path(tmp) / "wm.json"
            key_path = Path(tmp) / "k1.pem"
            pub_path = Path(tmp) / "k1.pub.pem"
            signer = LocalSigner(key_path, public_key_export_path=pub_path)

            # Default none
            cfg_none = ReconcileGateConfig.from_env_and_args(
                ["--app-id", "app1", "--ledger-id", "orders", "--public-key-path", str(pub_path)],
                environ={},
            )
            self.assertIsNone(cfg_none.watermark)
            sidecar_none = FakeDaprSidecar("statestore")
            async with open_gate_resources(
                cfg_none, transports=GateTransports(dapr=sidecar_none.transport())
            ) as res:
                self.assertIsNone(res.watermark_store)

            # Auto-detect file
            cfg_file = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--watermark-file",
                    str(wm_file),
                    "--public-key-path",
                    str(pub_path),
                ],
                environ={},
            )
            self.assertIsInstance(cfg_file.watermark, FileWatermarkSpec)
            sidecar_file = FakeDaprSidecar("statestore")
            async with open_gate_resources(
                cfg_file, transports=GateTransports(dapr=sidecar_file.transport())
            ) as res:
                self.assertIsInstance(res.watermark_store, FileWatermarkStore)

            # Auto-detect azure + open_gate_resources shares one AzureBlobClient across reader + wm
            cfg_az = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--worm-source",
                    "azure",
                    "--watermark-container",
                    "reconcile-state",
                    "--azure-connection-string",
                    "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=k;",
                    "--public-key-path",
                    str(pub_path),
                ],
                environ={},
            )
            self.assertIsInstance(cfg_az.watermark, AzureBlobWatermarkSpec)
            sidecar_az = FakeDaprSidecar("statestore")
            async with open_gate_resources(
                cfg_az,
                transports=GateTransports(
                    dapr=sidecar_az.transport(),
                    blob_service_client=FakeBlobServiceClient(),
                ),
            ) as res:
                self.assertIsInstance(res.worm_reader, AzureBlobWormReader)
                self.assertIsInstance(res.watermark_store, AzureBlobWatermarkStore)
                self.assertIs(res.worm_reader._blobs, res.watermark_store._blobs)

            # --full-verify with azure watermark still uses unified AzureBlobWormReader
            cfg_az_full = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--worm-source",
                    "azure",
                    "--watermark-container",
                    "reconcile-state",
                    "--full-verify",
                    "--azure-connection-string",
                    "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=k;",
                    "--public-key-path",
                    str(pub_path),
                ],
                environ={},
            )
            sidecar_az_full = FakeDaprSidecar("statestore")
            async with open_gate_resources(
                cfg_az_full,
                transports=GateTransports(
                    dapr=sidecar_az_full.transport(),
                    blob_service_client=FakeBlobServiceClient(),
                ),
            ) as res:
                self.assertIsInstance(res.worm_reader, AzureBlobWormReader)

            # Auto-detect dapr watermark store shares DaprHttpClient
            cfg_dapr = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--watermark-statestore",
                    "wm-store",
                    "--public-key-path",
                    str(pub_path),
                ],
                environ={},
            )
            self.assertIsInstance(cfg_dapr.watermark, DaprWatermarkSpec)
            self.assertTrue(cfg_dapr.requires_dapr)
            sidecar_dapr = FakeDaprSidecar("wm-store")
            async with open_gate_resources(
                cfg_dapr, transports=GateTransports(dapr=sidecar_dapr.transport())
            ) as res:
                self.assertIsInstance(res.watermark_store, DaprStateWatermarkStore)
                self.assertIs(res.watermark_store._http, res.storage._http)

            # Eager validation errors
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args(
                    ["--app-id", "app1", "--ledger-id", "orders", "--watermark-container", "   "],
                    environ={},
                )
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args(
                    ["--app-id", "app1", "--ledger-id", "orders"],
                    environ={"RECONCILE_WATERMARK_BACKEND": "bogus"},
                )
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args(
                    ["--app-id", "app1", "--ledger-id", "orders", "--watermark-backend", "azure"],
                    environ={},
                )
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args(
                    ["--app-id", "app1", "--ledger-id", "orders", "--watermark-backend", "file"],
                    environ={},
                )

            # Cross-spec __post_init__ invariant for missing azure connection spec
            import dataclasses

            with self.assertRaisesRegex(ValueError, "requires ReconcileGateConfig.azure"):
                dataclasses.replace(cfg_az, azure=None)

            # async_main smoke test with file watermark store
            store = InMemoryLedgerStorage()
            pub_mem = InMemoryWormPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub_mem,
            )
            await _append_n(ledger, "s1", 1, 2)
            await ledger.flush()

            from contextlib import asynccontextmanager

            from dapr_ledger.reconcile_io import GateResources

            @asynccontextmanager
            async def _fake_open(_cfg: Any):
                yield GateResources(
                    storage=store,
                    publisher=None,
                    worm_reader=pub_mem,
                    key_resolver=LocalPemKeyResolver(
                        inline_pems={signer.key_id: signer.public_pem}
                    ),
                    policy=None,
                    watermark_store=FileWatermarkStore(wm_file),
                )

            code, report = await async_main(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--watermark-file",
                    str(wm_file),
                    "--public-key-path",
                    str(pub_path),
                ],
                environ={},
                open_resources=_fake_open,
            )
            self.assertEqual(code, 0)
            self.assertTrue(report["ok"])
            self.assertTrue(wm_file.exists())

    async def test_incremental_and_worm_reader_edge_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

            # 1) Active incremental: policy tamper, DB tamper, DB anchor fork, WORM ahead rollback,
            #    DB/WORM hash mismatch fork, and dry_run replay_ahead
            pub = InMemoryWormPublisher()
            store = InMemoryLedgerStorage()
            wm_store = InMemoryWatermarkStore()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await _append_n(ledger, "s1", 1, 2)
            await ledger.flush()
            rec = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
                publisher=pub,
            )
            self.assertTrue((await rec.verify(["orders"])).ok)
            await _append_n(ledger, "s1", 3, 2)
            await ledger.flush()

            # Policy tamper on active incremental
            from dapr_ledger.policy import ProducerChainResetInspector, ProducerPolicyStatus

            async def _bad_inspect(_self: Any, _lid: str) -> ProducerPolicyStatus:
                return ProducerPolicyStatus(
                    state="invalid", allows_chain_reset=False, tamper_reasons=("policy:corrupted",)
                )

            with patch.object(ProducerChainResetInspector, "inspect", _bad_inspect):
                res_pol = await Reconciler(
                    app_id="app1",
                    producer_storage=store,
                    worm_reader=pub,
                    key_resolver=resolver,
                    watermark_store=wm_store,
                ).verify(["orders"])
            self.assertFalse(res_pol.ok)
            self.assertEqual(res_pol.ledgers[0].streams[0].status, "tampered")

            # DB tamper on active incremental (v3 signature corrupted)
            t_store = InMemoryLedgerStorage()
            t_store.docs["orders"] = [dict(d) for d in store.docs["orders"]]
            t_store.docs["orders"][2]["signature"] = "AAAA"
            res_t = await Reconciler(
                app_id="app1",
                producer_storage=t_store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            ).verify(["orders"])
            self.assertFalse(res_t.ok)
            self.assertEqual(res_t.ledgers[0].streams[0].status, "tampered")

            # DB anchor fork on active incremental (wm at v2 has wrong hash, DB is at v4)
            wm_bad_anchor = InMemoryWatermarkStore()
            await wm_bad_anchor.put_watermark(_wm(2, "wrong-anchor"))
            res_af = await Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_bad_anchor,
            ).verify(["orders"])
            self.assertFalse(res_af.ok)
            self.assertEqual(res_af.ledgers[0].streams[0].status, "fork_detected")

            # Active incremental rollback (DB at v3, wm at v2, WORM already has v4)
            rb_active_store = InMemoryLedgerStorage()
            rb_active_store.docs["orders"] = [dict(d) for d in store.docs["orders"][:3]]
            res_rba = await Reconciler(
                app_id="app1",
                producer_storage=rb_active_store,
                worm_reader=pub,
                key_resolver=resolver,
                watermark_store=wm_store,
            ).verify(["orders"])
            self.assertFalse(res_rba.ok)
            self.assertEqual(res_rba.ledgers[0].streams[0].status, "rollback_detected")

            # Active incremental dry_run replay_ahead (does not publish v5)
            await _append_n(ledger, "s1", 5, 1)
            res_dry_ah = await rec.verify(["orders"], replay_ahead=True, dry_run=True)
            self.assertTrue(res_dry_ah.ok)
            self.assertEqual(res_dry_ah.ledgers[0].streams[0].replayed_versions, [5])
            self.assertIsNone(pub.events.get(("app1", "orders", "s1", 5)))

            # Active incremental DB vs WORM fork (v3 hash differs)
            # Build a separate fork event with same v3/prev_hash but different payload
            fork_pub = InMemoryWormPublisher()
            for v in (1, 2):
                key = ("app1", "orders", "s1", v)
                fork_pub.events[key] = pub.events[key]
            fork_store = InMemoryLedgerStorage()
            fork_store.docs["orders"] = [dict(d) for d in store.docs["orders"][:2]]
            fork_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=fork_store,
                signer=signer,
                publisher=fork_pub,
            )
            await fork_ledger.append(
                {"stream_key": "s1", "seq": 999}, actor="bob", notes="fork", stream_key="s1"
            )
            await fork_ledger.flush()
            fork_wm = InMemoryWatermarkStore()
            await fork_wm.put_watermark(_wm(2, store.docs["orders"][1]["entry_hash"]))
            res_dw_fork = await Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=fork_pub,
                key_resolver=resolver,
                watermark_store=fork_wm,
            ).verify(["orders"])
            self.assertFalse(res_dw_fork.ok)
            self.assertEqual(res_dw_fork.ledgers[0].streams[0].status, "fork_detected")

            # Full-verify rollback when DB and WORM are both at v2, watermark claims v5
            both_v2_pub = InMemoryWormPublisher()
            both_v2_store = InMemoryLedgerStorage()
            both_v2_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=both_v2_store,
                signer=signer,
                publisher=both_v2_pub,
            )
            await _append_n(both_v2_ledger, "s1", 1, 2)
            await both_v2_ledger.flush()
            wm_high = InMemoryWatermarkStore()
            await wm_high.put_watermark(_wm(5, "h5"))
            res_full_high = await Reconciler(
                app_id="app1",
                producer_storage=both_v2_store,
                worm_reader=both_v2_pub,
                key_resolver=resolver,
                watermark_store=wm_high,
            ).verify(["orders"], full_verify=True)
            self.assertFalse(res_full_high.ok)
            self.assertEqual(res_full_high.ledgers[0].streams[0].status, "rollback_detected")

            # Clean full-verify with an existing valid watermark refreshes cleanly
            wm_ok_v2 = InMemoryWatermarkStore()
            await wm_ok_v2.put_watermark(_wm(2, both_v2_store.docs["orders"][1]["entry_hash"]))
            res_full_ok = await Reconciler(
                app_id="app1",
                producer_storage=both_v2_store,
                worm_reader=both_v2_pub,
                key_resolver=resolver,
                watermark_store=wm_ok_v2,
            ).verify(["orders"], full_verify=True)
            self.assertTrue(res_full_ok.ok)

            # Full-verify empty stream (common_prefix_version == 0)
            empty_pub = InMemoryWormPublisher()
            empty_store = InMemoryLedgerStorage()
            res_empty = await Reconciler(
                app_id="app1",
                producer_storage=empty_store,
                worm_reader=empty_pub,
                key_resolver=resolver,
                watermark_store=InMemoryWatermarkStore(),
            ).verify(["orders"], stream_keys=["empty"], full_verify=True)
            self.assertTrue(res_empty.ok)

            # 2) CheckpointRecord start_version_changed when anchor.version < rec.start_version
            cp_store = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_store,
                key_resolver=resolver,
                policy=_make_allowlist(key_id=signer.key_id),
            )
            pub_ev = InMemoryEventPublisher()
            s_cp = InMemoryLedgerStorage()
            l_cp = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=s_cp,
                signer=signer,
                publisher=pub_ev,
            )
            await _append_n(l_cp, "s1", 1, 3)
            await l_cp.flush()
            for ev in pub_ev.events:
                await receiver.process_raw_event(ev.model_dump(mode="json"))
            cp3 = await cp_store.get_checkpoint("app1", "orders", "s1", 3)
            assert cp3 is not None
            cp3_bad_start = cp3.model_copy(update={"start_version": 3})
            sv_res = await verify_stream_checkpoints(
                [cp3_bad_start],
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                key_resolver=resolver,
                anchor=(2, cp3.entry.prev_hash or "h2", cp3.prev_checkpoint_hash),
            )
            self.assertIn("v3:start_version_changed:expected_2_got_3", sv_res.all_reasons)

            # 3) AzureBlobWormReader error branches (list/download failures & duplicate/mixed)
            svc = FakeBlobServiceClient()
            az_pub = AzureBlobWormPublisher(blob_service_client=svc)
            az_store = InMemoryLedgerStorage()
            az_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=az_store,
                signer=signer,
                publisher=az_pub,
            )
            await _append_n(az_ledger, "s1", 1, 1)
            await az_ledger.flush()
            # Inject mixed format (CheckpointRecord cp3 at its matching v3 path)
            v1_blob = checkpoint_blob_name("app1", "orders", "s1", 1)
            v3_blob = checkpoint_blob_name("app1", "orders", "s1", 3)
            svc.containers["checkpoints"][v3_blob] = cp3.model_dump_json().encode()
            with self.assertRaises(LedgerTamperedError):
                await AzureBlobWormReader(blob_service_client=svc).load_stream(
                    "app1", "orders", "s1"
                )
            del svc.containers["checkpoints"][v3_blob]

            # Download failure in load_stream and get_halt
            svc.fail_next = RuntimeError("dl fail")
            with self.assertRaises(StorageUnavailableError):
                await AzureBlobWormReader(blob_service_client=svc).load_stream(
                    "app1", "orders", "s1"
                )
            svc.containers.setdefault("incidents", {})[halt_blob_name("app1", "orders", "s1")] = (
                _make_halt().model_dump_json().encode()
            )
            svc.fail_next = RuntimeError("halt dl fail")
            with self.assertRaises(StorageUnavailableError):
                await AzureBlobWormReader(blob_service_client=svc).get_halt("app1", "orders", "s1")

            # discover_streams ResourceNotFoundError and generic error
            class _ListErrSvc:
                def __init__(self, exc: Exception) -> None:
                    self._exc = exc

                def get_blob_client(self, container: str, blob: str) -> Any:
                    exc = self._exc

                    class _B:
                        async def download_blob(self):
                            raise exc

                    return _B()

                def get_container_client(self, name: str) -> Any:
                    exc = self._exc

                    class _C:
                        async def walk_blobs(
                            self, *, name_starts_with: str = "", delimiter: str = "/"
                        ):
                            raise exc
                            yield  # pragma: no cover

                        async def list_blobs(self, *, name_starts_with: str = ""):
                            raise exc
                            yield  # pragma: no cover

                    return _C()

            self.assertEqual(
                (
                    await AzureBlobWormReader(
                        blob_service_client=_ListErrSvc(ResourceNotFoundError("x"))
                    ).discover_streams("app1", "orders")
                ).stream_keys,
                (),
            )
            self.assertEqual(
                (
                    await AzureBlobWormReader(
                        blob_service_client=_ListErrSvc(ResourceNotFoundError("x"))
                    ).load_stream("app1", "orders", "s1")
                ).records,
                (),
            )
            with self.assertRaises(StorageUnavailableError):
                await AzureBlobWormReader(
                    blob_service_client=_ListErrSvc(RuntimeError("x"))
                ).get_halt("app1", "orders", "s1")
            with self.assertRaises(StorageUnavailableError):
                await AzureBlobWormReader(
                    blob_service_client=_ListErrSvc(RuntimeError("x"))
                ).discover_streams("app1", "orders")
            with self.assertRaises(StorageUnavailableError):
                await AzureBlobWormReader(
                    blob_service_client=_ListErrSvc(RuntimeError("x"))
                ).load_stream("app1", "orders", "s1")

            # Verify valid blob download works
            self.assertIn(v1_blob, svc.containers["checkpoints"])

            # 4) ReconcileGateConfig watermark_key_prefix flag and env var
            cfg_kp = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--watermark-backend",
                    "dapr",
                    "--watermark-key-prefix",
                    "custom",
                    "--key-resolver-backend",
                    "none",
                ],
                environ={},
            )
            self.assertIsInstance(cfg_kp.watermark, DaprWatermarkSpec)
            self.assertEqual(cfg_kp.watermark.key_prefix, "custom")
            cfg_kp_env = ReconcileGateConfig.from_env_and_args(
                [
                    "--app-id",
                    "app1",
                    "--ledger-id",
                    "orders",
                    "--watermark-backend",
                    "dapr",
                    "--key-resolver-backend",
                    "none",
                ],
                environ={"WATERMARK_KEY_PREFIX": "env-wm"},
            )
            self.assertIsInstance(cfg_kp_env.watermark, DaprWatermarkSpec)
            self.assertEqual(cfg_kp_env.watermark.key_prefix, "env-wm")

            # 5) DaprStateWormReader.load_stream_tail and InMemoryWormPublisher.load_stream_tail
            #    edge cases: empty tail, upward rollback probe, and max_probes cap
            sidecar = FakeDaprSidecar("worm")
            async with DaprHttpClient(
                dapr_http_url="http://dapr.local",
                api_token=None,
                transport=sidecar.transport(),
            ) as http:
                d_pub = DaprStateWormPublisher(store_name="worm", http=http)
                d_reader = DaprStateWormReader(store_name="worm", http=http)
                d_store = InMemoryLedgerStorage()
                d_ledger = Ledger(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="stream_key",
                    storage=d_store,
                    signer=signer,
                    publisher=d_pub,
                )
                await _append_n(d_ledger, "s1", 1, 4)
                await d_ledger.flush()

                # Empty tail beyond tip
                e_tail = await d_reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=4, through_version=4
                )
                self.assertEqual((e_tail.records, e_tail.missing_versions), ((), ()))

                # Upward probe finds v3, v4 when through_version=2
                u_tail = await d_reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=1, through_version=2
                )
                self.assertEqual([r.entry.version for r in u_tail.records], [2, 3, 4])
                self.assertEqual(u_tail.missing_versions, ())

                # Single strict total max_probes=1 fails closed when upward probe exceeds budget
                with self.assertRaises(StorageUnavailableError):
                    await d_reader.load_stream_tail(
                        "app1", "orders", "s1", after_version=1, through_version=2, max_probes=1
                    )

                # Missing version inside (after_version, through_version]
                g_d_tail = await d_reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=2, through_version=6
                )
                self.assertEqual([r.entry.version for r in g_d_tail.records], [3, 4])
                self.assertEqual(g_d_tail.missing_versions, ())

            # InMemoryWormPublisher.load_stream_tail empty, gap & strict max_probes budget
            mem_empty = await pub.load_stream_tail(
                "app1", "orders", "s1", after_version=10, through_version=10
            )
            self.assertEqual((mem_empty.records, mem_empty.missing_versions), ((), ()))
            mem_gap = await pub.load_stream_tail(
                "app1", "orders", "s1", after_version=2, through_version=10
            )
            self.assertEqual([r.entry.version for r in mem_gap.records], [3, 4])
            with self.assertRaises(StorageUnavailableError):
                await pub.load_stream_tail(
                    "app1", "orders", "s1", after_version=1, through_version=2, max_probes=1
                )

            # AzureBlobWormReader.discover_streams ignores non-stream leaf/empty prefixes
            # and load_stream_tail enforces strict max_probes budget
            svc_cap = FakeBlobServiceClient()
            az_cap_pub = AzureBlobWormPublisher(blob_service_client=svc_cap)
            az_cap_store = InMemoryLedgerStorage()
            az_cap_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=az_cap_store,
                signer=signer,
                publisher=az_cap_pub,
            )
            await _append_n(az_cap_ledger, "s1", 1, 4)
            await az_cap_ledger.flush()
            svc_cap.containers["checkpoints"]["app1/orders//bad"] = b"ignore"
            az_cap_reader = AzureBlobWormReader(blob_service_client=svc_cap)
            self.assertEqual(
                (await az_cap_reader.discover_streams("app1", "orders")).stream_keys, ("s1",)
            )
            with self.assertRaises(StorageUnavailableError):
                await az_cap_reader.load_stream_tail(
                    "app1", "orders", "s1", after_version=1, through_version=2, max_probes=1
                )

            # list_blobs fallback also ignores non-stream leaf and empty segment
            class _NoWalkEdgeContainer:
                async def list_blobs(self, *, name_starts_with: str = ""):
                    class _P:
                        def __init__(self, name: str) -> None:
                            self.name = name

                    yield _P("app1/orders/leaf")
                    yield _P("app1/orders//empty")
                    yield _P(checkpoint_blob_name("app1", "orders", "beta", 1))

            class _NoWalkEdgeSvc:
                def get_container_client(self, name: str) -> Any:
                    if name == "incidents":

                        class _Inc:
                            async def list_blobs(self, *, name_starts_with: str = ""):
                                raise ResourceNotFoundError(name)
                                yield  # pragma: no cover

                        return _Inc()
                    return _NoWalkEdgeContainer()

            self.assertEqual(
                (
                    await AzureBlobWormReader(
                        blob_service_client=_NoWalkEdgeSvc()
                    ).discover_streams("app1", "orders")
                ).stream_keys,
                ("beta",),
            )

    async def test_direct_worm_incremental_chain_reset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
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
            store = InMemoryLedgerStorage()
            pub = InMemoryWormPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
                on_tamper="continue",
            )
            await _append_n(ledger, "s1", 1, 2)
            await ledger.flush()
            wm_store = InMemoryWatermarkStore()
            rec = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            )
            first = await rec.verify(["orders"])
            self.assertTrue(first.ok)
            wm2 = await wm_store.get_watermark("app1", "orders", "s1")
            assert wm2 is not None
            self.assertEqual(wm2.verified_version, 2)

            # Tamper v2 in producer DB, append opted-in Chain Reset at v3, flush to Direct-to-WORM.
            store.docs["orders"][1]["payload"] = {"stream_key": "s1", "seq": 999}
            reset = await ledger.append(
                {"stream_key": "s1", "seq": 3}, actor="alice", notes="reset"
            )
            self.assertIsNone(reset.prev_hash)
            await ledger.flush()

            after = await rec.verify(["orders"])
            self.assertTrue(after.ok)
            self.assertEqual(after.ledgers[0].streams[0].status, "in_sync")
            wm3 = await wm_store.get_watermark("app1", "orders", "s1")
            assert wm3 is not None
            self.assertEqual(wm3.verified_version, 3)

    async def test_incremental_verifies_watermarked_worm_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k1.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            store = InMemoryLedgerStorage()
            pub = InMemoryWormPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
            )
            await _append_n(ledger, "s1", 1, 2)
            await ledger.flush()
            wm_store = InMemoryWatermarkStore()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            rec = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            )
            first = await rec.verify(["orders"])
            self.assertTrue(first.ok)
            key2 = ("app1", "orders", "s1", 2)
            saved_ev2 = pub.events[key2]

            # 1) Missing watermarked WORM record fails closed with missing_worm_checkpoint:v2
            pub.events.pop(key2)
            missing = await rec.verify(["orders"])
            self.assertFalse(missing.ok)
            self.assertEqual(missing.ledgers[0].streams[0].status, "tampered")
            self.assertIn("missing_worm_checkpoint:v2", missing.ledgers[0].streams[0].reasons)

            # 2) Tampered signature at watermarked version reports tampered
            pub.events[key2] = saved_ev2.model_copy(update={"signature": "invalid"})
            bad_sig = await rec.verify(["orders"])
            self.assertFalse(bad_sig.ok)
            self.assertEqual(bad_sig.ledgers[0].streams[0].status, "tampered")

            # 3) Context mismatch at watermarked version reports tampered
            pub.events[key2] = saved_ev2.model_copy(
                update={"entry": saved_ev2.entry.model_copy(update={"stream_key": "other"})}
            )
            bad_ctx = await rec.verify(["orders"])
            self.assertFalse(bad_ctx.ok)
            self.assertEqual(bad_ctx.ledgers[0].streams[0].status, "tampered")
            self.assertTrue(
                any("context_mismatch" in r for r in bad_ctx.ledgers[0].streams[0].reasons)
            )

            # 4) Unauthorized key at watermarked version reports tampered
            pub.events[key2] = saved_ev2
            deny_pol = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["other-key"])}
                )
            )
            bad_pol = await Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=pub,
                key_resolver=resolver,
                policy=deny_pol,
                watermark_store=wm_store,
            ).verify(["orders"])
            self.assertFalse(bad_pol.ok)
            self.assertEqual(bad_pol.ledgers[0].streams[0].status, "tampered")

            # 5) CheckpointRecord bad checkpoint_hash at watermarked version via TailWormReader
            from dapr_ledger.checkpoint import CheckpointReceiver
            from dapr_ledger.worm import LoadedWormTail, probe_stream_tail

            cp_store = InMemoryCheckpointStorage()
            rx = CheckpointReceiver(storage=cp_store, key_resolver=resolver, policy=policy)
            for v in (1, 2):
                await rx.handle_event(
                    pub.events[("app1", "orders", "s1", v)].model_dump(mode="json")
                )

            class _CpTailReader(InMemoryWormPublisher):
                async def discover_streams(self, app_id: str, ledger_id: str):
                    from dapr_ledger.worm import DiscoveredStreams

                    keys = {
                        c.stream_key
                        for c in await cp_store.list_cursors()
                        if c.app_id == app_id and c.ledger_id == ledger_id
                    }
                    return DiscoveredStreams.from_keys(keys)

                async def get_halt(self, app_id: str, ledger_id: str, stream_key: str):
                    return await cp_store.get_halt(app_id, ledger_id, stream_key)

                async def load_stream(
                    self,
                    app_id: str,
                    ledger_id: str,
                    stream_key: str,
                    *,
                    probe_versions: tuple[int, ...] = (),
                ):
                    from dapr_ledger.worm import LoadedWormStream

                    tail = await probe_stream_tail(
                        lambda ver: cp_store.get_checkpoint(app_id, ledger_id, stream_key, ver),
                        after_version=0,
                        through_version=max(probe_versions, default=0),
                    )
                    return LoadedWormStream(
                        records=tail.records,
                        missing_versions=tail.missing_versions,
                        halt=await cp_store.get_halt(app_id, ledger_id, stream_key),
                    )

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
                    return await probe_stream_tail(
                        lambda ver: cp_store.get_checkpoint(app_id, ledger_id, stream_key, ver),
                        after_version=after_version,
                        through_version=through_version,
                        max_probes=max_probes,
                    )

            cp_tail = _CpTailReader()
            cp_wm = InMemoryWatermarkStore()
            cp_rec = Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=cp_tail,
                key_resolver=resolver,
                policy=policy,
                watermark_store=cp_wm,
            )
            self.assertTrue((await cp_rec.verify(["orders"])).ok)
            wm_cp = await cp_wm.get_watermark("app1", "orders", "s1")
            self.assertIsNotNone(wm_cp)
            assert wm_cp is not None
            self.assertEqual(wm_cp.verified_version, 2)
            cp2_key = checkpoint_blob_name("app1", "orders", "s1", 2)
            saved_cp2 = cp_store.checkpoints[cp2_key]
            cp2_obj = CheckpointRecord.model_validate_json(saved_cp2)
            cp_store.checkpoints[cp2_key] = cp2_obj.model_copy(
                update={"checkpoint_hash": "0" * 64}
            ).model_dump_json()
            bad_cp = await cp_rec.verify(["orders"])
            self.assertFalse(bad_cp.ok)
            self.assertEqual(bad_cp.ledgers[0].streams[0].status, "tampered")
            self.assertTrue(
                any("checkpoint_hash_mismatch" in r for r in bad_cp.ledgers[0].streams[0].reasons)
            )
            cp_store.checkpoints[cp2_key] = saved_cp2

            # 6) Valid checkpoint record with mismatched watermark hash reports fork_detected
            wm_fork = InMemoryWatermarkStore()
            await wm_fork.put_watermark(_wm(2, "f" * 64, cp_hash=cp2_obj.checkpoint_hash))
            await _append_n(ledger, "s1", 3, 1)
            fork_res = await Reconciler(
                app_id="app1",
                producer_storage=store,
                worm_reader=cp_tail,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_fork,
            ).verify(["orders"])
            self.assertFalse(fork_res.ok)
            self.assertEqual(fork_res.ledgers[0].streams[0].status, "fork_detected")


class TestWatermarkDeletion(unittest.IsolatedAsyncioTestCase):
    async def test_delete_and_clear_all_backends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = FakeBlobServiceClient(containers={"reconcile-state": {}})
            sidecar = FakeDaprSidecar("statestore")
            stores: list[tuple[str, Any]] = [
                ("memory", InMemoryWatermarkStore()),
                ("file", FileWatermarkStore(Path(tmp) / "wm.json")),
                ("azure", AzureBlobWatermarkStore(blob_service_client=svc)),
                (
                    "dapr",
                    DaprStateWatermarkStore(
                        "statestore", http=DaprHttpClient(client=sidecar.client())
                    ),
                ),
            ]
            for name, store in stores:
                with self.subTest(backend=name):
                    async with store:
                        await store.put_watermark(_wm(1, "h1", stream_key="s1"))
                        await store.put_watermark(_wm(2, "h2", stream_key="s2"))
                        await store.put_watermark(_wm(1, "h3", ledger_id="other", stream_key="s1"))
                        self.assertFalse(await store.delete_watermark("app1", "orders", "missing"))
                        self.assertTrue(await store.delete_watermark("app1", "orders", "s1"))
                        self.assertIsNone(await store.get_watermark("app1", "orders", "s1"))
                        self.assertEqual(await store.clear_watermarks("app1", "orders"), 1)
                        self.assertEqual(await store.clear_watermarks("app1", "orders"), 0)
                        self.assertEqual(await store.list_watermarks("app1", "orders"), {})
                        # Other ledger untouched.
                        self.assertIsNotNone(await store.get_watermark("app1", "other", "s1"))

            # File OSError maps to StorageUnavailableError.
            bad_file = FileWatermarkStore(Path(tmp) / "wm_err.json")
            await bad_file.put_watermark(_wm(1, "h1", stream_key="s1"))
            with patch("dapr_ledger.watermark.atomic_write_bytes", side_effect=OSError("ro")):
                with self.assertRaises(StorageUnavailableError):
                    await bad_file.delete_watermark("app1", "orders", "s1")

            # Dapr index CAS conflict maps to StorageUnavailableError.
            from dapr_ledger.errors import PreconditionFailedError

            dapr_store = DaprStateWatermarkStore(
                "statestore", http=DaprHttpClient(client=FakeDaprSidecar().client())
            )
            with patch.object(
                dapr_store._http, "state_update_cas", side_effect=PreconditionFailedError("busy")
            ):
                with self.assertRaises(StorageUnavailableError):
                    await dapr_store.delete_watermark("app1", "orders", "s1")

            # clear_watermarks skips returning count for concurrently vanished item.
            mem = InMemoryWatermarkStore()
            await mem.put_watermark(_wm(1, "h1", stream_key="s1"))
            with patch.object(mem, "_raw_delete_watermark", return_value=False):
                self.assertEqual(await mem.clear_watermarks("app1", "orders"), 0)


async def _noop_async(*_args: Any, **_kwargs: Any) -> None:
    return None


if __name__ == "__main__":
    unittest.main()
