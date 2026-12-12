from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistConfig,
    AllowlistPolicy,
    BlobAlreadyExistsError,
    CheckpointReceiver,
    ConcurrentWriteError,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    LedgerEntryAppendedEvent,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    UnsafeDaprStateLedgerStorage,
    UnsafeStorageError,
)


class FakeDaprStateStore:
    """In-memory Dapr State API v1.0 simulator via httpx.MockTransport."""

    def __init__(self) -> None:
        self.items: dict[str, tuple[Any, int]] = {}
        self.fail_next_status: int | None = None
        self.inject_conflict_on_next_tx: bool = False

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self._handle))

    def _apply_upsert(self, req: dict[str, Any], staging: dict[str, tuple[Any, int]]) -> bool:
        key = req["key"]
        val = copy.deepcopy(req["value"])
        opts = req.get("options") or {}
        concurrency = opts.get("concurrency")
        etag = req.get("etag")
        current = staging.get(key)
        if etag is not None:
            if current is None or str(current[1]) != str(etag):
                return False
        elif concurrency == "first-write":
            if current is not None and etag is None:
                # Dapr first-write without etag fails if key already exists
                return False
        next_ver = (current[1] + 1) if current is not None else 1
        staging[key] = (val, next_ver)
        return True

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        if self.fail_next_status is not None:
            code = self.fail_next_status
            self.fail_next_status = None
            return httpx.Response(code, json={"error": "injected"})

        path = request.url.path
        prefix = "/v1.0/state/statestore"
        if not path.startswith(prefix):
            return httpx.Response(404)
        tail = path[len(prefix) :]

        if request.method == "GET" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key not in self.items:
                return httpx.Response(204)
            val, ver = self.items[key]
            return httpx.Response(200, json=val, headers={"ETag": str(ver)})

        if request.method == "POST" and tail == "":
            payload = json.loads(request.content.decode("utf-8"))
            staging = copy.deepcopy(self.items)
            for item in payload:
                if not self._apply_upsert(item, staging):
                    return httpx.Response(409, json={"error": "etag_conflict"})
            self.items = staging
            return httpx.Response(204)

        if request.method == "POST" and tail == "/transaction":
            if self.inject_conflict_on_next_tx:
                self.inject_conflict_on_next_tx = False
                return httpx.Response(409, json={"error": "concurrent_tx"})
            body = json.loads(request.content.decode("utf-8"))
            staging = copy.deepcopy(self.items)
            for op in body.get("operations", []):
                if op.get("operation") == "upsert":
                    if not self._apply_upsert(op["request"], staging):
                        return httpx.Response(409, json={"error": "tx_etag_conflict"})
            self.items = staging
            return httpx.Response(204)

        if request.method == "POST" and tail == "/bulk":
            body = json.loads(request.content.decode("utf-8"))
            result = []
            for key in body.get("keys", []):
                if key in self.items:
                    val, ver = self.items[key]
                    result.append({"key": key, "data": val, "etag": str(ver)})
            return httpx.Response(200, json=result)

        return httpx.Response(404)


class _CapturingPublisher:
    def __init__(self) -> None:
        self.events: list[LedgerEntryAppendedEvent] = []

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        self.events.append(event)


class TestDaprStateBackends(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_dapr_state_ledger_storage_safe_tx_reads_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FakeDaprStateStore()
            async with store.client() as client:
                storage = DaprStateLedgerStorage("statestore", client=client)
                signer = LocalSigner(Path(tmp) / "k.pem")
                pub = _CapturingPublisher()

                dapr_ledger.configure(
                    app_id="orders-svc",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                )
                ledger = dapr_ledger.get_ledger("orders")

                v1 = await ledger.append("ord-1", {"total": 10.0}, actor="svc", notes="created")
                v2 = await ledger.append("ord-1", {"total": 25.5}, actor="svc", notes="updated")
                self.assertTrue(v1.published and v2.published)
                self.assertEqual(len(pub.events), 2)

                # Safe verified reads
                latest = await ledger.get_latest("ord-1")
                assert latest is not None
                self.assertEqual(latest.version, 2)
                self.assertEqual(latest.payload["total"], 25.5)
                self.assertEqual(len(await ledger.get_history("ord-1")), 2)
                self.assertEqual([s.stream_key for s in await ledger.list_streams()], ["ord-1"])

                # Transaction ETag conflict -> ConcurrentWriteError
                store.inject_conflict_on_next_tx = True
                with self.assertRaises(ConcurrentWriteError):
                    await ledger.append("ord-1", {"total": 30}, actor="svc", notes="conflict")

                # Out-of-band tampering in state store -> LedgerTamperedError on get_latest()
                entry_key = storage._entry_key("orders", "ord-1", 1)
                raw_val, ver = store.items[entry_key]
                raw_val["notes"] = "TAMPERED"
                store.items[entry_key] = (raw_val, ver + 1)

                with self.assertRaises(LedgerTamperedError):
                    await ledger.get_latest("ord-1")
                unverified = await ledger.get_latest_unverified("ord-1")
                assert unverified is not None
                self.assertEqual(unverified.version, 2)

    async def test_unsafe_dapr_state_ledger_storage_requires_unsafe_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FakeDaprStateStore()
            async with store.client() as client:
                unsafe = UnsafeDaprStateLedgerStorage("statestore", client=client)
                signer = LocalSigner(Path(tmp) / "k.pem")
                pub = _CapturingPublisher()

                with self.assertRaises(UnsafeStorageError):
                    dapr_ledger.configure(
                        app_id="svc", storage=unsafe, signer=signer, publisher=pub
                    )

                dapr_ledger.configure_unsafe(
                    app_id="svc", storage=unsafe, signer=signer, publisher=pub
                )
                ledger = dapr_ledger.get_ledger("audit")

                with self.assertRaises(UnsafeStorageError):
                    await ledger.append("s1", {"k": 1}, actor="svc", notes="nope")

                e1 = await ledger.append_unsafe("s1", {"k": 1}, actor="svc", notes="ok")
                self.assertEqual(e1.version, 1)
                latest = await ledger.get_latest("s1")
                assert latest is not None
                self.assertEqual(latest.payload["k"], 1)

    async def test_dapr_state_checkpoint_storage_with_receiver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            pub = _CapturingPublisher()
            dapr_ledger.configure(
                app_id="config-ledger",
                storage=dapr_ledger.InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            ledger = dapr_ledger.get_ledger("app_config_ledger")
            await ledger.append("s1", {"rps": 100}, actor="alice", notes="v1")
            await ledger.append("s1", {"rps": 200}, actor="alice", notes="v2")

            store = FakeDaprStateStore()
            async with store.client() as client:
                cp_storage = DaprStateCheckpointStorage("statestore", client=client)
                receiver = CheckpointReceiver(
                    storage=cp_storage,
                    key_resolver=LocalPemKeyResolver(key_path=pub_path),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                )

                r1 = await receiver.handle_event({"data": pub.events[0].model_dump(mode="json")})
                r2 = await receiver.handle_event({"data": pub.events[1].model_dump(mode="json")})
                self.assertEqual(r1.action, "SUCCESS")
                self.assertEqual(r2.action, "SUCCESS")

                cp1 = await receiver.get_checkpoint("config-ledger", "app_config_ledger", "s1", 1)
                cp2 = await receiver.get_checkpoint("config-ledger", "app_config_ledger", "s1", 2)
                assert cp1 and cp2
                self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)

                # Direct overwrite attempt blocked
                with self.assertRaises(BlobAlreadyExistsError):
                    await cp_storage.put_checkpoint_if_absent(cp1)

                # Transient 503 -> RETRY
                store.fail_next_status = 503
                dup_or_retry = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
                self.assertEqual(dup_or_retry.action, "RETRY")

                # Tampered event -> DROP, incident persisted & stream halted
                bad = pub.events[0].model_dump(mode="json")
                bad["entry"]["notes"] = "tampered"
                res_bad = await receiver.handle_event(bad)
                self.assertEqual(res_bad.action, "DROP")

                incidents = await receiver.list_incidents()
                self.assertEqual(len(incidents), 1)
                metrics = await receiver.get_metrics()
                self.assertEqual(metrics.halted_streams, 1)


if __name__ == "__main__":
    unittest.main()
