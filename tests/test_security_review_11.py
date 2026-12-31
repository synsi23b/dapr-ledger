from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import httpx2

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.attestation import AttestationEvaluator
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.dapr_http import DaprHttpClient
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.reconcile_io import ReconcileGateConfig
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.watermark import (
    DaprStateWatermarkStore,
    InMemoryWatermarkStore,
    VerificationWatermark,
)
from dapr_ledger.worm import (
    CursorTipWormReader,
    DiscoveredStreams,
    WormStreamTip,
    _BoundedVersionProber,
)
from dapr_ledger.worm_publisher import _validate_direct_event_match
from dapr_ledger.worm_readers import AzureBlobWormReader


class TestFinding1CursorDiscoveryAndHaltTip(unittest.IsolatedAsyncioTestCase):
    async def test_discover_streams_refreshes_rewritten_cursor_against_worm(self) -> None:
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
                key_resolver=resolver,
            )
            for i in range(1, 4):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            for ev in pub.events:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            # Roll back producer to v1 and rewrite mutable cursor to match v1
            cp1 = await cp.get_checkpoint("app1", "orders", "s1", 1)
            assert cp1 is not None
            _, etag = await cp.get_cursor("app1", "orders", "s1")
            await cp.put_cursor(
                StreamCursor(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                    start_version=1,
                    last_version=1,
                    last_entry_hash=cp1.entry_hash,
                    last_checkpoint_hash=cp1.checkpoint_hash,
                    status="active",
                    updated_at=cp1.accepted_at,
                ),
                etag,
            )
            prod.docs["orders"] = [d for d in prod.docs["orders"] if d["version"] == 1]

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res.ok)
            self.assertEqual(res.ledgers[0].streams[0].status, "rollback_detected")

    async def test_discover_streams_detects_forked_db_hash_copied_into_cursor(self) -> None:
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
                key_resolver=resolver,
            )
            await ledger.append({"n": 1}, actor="u", notes="orig", stream_key="s1")
            await ledger.flush()
            self.assertEqual(
                (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
            )

            # Create a validly signed conflicting v1 and copy its hash into the mutable cursor
            fork_prod = InMemoryLedgerStorage()
            fork_pub = InMemoryEventPublisher()
            fork_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=fork_prod,
                signer=signer,
                publisher=fork_pub,
                key_resolver=resolver,
            )
            forked = await fork_ledger.append({"n": 999}, actor="u", notes="fork", stream_key="s1")
            _, etag = await cp.get_cursor("app1", "orders", "s1")
            cur, _ = await cp.get_cursor("app1", "orders", "s1")
            assert cur is not None
            await cp.put_cursor(
                cur.model_copy(update={"last_entry_hash": forked.entry_hash}),
                etag,
            )

            res = await Reconciler(
                app_id="app1",
                producer_storage=fork_prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"])
            self.assertFalse(res.ok)
            self.assertEqual(res.ledgers[0].streams[0].status, "fork_detected")

    async def test_acquire_cursor_tip_honors_resolve_tip_halt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )

            halt_inc = SecurityIncident(
                incident_id="inc-halt",
                detected_at="2026-12-28T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                version=1,
                halted=True,
                raw_event={},
            )
            halted_cur_with_inc = StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                status="halted",
                halted_reason="fork_detected:v1",
                halted_at="2026-12-28T00:00:00Z",
                updated_at="2026-12-28T00:00:00Z",
            )
            halted_cur_no_inc = halted_cur_with_inc.model_copy(
                update={"last_version": 0, "halted_reason": None}
            )

            class _TipHaltReader(CursorTipWormReader):
                def __init__(self, tip: WormStreamTip) -> None:
                    self._tip = tip

                async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
                    return DiscoveredStreams.from_keys(["s1"])

                async def get_checkpoint(
                    self, app_id: str, ledger_id: str, stream_key: str, version: int
                ):
                    return None

                async def get_cursor(self, app_id: str, ledger_id: str, stream_key: str):
                    return None, None

                async def get_halt(self, app_id: str, ledger_id: str, stream_key: str):
                    return None

                async def resolve_tip(
                    self,
                    app_id: str,
                    ledger_id: str,
                    stream_key: str,
                    *,
                    probe_versions=(),
                ) -> WormStreamTip:
                    return self._tip

            for tip, expected_reason in (
                (WormStreamTip(cursor=halted_cur_with_inc, halt=halt_inc), "fork_detected:v1"),
                (WormStreamTip(cursor=halted_cur_no_inc, halt=None), "stream_halted"),
            ):
                res = await Reconciler(
                    app_id="app1",
                    producer_storage=prod,
                    worm_reader=_TipHaltReader(tip),
                    key_resolver=resolver,
                    policy=policy,
                ).verify(["orders"])
                self.assertFalse(res.ok)
                st = res.ledgers[0].streams[0]
                self.assertEqual(st.status, "halted")
                self.assertEqual(st.reasons, [expected_reason])


class _SkewedHeadLedgerStorage(InMemoryLedgerStorage):
    """Test double whose get_latest returns a different doc than get_history."""

    def __init__(self, *, latest_version: int, history_versions: set[int]) -> None:
        super().__init__()
        self._latest_version = latest_version
        self._history_versions = history_versions

    async def get_latest(self, ledger_id: str, stream_key: str):
        for d in await super().get_history(ledger_id, stream_key):
            if d.version == self._latest_version:
                return d
        return await super().get_latest(ledger_id, stream_key)

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ):
        docs = await super().get_history(
            ledger_id, stream_key, min_version=min_version, max_version=max_version, limit=limit
        )
        return [d for d in docs if d.version in self._history_versions]


class TestFinding2VanishingProducerHead(unittest.IsolatedAsyncioTestCase):
    async def test_restore_fails_closed_on_vanishing_producer_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = _SkewedHeadLedgerStorage(latest_version=3, history_versions={1, 2})
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            wm_store = InMemoryWatermarkStore()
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
                key_resolver=resolver,
            )
            for i in range(1, 4):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            for ev in pub.events[:2]:
                self.assertEqual(
                    (await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
                watermark_store=wm_store,
            ).restore(["orders"])
            self.assertFalse(res.ok)
            st = res.ledgers[0].streams[0]
            self.assertEqual(st.status, "tampered")
            self.assertEqual(st.reasons, ["missing_version:v3"])
            self.assertIsNone(await wm_store.get_watermark("app1", "orders", "s1"))

    async def test_verify_preserves_newer_producer_head_from_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = _SkewedHeadLedgerStorage(latest_version=1, history_versions={1, 2})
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
                key_resolver=resolver,
            )
            for i in range(1, 3):
                await ledger.append({"n": i}, actor="u", notes=f"v{i}", stream_key="s1")
            await ledger.flush()
            self.assertEqual(
                (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
            )

            res = await Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=cp,
                key_resolver=resolver,
                policy=policy,
            ).verify(["orders"], full_verify=True, replay_ahead=False)
            self.assertTrue(res.ok)
            st = res.ledgers[0].streams[0]
            self.assertEqual(st.producer_head_version, 2)


class _StubDaprHttp:
    def __init__(self, initial: dict[str, object] | None = None) -> None:
        self.state: dict[str, object] = dict(initial or {})

    async def state_get(self, store_name: str, key: str):
        return self.state.get(key), "etag-1" if key in self.state else None

    async def state_update_cas(self, store_name: str, key: str, transform, *, max_retries: int = 5):
        updated = transform(self.state.get(key))
        if updated is not None:
            self.state[key] = updated

    async def state_bulk_get(self, store_name: str, keys: list[str]):
        return {k: self.state.get(k) for k in keys if k in self.state}

    async def close(self) -> None:
        return None


class TestFinding3WatermarkIndexIntegrity(unittest.IsolatedAsyncioTestCase):
    async def test_register_stream_fails_closed_on_corrupted_index(self) -> None:
        wm = VerificationWatermark(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            verified_version=1,
            verified_entry_hash="a" * 64,
            verified_at="2026-12-28T00:00:00Z",
        )
        for bad_index in ("corrupted", [123], ["bad/key"]):
            http = _StubDaprHttp()
            store = DaprStateWatermarkStore("statestore", http=http)  # type: ignore[arg-type]
            idx_key = store._streams_key("app1", "orders")
            http.state[idx_key] = bad_index
            with self.assertRaises(LedgerTamperedError):
                await store.put_watermark(wm)
            self.assertEqual(http.state[idx_key], bad_index)

    async def test_get_watermark_catches_recursion_error(self) -> None:
        wm_store = DaprStateWatermarkStore("statestore", http=_StubDaprHttp())  # type: ignore[arg-type]
        wm_key = wm_store._wm_key("app1", "orders", "s1")
        wm_store._http.state[wm_key] = "[" * 2000 + "]" * 2000  # type: ignore[attr-defined]
        with self.assertRaises(LedgerTamperedError):
            await wm_store.get_watermark("app1", "orders", "s1")
        with (
            mock.patch.object(
                VerificationWatermark,
                "model_validate_json",
                side_effect=RecursionError("depth"),
            ),
            self.assertRaises(LedgerTamperedError),
        ):
            await wm_store.get_watermark("app1", "orders", "s1")


class TestFinding4ReceiverClientValidation(unittest.IsolatedAsyncioTestCase):
    async def test_sibling_methods_wrap_malformed_responses_in_storage_unavailable(self) -> None:
        def _handler(request: httpx2.Request) -> httpx2.Response:
            path = request.url.path
            if path == "/metrics":
                return httpx2.Response(200, json={"bad": True})
            if path == "/incidents":
                return httpx2.Response(200, json={"not": "a-list"})
            if path == "/checkpoints":
                return httpx2.Response(200, json={"items": "bad"})
            if path == "/checkpoints/app1/orders/s1":
                return httpx2.Response(200, json={"bad": True})
            if path == "/checkpoints/app1/orders/s1/1":
                return httpx2.Response(200, json={"bad": True})
            return httpx2.Response(404)

        async with CheckpointReceiverClient(
            "http://rx.local", transport=httpx2.MockTransport(_handler)
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_metrics()
            with self.assertRaises(StorageUnavailableError):
                await client.list_incidents()
            with self.assertRaises(StorageUnavailableError):
                await client.list_cursors()
            with self.assertRaises(StorageUnavailableError):
                await client.get_cursor("app1", "orders", "s1")
            with self.assertRaises(StorageUnavailableError):
                await client.get_checkpoint("app1", "orders", "s1", 1)

    async def test_get_halt_wraps_malformed_incident_item(self) -> None:
        def _handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json={
                    "items": [{"bad": "incident"}],
                    "total": 1,
                    "limit": 1000,
                    "offset": 0,
                    "has_more": False,
                },
            )

        async with CheckpointReceiverClient(
            "http://rx.local", transport=httpx2.MockTransport(_handler)
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.get_halt("app1", "orders", "s1")

    async def test_get_json_wraps_recursion_error(self) -> None:
        def _handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, content=b"{}", headers={"content-type": "application/json"})

        async with CheckpointReceiverClient(
            "http://rx.local", transport=httpx2.MockTransport(_handler)
        ) as client:
            with (
                mock.patch.object(httpx2.Response, "json", side_effect=RecursionError("depth")),
                self.assertRaises(StorageUnavailableError),
            ):
                await client.get_metrics()

    async def test_list_stream_cursors_rejects_mismatched_identity(self) -> None:
        bad_cursor = {
            "app_id": "other-app",
            "ledger_id": "orders",
            "stream_key": "s1",
            "start_version": 1,
            "last_version": 1,
            "last_entry_hash": "a" * 64,
            "last_checkpoint_hash": "b" * 64,
            "status": "active",
            "updated_at": "2026-12-28T00:00:00Z",
        }

        def _handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json={
                    "items": [bad_cursor],
                    "total": 1,
                    "limit": 1000,
                    "offset": 0,
                    "has_more": False,
                },
            )

        async with CheckpointReceiverClient(
            "http://rx.local", transport=httpx2.MockTransport(_handler)
        ) as client:
            with self.assertRaises(StorageUnavailableError):
                await client.list_stream_cursors("app1", "orders")


class TestFinding5ProberValidationAndRecursionGuards(unittest.IsolatedAsyncioTestCase):
    async def test_probe_many_validates_records_under_concurrency(self) -> None:
        validated: list[int] = []

        async def _fetch(ver: int):
            return type("_Rec", (), {"entry": type("_E", (), {"version": ver})()})()

        def _validate(ver: int, rec: object) -> None:
            validated.append(ver)
            if ver == 2:
                raise StorageUnavailableError("bad record identity")

        prober = _BoundedVersionProber(
            _fetch,
            max_probes=10,
            concurrency=4,
            validate_record=_validate,
        )
        with self.assertRaises(StorageUnavailableError):
            await prober.probe_many([1, 2, 3])
        self.assertIn(2, validated)

    def test_validate_direct_event_match_catches_recursion_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            import asyncio

            asyncio.run(ledger.append({"n": 1}, actor="u", notes="v1", stream_key="s1"))
            asyncio.run(ledger.flush())
            ev = pub.events[0]
            with (
                mock.patch.object(json, "loads", side_effect=RecursionError("depth")),
                self.assertRaises(LedgerTamperedError),
            ):
                _validate_direct_event_match("{}", ev)

    async def test_dapr_http_state_get_and_bulk_get_catch_recursion_error(self) -> None:
        def _handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.path.endswith("/bulk"):
                return httpx2.Response(
                    200,
                    content=b'[{"key":"k1","data":"{}"}]',
                    headers={"content-type": "application/json"},
                )
            return httpx2.Response(200, content=b"{}", headers={"content-type": "application/json"})

        http = DaprHttpClient(
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=httpx2.MockTransport(_handler),
        )
        try:
            with (
                mock.patch.object(httpx2.Response, "json", side_effect=RecursionError("depth")),
                self.assertRaises(StorageUnavailableError),
            ):
                await http.state_get("statestore", "k1")
            with (
                mock.patch.object(httpx2.Response, "json", side_effect=RecursionError("depth")),
                self.assertRaises(StorageUnavailableError),
            ):
                await http.state_bulk_get("statestore", ["k1"])
        finally:
            await http.close()

        def _bytes_handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=[{"key": "k1", "data": "{}"}])

        http2 = DaprHttpClient(
            dapr_http_url="http://dapr.local",
            api_token=None,
            transport=httpx2.MockTransport(_bytes_handler),
        )
        try:
            with (
                mock.patch.object(
                    httpx2.Response,
                    "json",
                    return_value=[{"key": "k1", "data": b"{}"}],
                ),
                mock.patch.object(json, "loads", side_effect=RecursionError("depth")),
                self.assertRaises(StorageUnavailableError),
            ):
                await http2.state_bulk_get("statestore", ["k1"])
        finally:
            await http2.close()


class TestFinding6PolicySetterWalkBlobsAndGateConfig(unittest.IsolatedAsyncioTestCase):
    def test_allowlist_policy_config_setter_enforces_strict_and_forbid_unsigned(self) -> None:
        base = AllowlistConfig(apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["k1"])})
        policy = AllowlistPolicy(base, strict=True, forbid_unsigned=True)
        with self.assertRaises(ValueError):
            policy.config = AllowlistConfig(allow_all_local=True, apps={})
        with self.assertRaises(ValueError):
            policy.config = AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], allow_unsigned=True)}
            )
        self.assertEqual(policy.config, base)

    async def test_azure_discover_streams_walk_blobs_skips_leaf_blobs(self) -> None:
        class _Prefix:
            def __init__(self, name: str) -> None:
                self.name = name

        class _Container:
            async def walk_blobs(self, *, name_starts_with: str, delimiter: str):
                yield _Prefix(f"{name_starts_with}s1/")
                yield _Prefix(f"{name_starts_with}stray-file.json")

            async def list_blobs(self, *, name_starts_with: str):
                if False:
                    yield

        class _Svc:
            def get_container_client(self, name: str):
                return _Container()

        reader = AzureBlobWormReader(blob_service_client=_Svc())
        discovered = await reader.discover_streams("app1", "orders")
        self.assertEqual(discovered.stream_keys, ("s1",))

    def test_reconcile_gate_config_blank_env_and_flags(self) -> None:
        env = {
            "DAPR_APP_ID": "app1",
            "LEDGER_IDS": "orders",
            "WORM_SOURCE": "",
            "RECONCILE_PUBLISHER_BACKEND": "",
            "RECEIVER_URL": "http://rx.local",
            "KEY_RESOLVER_BACKEND": "none",
        }
        cfg = ReconcileGateConfig.from_env_and_args([], environ=env)
        self.assertEqual(type(cfg.worm).__name__, "ReceiverWormSpec")
        self.assertEqual(type(cfg.publisher).__name__, "PubSubPublisherSpec")

        with self.assertRaises(ValueError):
            ReconcileGateConfig.from_env_and_args(
                ["--key-vault-allowed-hosts", "   "],
                environ={
                    **env,
                    "KEY_RESOLVER_BACKEND": "azure",
                    "KEY_VAULT_ALLOWED_HOSTS": "vault.azure.net",
                },
            )
        with self.assertRaises(ValueError):
            ReconcileGateConfig.from_env_and_args(["--allowed-key-id", "   "], environ=env)

        cfg_explicit = ReconcileGateConfig.from_env_and_args(
            [
                "--key-vault-allowed-hosts",
                "vault.azure.net",
                "--allowed-key-id",
                " kid-1 ",
            ],
            environ={
                **env,
                "KEY_RESOLVER_BACKEND": "azure",
                "KEY_VAULT_URL": "https://myvault.vault.azure.net",
            },
        )
        self.assertEqual(cfg_explicit.allowed_key_ids, ("kid-1",))


class TestFinding7NumericValidation(unittest.IsolatedAsyncioTestCase):
    def test_incident_tracker_rejects_non_finite_and_bool_gap_timeout(self) -> None:
        cp = InMemoryCheckpointStorage()
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, 0, -1.0):
            with self.assertRaises(ValueError):
                IncidentTracker(cp, gap_timeout_seconds=bad)  # type: ignore[arg-type]

    def test_attestation_evaluator_rejects_non_finite_and_bool_clock_skew(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf"), True, False, -1.0, "10"):
            with self.assertRaises(ValueError):
                AttestationEvaluator(
                    storage=None,  # type: ignore[arg-type]
                    policy=None,  # type: ignore[arg-type]
                    policy_seal=None,  # type: ignore[arg-type]
                    incidents=None,  # type: ignore[arg-type]
                    worm=None,  # type: ignore[arg-type]
                    stream_locks=None,  # type: ignore[arg-type]
                    clock_skew_seconds=bad,  # type: ignore[arg-type]
                )

    async def test_ledger_and_stream_verifier_reject_bool_pagination_and_chunk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=InMemoryEventPublisher(),
                key_resolver=resolver,
            )
            with self.assertRaises(ValueError):
                await ledger.publish_head_attestation(max_streams_per_event=True)
            with self.assertRaises(ValueError):
                async for _ in ledger.iter_history("s1", min_version=True):
                    pass
            with self.assertRaises(ValueError):
                async for _ in ledger.iter_history("s1", page_size=True):
                    pass
            with self.assertRaises(ValueError):
                async for _ in ledger.iter_history_unverified("s1", min_version=True):
                    pass
            with self.assertRaises(ValueError):
                async for _ in ledger.iter_history_unverified("s1", page_size=True):
                    pass
            with self.assertRaises(ValueError):
                async for _ in ledger._verifier.iter_history("s1", min_version=True):
                    pass
            with self.assertRaises(ValueError):
                async for _ in ledger._verifier.iter_history("s1", page_size=True):
                    pass
