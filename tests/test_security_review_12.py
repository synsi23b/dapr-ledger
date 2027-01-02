from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from pydantic import BaseModel

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure_blob import AzureBlobCheckpointStorage
from dapr_ledger.checkpoint import CheckpointReceiver
from dapr_ledger.dapr_state import DaprStateCheckpointStorage, DaprStateLedgerStorage
from dapr_ledger.errors import (
    LedgerRollbackError,
    PreconditionFailedError,
    PrivacyError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import FileCheckpointStorage
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    NoopKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
    _dec_tok,
    _enc_json,
    _normalize_encrypt_fields,
    _split_token,
)
from dapr_ledger.privacy_stores import (
    DaprStateSubjectStore,
    PostgresSubjectStore,
    _dec_dapr,
    _delete_op,
)
from dapr_ledger.reconcile import Reconciler
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner
from dapr_ledger.testing import (
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm import CheckpointStorageWormReader
from dapr_ledger.worm_state import WormStreamCoordinator


class _FakeAsyncBlobIter:
    def __init__(self, items: list[Any], error: Exception | None = None) -> None:
        self._items = items
        self._error = error

    def __aiter__(self) -> _FakeAsyncBlobIter:
        self._idx = 0
        return self

    async def __anext__(self) -> Any:
        if self._error is not None:
            raise self._error
        if self._idx >= len(self._items):
            raise StopAsyncIteration
        item = self._items[self._idx]
        self._idx += 1
        return item


class _FakeContainerClient:
    def __init__(self, names: list[str], error: Exception | None = None) -> None:
        self._names = names
        self._error = error

    def list_blobs(self, *, name_starts_with: str = "") -> _FakeAsyncBlobIter:
        matched = [n for n in self._names if n.startswith(name_starts_with)]
        return _FakeAsyncBlobIter(matched, error=self._error)


class _FakeBlobServiceClient:
    def __init__(self, names: list[str], error: Exception | None = None) -> None:
        self._container = _FakeContainerClient(names, error=error)

    def get_container_client(self, _name: str) -> _FakeContainerClient:
        return self._container


class TestFinding1AuthoritativeLedgerEmptyCheck(unittest.IsolatedAsyncioTestCase):
    async def _seed_checkpoint(self, cp: Any, tmp: str) -> None:
        signer = LocalSigner(Path(tmp) / "k.pem")
        resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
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
        await ledger.append({"stream_key": "s1", "n": 1}, actor="tester", notes="seed")
        await ledger.flush()
        await rx.handle_event(pub.events[-1].model_dump(mode="json"))

    async def test_is_ledger_empty_checks_worm_checkpoints_when_cursors_wiped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp = InMemoryCheckpointStorage()
            await self._seed_checkpoint(cp, tmp)
            # Wipe all mutable cursors while leaving WORM checkpoints intact.
            cp.cursors.clear()
            coord = WormStreamCoordinator(cp)
            self.assertTrue(await cp.has_ledger_checkpoints("app1", "orders"))
            self.assertFalse(await cp.has_ledger_checkpoints("app1", "other"))
            self.assertFalse(await coord.is_ledger_empty("app1", "orders"))
            self.assertTrue(await coord.is_ledger_empty("app1", "other"))

    async def test_file_checkpoint_storage_has_ledger_checkpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp = FileCheckpointStorage(Path(tmp) / "store")
            self.assertFalse(await cp.has_ledger_checkpoints("app1", "orders"))
            await self._seed_checkpoint(cp, tmp)
            self.assertTrue(await cp.has_ledger_checkpoints("app1", "orders"))
            self.assertFalse(await cp.has_ledger_checkpoints("app1", "other"))

    async def test_azure_blob_has_ledger_checkpoints(self) -> None:
        svc = _FakeBlobServiceClient(["app1/orders/s1/0000000001.json"])
        cp = AzureBlobCheckpointStorage(blob_service_client=svc)
        self.assertTrue(await cp.has_ledger_checkpoints("app1", "orders"))
        self.assertFalse(await cp.has_ledger_checkpoints("app1", "other"))

        err_svc = _FakeBlobServiceClient([], error=RuntimeError("boom"))
        err_cp = AzureBlobCheckpointStorage(blob_service_client=err_svc)
        with self.assertRaises(StorageUnavailableError):
            await err_cp.has_ledger_checkpoints("app1", "orders")

    async def test_base_checkpoint_storage_default_returns_false(self) -> None:
        cp = DaprStateCheckpointStorage(store_name="statestore", http=object())  # type: ignore[arg-type]
        self.assertFalse(await cp.has_ledger_checkpoints("app1", "orders"))

    async def test_is_ledger_empty_fallback_when_has_ledger_checkpoints_false(self) -> None:
        class _NoPrefixScanMemory(InMemoryCheckpointStorage):
            async def has_ledger_checkpoints(self, app_id: str, ledger_id: str) -> bool:
                return False

        with tempfile.TemporaryDirectory() as tmp:
            cp = _NoPrefixScanMemory()
            await self._seed_checkpoint(cp, tmp)
            coord = WormStreamCoordinator(cp)
            self.assertFalse(await coord.is_ledger_empty("app1", "orders"))


class TestFinding2ReferenceConfigValidation(unittest.TestCase):
    def setUp(self) -> None:
        if importlib.util.find_spec("jwt") is None:
            self.skipTest("pyjwt not installed")

    def test_direct_construction_normalizes_and_validates(self) -> None:
        from dapr_ledger.reference.config import ReferenceConfig, insecure_settings

        cfg = ReferenceConfig(
            storage_backend=" MEMORY ",
            key_resolver_backend=" NONE ",
            log_format=" JSON ",
        )
        self.assertEqual(cfg.storage_backend, "memory")
        self.assertEqual(cfg.key_resolver_backend, "none")
        self.assertEqual(cfg.log_format, "json")

        problems = insecure_settings(
            storage=None,
            storage_backend=" MEMORY ",
            auth_mode=" NONE ",
            key_resolver_backend=" NONE ",
        )
        self.assertTrue(any("in-memory" in p for p in problems))
        self.assertTrue(any("AUTH_MODE" in p for p in problems))
        self.assertTrue(any("unsigned mode" in p for p in problems))

        azure_probs = insecure_settings(
            storage=None,
            storage_backend="AZURE",
            auth_mode="ENTRA",
            key_resolver_backend="AZURE",
        )
        self.assertTrue(any("KEY_VAULT_ALLOWED_HOSTS" in p for p in azure_probs))

    def test_rejects_invalid_backends_and_numeric_fields(self) -> None:
        from dapr_ledger.reference.config import ReferenceConfig

        with self.assertRaises(ValueError):
            ReferenceConfig(storage_backend="bogus")
        with self.assertRaises(ValueError):
            ReferenceConfig(key_resolver_backend="bogus")
        with self.assertRaises(ValueError):
            ReferenceConfig(log_format="xml")
        with self.assertRaises(ValueError):
            ReferenceConfig(startup_retry_attempts=True)
        with self.assertRaises(ValueError):
            ReferenceConfig(startup_retry_delay_seconds=float("nan"))
        with self.assertRaises(ValueError):
            ReferenceConfig(startup_retry_delay_seconds=-1.0)
        with self.assertRaises(ValueError):
            ReferenceConfig(startup_retry_delay_seconds=True)
        with self.assertRaises(ValueError):
            ReferenceConfig(port=True)
        with self.assertRaises(ValueError):
            ReferenceConfig(port=0)
        with self.assertRaises(ValueError):
            ReferenceConfig(attestation_clock_skew_seconds=float("inf"))
        with self.assertRaises(ValueError):
            ReferenceConfig(gap_timeout_seconds=float("nan"))
        with self.assertRaises(ValueError):
            ReferenceConfig(max_gap_states=False)
        cfg = ReferenceConfig(storage_backend="memory")
        object.__setattr__(cfg, "storage_backend", "bogus")
        with self.assertRaises(ValueError):
            cfg.build_storage()

    def test_from_env_isolates_dapr_http_url_from_os_environ(self) -> None:
        from dapr_ledger.reference.config import ReferenceConfig

        with mock.patch.dict(
            "os.environ",
            {"DAPR_HTTP_URL": "http://leaked.example:9999", "DAPR_HTTP_PORT": "9999"},
            clear=False,
        ):
            cfg = ReferenceConfig.from_env({"DAPR_STATESTORE_NAME": "statestore"})
        self.assertEqual(cfg.storage_backend, "dapr")
        self.assertEqual(cfg.dapr_http_url, "http://localhost:3500")


class _OrderPayload(BaseModel):
    stream_key: str
    amount: int


class TestFinding3LedgerVerifyAllDecrypt(unittest.IsolatedAsyncioTestCase):
    async def test_verify_all_decrypt_validates_all_and_defers_hwm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            store = InMemoryLedgerStorage()
            subjects = InMemorySubjectStore()
            pm = PrivacyManager(subjects, key_wrapper=NoopKeyWrapper())
            privacy = PrivacyPolicy(
                pseudonymize_stream_key=True,
                encrypt_fields=("amount",),
            )
            pub = InMemoryEventPublisher()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
                schema=_OrderPayload,
                privacy=pm,
                privacy_policy=privacy,
            )
            raw_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=store,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
                privacy=pm,
                privacy_policy=privacy,
            )
            await raw_ledger.append(
                {"stream_key": "bad", "amount": "not-an-int"},
                actor="u",
                notes="v1",
            )
            await raw_ledger.append(
                {"stream_key": "bad", "amount": "still-bad"},
                actor="u",
                notes="v2",
            )
            await raw_ledger.append(
                {"stream_key": "shred", "amount": 42},
                actor="u",
                notes="ok",
            )
            await pm.erase("shred")

            history_calls: dict[str, int] = {}
            orig_get_history = store.get_history

            async def _counting_history(ledger_id: str, stream_key: str, **kw: Any) -> list[Any]:
                history_calls[stream_key] = history_calls.get(stream_key, 0) + 1
                return await orig_get_history(ledger_id, stream_key, **kw)

            store.get_history = _counting_history  # type: ignore[method-assign]
            summaries = await ledger.verify_all(decrypt=True)
            by_key = {s.stream_key: s for s in summaries}

            self.assertEqual(sum(history_calls.values()), 2)
            tampered_keys = [k for k, s in by_key.items() if s.status == "tampered"]
            valid_keys = [k for k, s in by_key.items() if s.status == "valid"]
            self.assertEqual(len(tampered_keys), 1)
            self.assertEqual(len(valid_keys), 1)
            bad_s = by_key[tampered_keys[0]]
            ok_s = by_key[valid_keys[0]]
            self.assertIn("v1:schema_violation", bad_s.tamper_reasons)
            self.assertIn("v2:schema_violation", bad_s.tamper_reasons)
            self.assertNotIn(bad_s.stream_key, ledger._verifier._verified_heads)
            self.assertIn(ok_s.stream_key, ledger._verifier._verified_heads)

            # Exercise invalid_entry_envelope branch in Ledger.verify_all(decrypt=True).
            with mock.patch.object(ledger, "_decode", side_effect=ValueError("bad envelope")):
                env_summaries = await ledger.verify_all(decrypt=True)
            env_by_key = {s.stream_key: s for s in env_summaries}
            self.assertEqual(env_by_key[ok_s.stream_key].status, "tampered")
            self.assertIn("v1:invalid_entry_envelope", env_by_key[ok_s.stream_key].tamper_reasons)

            # Wiped previously-verified stream produces empty docs row in verify_all(decrypt=True).
            store.docs["orders"] = [
                d for d in store.docs["orders"] if d.get("stream_key") != ok_s.stream_key
            ]
            wiped = await ledger.verify_all(decrypt=True)
            wiped_by_key = {s.stream_key: s for s in wiped}
            self.assertEqual(wiped_by_key[ok_s.stream_key].status, "tampered")


class _CasStateHttp:
    def __init__(self) -> None:
        self.items: dict[str, tuple[Any, str]] = {}
        self.tx_calls: list[list[dict[str, Any]]] = []
        self.before_tx: Any = None
        self.seq = 0

    def _next_etag(self) -> str:
        self.seq += 1
        return f"e{self.seq}"

    async def state_get(self, _store: str, key: str, **_kw: Any) -> tuple[Any, str | None]:
        return self.items.get(key, (None, None))

    async def state_update_cas(self, _store: str, key: str, mutate: Any, **_kw: Any) -> bool:
        raw, _ = self.items.get(key, (None, None))
        updated = mutate(raw)
        if updated is None:
            return False
        self.items[key] = (updated, self._next_etag())
        return True

    async def state_transaction(self, _store: str, ops: list[dict[str, Any]], **_kw: Any) -> None:
        self.tx_calls.append(ops)
        if self.before_tx is not None:
            hook = self.before_tx
            self.before_tx = None
            hook(self)
        for op in ops:
            req = op["request"]
            key = req["key"]
            if "etag" in req:
                cur = self.items.get(key)
                if cur is None or cur[1] != req["etag"]:
                    raise PreconditionFailedError(f"etag mismatch for {key}")
        for op in ops:
            key = op["request"]["key"]
            if op["operation"] == "delete":
                self.items.pop(key, None)
            else:
                self.items[key] = (op["request"]["value"], self._next_etag())


class TestFinding4DaprStateSubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_delete_op_sets_first_write_strong_options_with_etag(self) -> None:
        self.assertEqual(_delete_op("k"), {"operation": "delete", "request": {"key": "k"}})
        self.assertEqual(
            _delete_op("k", "e1"),
            {
                "operation": "delete",
                "request": {
                    "key": "k",
                    "etag": "e1",
                    "options": {"concurrency": "first-write", "consistency": "strong"},
                },
            },
        )

    async def test_delete_by_subject_id_retries_on_concurrent_rename(self) -> None:
        http = _CasStateHttp()
        store = DaprStateSubjectStore(store_name="statestore", http=http)  # type: ignore[arg-type]
        ext1_k = store._ext_key("alice")
        ext2_k = store._ext_key("alice-new")
        id_k = store._id_key("sid-1")
        http.items[ext1_k] = ({"subject_id": "sid-1"}, "e1")
        http.items[id_k] = (
            {"external_id": "alice", "wrapped_dek": "YWJj", "stream_epochs": {}},
            "e1",
        )

        def _race_rename(h: _CasStateHttp) -> None:
            h.items.pop(ext1_k)
            h.items[ext2_k] = ({"subject_id": "sid-1"}, "e2")
            h.items[id_k] = (
                {"external_id": "alice-new", "wrapped_dek": "YWJj", "stream_epochs": {}},
                "e2",
            )

        http.before_tx = _race_rename
        self.assertTrue(await store.delete_by_subject_id("sid-1"))
        self.assertEqual(http.items, {})
        self.assertEqual(len(http.tx_calls), 2)
        self.assertFalse(await store.delete_by_subject_id("sid-1"))

    async def test_delete_by_external_id_retries_on_recreate_and_exhausts_retries(self) -> None:
        http = _CasStateHttp()
        store = DaprStateSubjectStore(store_name="statestore", http=http)  # type: ignore[arg-type]
        ext_k = store._ext_key("bob")
        id1_k = store._id_key("sid-1")
        id2_k = store._id_key("sid-2")
        http.items[ext_k] = ({"subject_id": "sid-1"}, "e1")
        http.items[id1_k] = (
            {"external_id": "bob", "wrapped_dek": "YWJj", "stream_epochs": {}},
            "e1",
        )

        def _race_recreate(h: _CasStateHttp) -> None:
            h.items.pop(id1_k)
            h.items[ext_k] = ({"subject_id": "sid-2"}, "e2")
            h.items[id2_k] = (
                {"external_id": "bob", "wrapped_dek": "ZGVm", "stream_epochs": {}},
                "e2",
            )

        http.before_tx = _race_recreate
        self.assertEqual(await store.delete_by_external_id("bob"), "sid-2")
        self.assertEqual(http.items, {})
        self.assertIsNone(await store.delete_by_external_id("bob"))

        # Exhausted retries raise StorageUnavailableError on both delete methods.
        http.items[ext_k] = ({"subject_id": "sid-3"}, "e1")
        http.items[id1_k] = (
            {"external_id": "bob", "wrapped_dek": "YWJj", "stream_epochs": {}},
            "e1",
        )
        with mock.patch.object(
            http, "state_transaction", side_effect=PreconditionFailedError("conflict")
        ):
            with self.assertRaises(StorageUnavailableError):
                await store.delete_by_external_id("bob")
            http.items[id1_k] = (
                {"external_id": "bob", "wrapped_dek": "YWJj", "stream_epochs": {}},
                "e1",
            )
            with self.assertRaises(StorageUnavailableError):
                await store.delete_by_subject_id("sid-1")

    async def test_corrupted_dapr_records_raise_privacy_error_and_pg_bool_rejected(self) -> None:
        for bad in (
            {"external_id": 123, "wrapped_dek": "YWJj"},
            {"external_id": "a", "wrapped_dek": 123},
            {"external_id": "a", "wrapped_dek": "YWJj", "stream_epochs": "bad"},
            {"external_id": "a", "wrapped_dek": "!!!not-base64!!!"},
            {},
        ):
            with self.assertRaises(PrivacyError):
                _dec_dapr("sid-1", bad)

        http = _CasStateHttp()
        store = DaprStateSubjectStore(store_name="statestore", http=http)  # type: ignore[arg-type]
        ext_k = store._ext_key("bad")
        id_k = store._id_key("sid-bad")
        http.items[ext_k] = ({"subject_id": 999}, "e1")
        http.items[id_k] = ({"external_id": 999}, "e1")
        with self.assertRaises(PrivacyError):
            await store.get_by_external_id("bad")
        with self.assertRaises(PrivacyError):
            await store.delete_by_external_id("bad")
        with self.assertRaises(PrivacyError):
            await store.delete_by_subject_id("sid-bad")

        with self.assertRaises(ValueError):
            PostgresSubjectStore(conninfo="postgresql://localhost/db", min_size=True)
        with self.assertRaises(ValueError):
            PostgresSubjectStore(conninfo="postgresql://localhost/db", max_size=False)


class TestFinding5ReconcilerAndRequireEmptyReset(unittest.IsolatedAsyncioTestCase):
    async def test_inspect_detects_vanishing_and_corrupted_producer_head(self) -> None:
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
            await ledger.append({"stream_key": "s1", "n": 1}, actor="u", notes="v1")
            await ledger.flush()
            await rx.handle_event(pub.events[-1].model_dump(mode="json"))

            rec = Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=CheckpointStorageWormReader(cp),
                key_resolver=resolver,
            )
            # Vanishing head: get_latest returns v2, get_history returns only v1.
            orig_latest = prod.get_latest

            async def _vanishing_latest(ledger_id: str, stream_key: str) -> Any:
                d = await orig_latest(ledger_id, stream_key)
                raw = d.model_dump(mode="json") if hasattr(d, "model_dump") else dict(d)
                return {**raw, "version": 2}

            with mock.patch.object(prod, "get_latest", side_effect=_vanishing_latest):
                insp = await rec.inspect("orders", "s1")
            self.assertEqual(insp.report.status, "tampered")
            self.assertIn("missing_version:v2", insp.report.problems)

            # Corrupted producer head: get_latest returns non-dict/bad version.
            with mock.patch.object(prod, "get_latest", return_value={"version": "bad"}):
                insp_bad = await rec.inspect("orders", "s1")
            self.assertEqual(insp_bad.report.status, "tampered")
            self.assertIn("corrupted_head", insp_bad.report.problems)

    async def test_verify_producer_slice_keeps_unversioned_docs_on_reset_at_next(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            prod = InMemoryLedgerStorage()
            pub = InMemoryEventPublisher()
            cp = InMemoryCheckpointStorage()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod,
                signer=signer,
                publisher=pub,
                key_resolver=resolver,
            )
            await ledger.append({"stream_key": "s1", "n": 1}, actor="u", notes="v1")
            await ledger.append({"stream_key": "s1", "n": 2}, actor="u", notes="v2")
            # Mark v2 as a chain reset and inject a corrupted unversioned doc.
            prod.docs["orders"][-1]["chain_reset"] = True
            prod.docs["orders"].append({"stream_key": "s1", "corrupted": True})

            rec = Reconciler(
                app_id="app1",
                producer_storage=prod,
                worm_reader=CheckpointStorageWormReader(cp),
                key_resolver=resolver,
            )
            _, _, _, unversioned, _, _ = await rec._verify_producer_slice(
                "orders",
                "s1",
                worm_reader=CheckpointStorageWormReader(cp),
                worm_ver=1,
                can_reset_ahead=True,
                allow_reset_at_next=True,
            )
            self.assertTrue(unversioned)

    async def test_commit_append_require_empty_never_turns_rollback_into_reset(self) -> None:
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
            await ledger.append({"stream_key": "s1", "n": 1}, actor="u", notes="v1")
            prod.docs["orders"].clear()

            async def _noop_write(version: int, prev_hash: str | None, _tok: Any) -> Any:
                raise AssertionError("write must not be called")

            with self.assertRaises(LedgerRollbackError):
                await ledger._verifier.commit_append(
                    "s1", _noop_write, can_reset=True, require_empty=True
                )


class TestFinding6DaprStateListUnpublished(unittest.IsolatedAsyncioTestCase):
    async def test_binary_search_finds_entries_below_tail_window_and_continues_empty_wave(
        self,
    ) -> None:
        class _FakeHttp:
            def __init__(self) -> None:
                self.data: dict[str, Any] = {}

            async def state_get(self, _s: str, k: str, **_kw: Any) -> tuple[Any, str]:
                return self.data.get(k), "e1"

            async def state_bulk_get(self, _s: str, keys: list[str], **_kw: Any) -> dict[str, Any]:
                return {k: self.data[k] for k in keys if k in self.data}

        http = _FakeHttp()
        store = DaprStateLedgerStorage(store_name="statestore", http=http)  # type: ignore[arg-type]
        # Contiguous chain-reset stream v500..v1200 (starts below head - 499 = 701).
        http.data["dapr-ledger:streams:orders"] = ["a_extra", "s_reset", "z_ok"]
        http.data[store.head_key("orders", "a_extra")] = {"version": 2}
        http.data[store.pub_cursor_key("orders", "a_extra")] = {
            "published_through": 0,
            "extra": [1, 2],
        }
        http.data[store.head_key("orders", "s_reset")] = {"version": 1200}
        for v in range(500, 1201):
            http.data[store.entry_key("orders", "s_reset", v)] = {
                "stream_key": "s_reset",
                "version": v,
                "entry_hash": f"h{v}",
            }
        http.data[store.head_key("orders", "z_ok")] = {"version": 1}
        http.data[store.entry_key("orders", "z_ok", 1)] = {
            "stream_key": "z_ok",
            "version": 1,
            "entry_hash": "hz1",
        }

        def _sv(e: Any) -> tuple[str, int]:
            return (
                (e["stream_key"], e["version"])
                if isinstance(e, dict)
                else (e.stream_key, e.version)
            )

        # limit=1 hits 'a_extra' (all in extra -> empty wave) and must continue instead of [].
        one = await store.list_unpublished("orders", limit=1)
        self.assertEqual([_sv(x) for x in one], [("z_ok", 1)])

        # Direct scan of 's_reset' must find v500 (below head - 499 = 701).
        reset_one = await store.list_unpublished("orders", stream_keys=["s_reset"], limit=1)
        self.assertEqual([_sv(x) for x in reset_one], [("s_reset", 500)])

        all_items = await store.list_unpublished("orders", limit=None)
        self.assertEqual(_sv(all_items[0]), ("s_reset", 500))
        self.assertEqual(len(all_items), 702)
        self.assertEqual(_sv(all_items[-1]), ("z_ok", 1))

    async def test_sparse_stream_preserves_entries_below_midpoint_and_skips_extra(self) -> None:
        class _FakeHttp:
            def __init__(self) -> None:
                self.data: dict[str, Any] = {}

            async def state_get(self, _s: str, k: str, **_kw: Any) -> tuple[Any, str]:
                return self.data.get(k), "e1"

            async def state_bulk_get(self, _s: str, keys: list[str], **_kw: Any) -> dict[str, Any]:
                return {k: self.data[k] for k in keys if k in self.data}

        http = _FakeHttp()
        store = DaprStateLedgerStorage(store_name="statestore", http=http)  # type: ignore[arg-type]
        http.data["dapr-ledger:streams:orders"] = ["sparse"]
        http.data[store.head_key("orders", "sparse")] = {"version": 1000}
        for v in (600, 1000):
            http.data[store.entry_key("orders", "sparse", v)] = {
                "stream_key": "sparse",
                "version": v,
                "entry_hash": f"h{v}",
            }

        def _ver(e: Any) -> int:
            return int(e["version"] if isinstance(e, dict) else e.version)

        items = await store.list_unpublished("orders", stream_keys=["sparse"])
        self.assertEqual([_ver(x) for x in items], [600, 1000])

        http.data[store.pub_cursor_key("orders", "sparse")] = {
            "published_through": 0,
            "extra": [1000],
        }
        items_after_extra = await store.list_unpublished("orders", stream_keys=["sparse"])
        self.assertEqual([_ver(x) for x in items_after_extra], [600])


class TestFinding7DockerignoreWriterAndTerraform(unittest.TestCase):
    def test_dockerignore_excludes_terraform_and_cli_state(self) -> None:
        root = Path(__file__).resolve().parents[1]
        lines = {
            ln.strip() for ln in (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
        }
        for pat in (
            "**/.terraform",
            "**/*.tfstate",
            "**/*.tfstate.*",
            "**/terraform.tfvars",
            ".dapr-ledger-cli",
        ):
            self.assertIn(pat, lines)

    def test_writer_startup_cleanup_uses_close_and_suppresses_secondary_errors(self) -> None:
        root = Path(__file__).resolve().parents[1]
        src = (root / "playground" / "loadtest_direct_worm" / "writer.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("self._runtime.aclose()", src)
        self.assertIn("await self._runtime.close()", src)
        self.assertIn("with contextlib.suppress(Exception):", src)

    def test_terraform_dashboard_ingress_defaults_private_with_cidr_allowlist(self) -> None:
        tf_dir = (
            Path(__file__).resolve().parents[1]
            / "playground"
            / "loadtest_direct_worm"
            / "terraform"
            / "compute"
        )
        vars_tf = (tf_dir / "variables.tf").read_text(encoding="utf-8")
        main_tf = (tf_dir / "main.tf").read_text(encoding="utf-8")
        self.assertIn('variable "dashboard_external_enabled"', vars_tf)
        self.assertIn("default     = false", vars_tf)
        self.assertIn('variable "dashboard_allowed_cidrs"', vars_tf)
        self.assertIn("external_enabled           = var.dashboard_external_enabled", main_tf)
        self.assertIn('dynamic "ip_security_restriction"', main_tf)


class TestFinding8PrivacyPolicyBounds(unittest.TestCase):
    def test_overlapping_encrypt_fields_rejected(self) -> None:
        self.assertEqual(_normalize_encrypt_fields(("a", "ab", "c")), ("a", "ab", "c"))
        with self.assertRaises(ValueError):
            _normalize_encrypt_fields(("user", "user.email"))
        with self.assertRaises(ValueError):
            _normalize_encrypt_fields(("a.b.c", "a"))

    def test_enc_json_rejects_nan_and_inf(self) -> None:
        dek = b"\x00" * 32
        with self.assertRaises(ValueError):
            _enc_json("sid-1", dek, {"x": float("nan")}, None)
        with self.assertRaises(ValueError):
            _enc_json("sid-1", dek, {"x": float("inf")}, None)

    def test_dec_tok_maps_recursion_error_to_privacy_error(self) -> None:
        dek = b"\x00" * 32
        tok = _enc_json("sid-1", dek, {"ok": True}, None)
        parsed = _split_token(tok)
        assert parsed is not None
        with mock.patch(
            "dapr_ledger._privacy_codec.json.loads", side_effect=RecursionError("deep")
        ):
            with self.assertRaises(PrivacyError):
                _dec_tok(parsed, dek, None, text_only=False)


class TestFinding9StreamVerifierAndPagination(unittest.IsolatedAsyncioTestCase):
    async def test_confirm_or_raise_verify_stream_empty_and_iter_prefix(self) -> None:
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
            e1 = await ledger.append({"stream_key": "s1", "n": 1}, actor="u", notes="v1")
            e2 = await ledger.append({"stream_key": "s1", "n": 2}, actor="u", notes="v2")
            e3 = await ledger.append({"stream_key": "s1", "n": 3}, actor="u", notes="v3")

            # _confirm_or_raise rejects when higher head exists but anchor v2 vanished.
            ledger._verifier._remember_head("s1", (2, e2.entry_hash))
            with mock.patch.object(
                prod,
                "get_history",
                return_value=[{"stream_key": "s1", "version": 3, "entry_hash": e3.entry_hash}],
            ):
                with self.assertRaises(LedgerRollbackError) as ctx:
                    await ledger._verifier._confirm_or_raise(
                        "s1",
                        (1, e1.entry_hash),
                        fallback_known=((2, e2.entry_hash),),
                    )
            self.assertIn("rollback:known_v2_missing", ctx.exception.reasons)

            # _verify_iter_prefix passes max_version=min_version - 1.
            seen_max: list[int | None] = []
            orig_hist = prod.get_history

            async def _capture_hist(
                ledger_id: str,
                stream_key: str,
                *,
                min_version: int = 1,
                max_version: int | None = None,
                limit: int | None = None,
            ) -> list[Any]:
                seen_max.append(max_version)
                return await orig_hist(
                    ledger_id,
                    stream_key,
                    min_version=min_version,
                    max_version=max_version,
                    limit=limit,
                )

            with mock.patch.object(prod, "get_history", side_effect=_capture_hist):
                prev_hash = await ledger._verifier._verify_iter_prefix(
                    "s1", (1, e1.entry_hash), min_version=3
                )
            self.assertEqual(prev_hash, e2.entry_hash)
            self.assertEqual(seen_max, [2])

            # verify_stream reports tampered with anchor_violations on wiped known stream.
            prod.docs["orders"].clear()
            res = await ledger._verifier.verify_stream("s1")
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0].status, "tampered")
            self.assertTrue(any("rollback:known_v" in r for r in res[0].tamper_reasons))

    async def test_iter_history_unverified_breaks_on_non_advancing_page(self) -> None:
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
            calls = 0

            async def _stale_page(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
                nonlocal calls
                calls += 1
                if calls > 2:
                    raise AssertionError("infinite loop detected")
                return [{"stream_key": "s1", "version": 1, "payload": {}}]

            with mock.patch.object(prod, "get_history", side_effect=_stale_page):
                items = [
                    x
                    async for x in ledger.iter_history_unverified(
                        "s1", min_version=5, page_size=1, decrypt=False
                    )
                ]
            self.assertEqual(len(items), 1)
            self.assertEqual(calls, 1)


class TestFinding10JsonlUnterminatedAndIncidentKeys(unittest.TestCase):
    def test_indexed_jsonl_log_rejects_unterminated_eof_in_strict_mode(self) -> None:
        from dapr_ledger.file_storage import IndexedJsonlLog

        with tempfile.TemporaryDirectory() as tmp:
            strict_path = Path(tmp) / "policies.jsonl"
            strict_path.write_bytes(b'{"partial": true')
            strict_log = IndexedJsonlLog(
                strict_path,
                label="Policy",
                parse=lambda raw: raw,
                on_record=lambda _r, _p, _l: None,
                on_reset=lambda: None,
                strict=True,
            )
            strict_log.sync()
            with self.assertRaises(StorageUnavailableError):
                strict_log.append(b'{"ok": true}')

            # Non-strict mode prepends newline rather than merging onto unterminated line.
            lenient_path = Path(tmp) / "events.jsonl"
            lenient_path.write_bytes(b'{"partial": true')
            lenient_log = IndexedJsonlLog(
                lenient_path,
                label="Event",
                parse=lambda raw: raw,
                on_record=lambda _r, _p, _l: None,
                on_reset=lambda: None,
                strict=False,
            )
            lenient_log.sync()
            lenient_log.append(b'{"ok": true}')
            self.assertEqual(
                lenient_path.read_bytes(),
                b'{"partial": true\n{"ok": true}\n',
            )

    def test_incident_blob_name_and_dapr_key_encode_separators_only(self) -> None:
        from dapr_ledger.storage import incident_blob_name

        st = DaprStateCheckpointStorage(store_name="statestore", http=object())  # type: ignore[arg-type]
        self.assertEqual(
            incident_blob_name("2026-12-05T00:00:00.123456+00:00", "inc-ttl"),
            "incidents/2026-12-05T00-00-00.123456+00-00_inc-ttl.json",
        )
        self.assertEqual(
            st._incident_key("2026-12-05T00:00:00Z", "inc_a"),
            "dapr-ledger-cp:incident:2026-12-05T00-00-00Z:inc_a",
        )
        self.assertNotIn("../", incident_blob_name("2026-12-05T00:00:00Z", "../evil\\id:1"))
        self.assertIn("%2F", incident_blob_name("2026-12-05T00:00:00Z", "a/b"))
        self.assertIn("%2F", st._incident_key("2026-12-05T00:00:00Z", "a/b:c"))


class TestFinding11RecursionAndValidationBounds(unittest.IsolatedAsyncioTestCase):
    async def test_decoders_and_allowlist_catch_recursion_error(self) -> None:
        from dapr_ledger.errors import LedgerTamperedError
        from dapr_ledger.file_storage import IndexedJsonlLog
        from dapr_ledger.postgres import _ENTRY_COLUMNS, _row_to_stored_entry
        from dapr_ledger.storage import deserialize_stream_snapshot
        from dapr_ledger.worm_readers import _decode_azure_halt_blob, _decode_azure_record_blob

        with mock.patch("dapr_ledger.storage.json.loads", side_effect=RecursionError("deep")):
            with self.assertRaises(LedgerTamperedError):
                deserialize_stream_snapshot("{}", ledger_id="orders", stream_key="s1")

        row = tuple("{}" if c == "payload" else None for c in _ENTRY_COLUMNS)
        with mock.patch("dapr_ledger.postgres.json.loads", side_effect=RecursionError("deep")):
            decoded = _row_to_stored_entry(row)
        self.assertEqual(decoded["payload"], "{}")

        with mock.patch(
            "dapr_ledger.worm_readers.parse_worm_record", side_effect=RecursionError("deep")
        ):
            rec, issue = _decode_azure_record_blob("a/l/s/0000000001.json", b"{}")
        self.assertIsNone(rec)
        self.assertIsNotNone(issue)

        with mock.patch(
            "dapr_ledger.worm_readers.SecurityIncident.model_validate_json",
            side_effect=RecursionError("deep"),
        ):
            inc, sid, h_issue = _decode_azure_halt_blob("halts/a/l/s.json", b"{}")
        self.assertIsNone(inc)
        self.assertIsNone(sid)
        self.assertIsNotNone(h_issue)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "log.jsonl"
            p.write_bytes(b"{}\n")
            log = IndexedJsonlLog(
                p,
                label="T",
                parse=lambda _raw: (_ for _ in ()).throw(RecursionError("deep")),
                on_record=lambda _r, _p, _l: None,
                on_reset=lambda: None,
                strict=True,
            )
            with self.assertRaises(StorageUnavailableError):
                log.sync()

    async def test_allowlist_and_receiver_client_get_halt_fail_closed(self) -> None:
        from dapr_ledger.models import StreamCursor
        from dapr_ledger.receiver_client import CheckpointReceiverClient

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "allow.json"
            p.write_text('{"apps":{}}', encoding="utf-8")
            pol = AllowlistPolicy.from_source(
                allowlist_path=p, strict=False, reload_interval_seconds=0
            )
            with mock.patch(
                "dapr_ledger.allowlist.AllowlistConfig.model_validate_json",
                side_effect=RecursionError("deep"),
            ):
                self.assertEqual(pol.active_config().apps, {})

        client = CheckpointReceiverClient("http://localhost:8000")
        bad_cursor = StreamCursor.model_construct(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            status="halted",
            start_version=1,
            last_version=1,
            last_entry_hash="h1",
            updated_at=12345,  # invalid datetime triggers ValidationError
            halted_at=None,
            halted_reason="bad",
        )
        client._halted_incidents_cache = {}
        with (
            mock.patch.object(client, "get_cursor", return_value=(bad_cursor, "e1")),
            self.assertRaises(StorageUnavailableError),
        ):
            await client.get_halt("app1", "orders", "s1")


class TestFinding12FastApiAndLiveStatsBounds(unittest.TestCase):
    def test_mount_dapr_pubsub_rejects_bad_max_bytes_and_huge_content_length(self) -> None:
        import importlib.util

        from dapr_ledger.fastapi import mount_dapr_pubsub

        if importlib.util.find_spec("fastapi") is None:
            self.skipTest("fastapi not installed")
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        class _OkHandler:
            async def handle_bytes(self, _raw: bytes) -> Any:
                return type("R", (), {"action": "SUCCESS"})()

        for bad in (float("nan"), float("inf"), True, 0):
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(
                    FastAPI(),
                    _OkHandler(),
                    app_api_token="tok",
                    max_event_bytes=bad,  # type: ignore[arg-type]
                )

        app = FastAPI()
        configs = mount_dapr_pubsub(app, _OkHandler(), app_api_token="tok", max_event_bytes=16)
        client = TestClient(app)
        resp = client.post(
            configs[0]["route"],
            content=b"{}",
            headers={"dapr-api-token": "tok", "content-length": "9" * 5000},
        )
        self.assertEqual(resp.status_code, 413)

    def test_live_stats_validates_numbers_and_samples_clock_under_lock(self) -> None:
        from datetime import UTC, datetime

        from dapr_ledger.reference.stats import LiveStatsCollector

        for bad in (float("nan"), float("inf"), True, 0):
            with self.assertRaises(ValueError):
                LiveStatsCollector(rolling_window_size=bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                LiveStatsCollector(max_ledgers=bad)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                LiveStatsCollector(max_sources_per_ledger=bad)  # type: ignore[arg-type]

        lock_held: list[bool] = []
        collector_holder: list[LiveStatsCollector] = []

        def _mono() -> float:
            if collector_holder:
                lock_held.append(collector_holder[0]._lock.locked())
            return 10.0

        def _wall() -> datetime:
            if collector_holder:
                lock_held.append(collector_holder[0]._lock.locked())
            return datetime(2026, 1, 1, tzinfo=UTC)

        collector = LiveStatsCollector(monotonic_clock=_mono, wall_clock=_wall)
        collector_holder.append(collector)
        for bad_ms in (float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                collector.record(bad_ms)  # type: ignore[arg-type]
        for bad_pts in (float("nan"), True, 0):
            with self.assertRaises(ValueError):
                collector.snapshot(max_points=bad_pts)  # type: ignore[arg-type]

        collector.record(1.5, outcome="written", app_id="a", ledger_id="l", source="s")
        collector.snapshot(max_points=5)
        self.assertEqual(lock_held, [True, True, True])


class TestFinding13CiAndDiffSizeGates(unittest.TestCase):
    def test_workflows_include_privacy_review12_and_mypy(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        ci = (wf / "ci.yml").read_text(encoding="utf-8")
        for needle in (
            "tests/test_privacy.py",
            "tests/test_playground_privacy.py",
            "tests/test_security_review_12.py",
        ):
            self.assertIn(needle, ci)
        for name in ("publish-pypi.yml", "publish-testpypi.yml", "publish-ghcr.yml"):
            text = (wf / name).read_text(encoding="utf-8")
            self.assertIn("mypy src/dapr_ledger tools/ledger-cli/ledger_cli", text)
            if name != "publish-ghcr.yml":
                self.assertIn("import dapr_ledger; print(dapr_ledger.__version__)", text)

    def test_check_pr_diff_size_fails_closed_on_sloc_tamper_and_splits_renames(self) -> None:
        import importlib.util
        import sys

        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location(
            "check_pr_diff_size", root / "scripts" / "check_pr_diff_size.py"
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["check_pr_diff_size"] = mod
        spec.loader.exec_module(mod)

        base = 'MAX_FILE_SLOC = 800\nGRANDFATHERED_LARGE_FILES = {"a.py": 900}\n'
        self.assertTrue(mod.detect_ceiling_raises(base, None))
        self.assertTrue(mod.detect_ceiling_raises(base, "def broken(:\n"))
        self.assertTrue(mod.detect_ceiling_raises(base, "MAX_FILE_SLOC = 400 + 400\n"))
        self.assertTrue(mod.detect_ceiling_raises(base, "GRANDFATHERED_LARGE_FILES = {}\n"))
        self.assertTrue(
            mod.detect_ceiling_raises(base, "MAX_FILE_SLOC = 800\nGRANDFATHERED_LARGE_FILES = []\n")
        )
        self.assertTrue(
            mod.detect_ceiling_raises(
                base, 'MAX_FILE_SLOC = 800\nGRANDFATHERED_LARGE_FILES = {"a.py": 1 + 2}\n'
            )
        )
        # Tightening by removing one dict key is allowed.
        self.assertEqual(
            mod.detect_ceiling_raises(
                base, "MAX_FILE_SLOC = 800\nGRANDFATHERED_LARGE_FILES = {}\n"
            ),
            [],
        )

        # Cross-bucket rename splits into delete in old bucket + add in new bucket.
        with mock.patch.object(
            mod,
            "_git_show_text",
            side_effect=lambda _r, ref, _p: "x = 1\n" if ref == "b" else "x = 1\ny = 2\n",
        ):
            deltas = mod._collect_entry_deltas(
                root, "b", "h", "R", "tests/old.py", "src/dapr_ledger/new.py"
            )
        self.assertEqual(
            [(d.path, d.before, d.after) for d in deltas],
            [("tests/old.py", 1, 0), ("src/dapr_ledger/new.py", 0, 2)],
        )
        # Non-.py -> .py rename counts full new file as added.
        with mock.patch.object(mod, "_git_show_text", return_value="x = 1\n"):
            txt_deltas = mod._collect_entry_deltas(
                root, "b", "h", "R", "notes.txt", "src/dapr_ledger/new.py"
            )
        self.assertEqual(
            [(d.path, d.before, d.after) for d in txt_deltas],
            [("src/dapr_ledger/new.py", 0, 1)],
        )


class TestFinding14NumericReprAndOrphanIssues(unittest.IsolatedAsyncioTestCase):
    async def test_numeric_validation_and_secret_repr_redaction(self) -> None:
        from dapr_ledger.azure_blob import AzureBlobClient
        from dapr_ledger.dapr_http import DaprHttpClient

        for bad in (float("nan"), float("inf"), True, 0):
            with self.assertRaises(ValueError):
                DaprHttpClient(timeout_seconds=bad)  # type: ignore[arg-type]
        http = DaprHttpClient(timeout_seconds=5.0)
        for bad in (float("nan"), float("inf"), True, 0):
            with self.assertRaises(ValueError):
                await http.shutdown(timeout_seconds=bad)  # type: ignore[arg-type]

        for bad_conc in (True, 0):
            with self.assertRaises(ValueError):
                AzureBlobClient(blob_service_client=object(), concurrency=bad_conc)

        if importlib.util.find_spec("jwt") is not None:
            from dapr_ledger.reference.auth import Authenticator
            from dapr_ledger.reference.config import ReferenceConfig

            for bad_cd in (float("nan"), float("inf"), True, -1.0):
                with self.assertRaises(ValueError):
                    Authenticator(mode="insecure-headers", jwks_refresh_cooldown_seconds=bad_cd)

            ref_cfg = ReferenceConfig(
                azure_connection_string="DefaultEndpointsProtocol=https;AccountKey=SUPERSECRET",
                dapr_api_token="DAPR_SECRET_TOK",
                app_api_token="APP_SECRET_TOK",
            )
            rep = repr(ref_cfg)
            self.assertNotIn("SUPERSECRET", rep)
            self.assertNotIn("DAPR_SECRET_TOK", rep)
            self.assertNotIn("APP_SECRET_TOK", rep)

        # Additional numeric guards in dapr_http, postgres, storage, config, _internal.
        from dapr_ledger._internal import FailClosedReloader
        from dapr_ledger.config import ReceiverClientConfig
        from dapr_ledger.postgres import PostgresLedgerStorage

        for bad_to in (float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                await http.wait_for_healthz(timeout_seconds=bad_to)  # type: ignore[arg-type]
        for bad_pi in (float("nan"), float("inf"), True, -1.0):
            with self.assertRaises(ValueError):
                await http.wait_for_healthz(
                    timeout_seconds=1.0,
                    poll_interval_seconds=bad_pi,  # type: ignore[arg-type]
                )
        for bad_int in (True, 0):
            with self.assertRaises(ValueError):
                await http.state_update_cas("s", "k", lambda _r: None, max_retries=bad_int)
            with self.assertRaises(ValueError):
                await http.state_bulk_get("s", ["k"], chunk_size=bad_int)
            with self.assertRaises(ValueError):
                PostgresLedgerStorage(conninfo="postgresql://localhost/db", min_size=bad_int)
            with self.assertRaises(ValueError):
                PostgresLedgerStorage(conninfo="postgresql://localhost/db", max_size=bad_int)
            with self.assertRaises(ValueError):
                await InMemoryCheckpointStorage().get_checkpoint("a", "l", "s", bad_int)
            with self.assertRaises(ValueError):
                ReceiverClientConfig(receiver_url="http://localhost:8000", max_retries=bad_int)
        for bad_iv in (float("nan"), True, -1.0):
            with self.assertRaises(ValueError):
                FailClosedReloader(reload_interval_seconds=bad_iv)

    async def test_verify_decoded_batch_reports_orphan_stream_issues(self) -> None:
        from dapr_ledger.signing import NoopKeyResolver
        from dapr_ledger.worm import verify_decoded_batch
        from dapr_ledger.worm_readers import DecodedWormBatch, WormRecordIssue

        orphan_issue = WormRecordIssue(
            source="orphan.json",
            app_id="app1",
            ledger_id="orders",
            stream_key="ghost",
            reasons=["corrupted_halt_blob"],
        )
        batch = DecodedWormBatch(
            records=[],
            halts={},
            parse_issues=[],
            misplaced_issues=[],
            stream_issues={("app1", "orders", "ghost"): [orphan_issue]},
        )
        report = await verify_decoded_batch(batch, key_resolver=NoopKeyResolver())
        self.assertFalse(report.valid)
        self.assertEqual(report.total_streams, 1)
        self.assertEqual(len(report.streams), 1)
        self.assertEqual(report.streams[0].stream_key, "ghost")
        self.assertFalse(report.streams[0].valid)
        self.assertEqual(report.streams[0].issues, [orphan_issue])


class TestFinding15PlaygroundAndDashboardHardening(unittest.TestCase):
    def test_playground_scripts_dashboard_and_healthchecks_hardened(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for rel in (
            "playground/loadtest/coordinator.py",
            "playground/loadtest_dapr_store_combined/coordinator.py",
        ):
            src = (root / rel).read_text(encoding="utf-8")
            self.assertIn("except (ValueError, RecursionError) as exc:", src)

        for rel in (
            "playground/loadtest/check_gaps.py",
            "playground/loadtest_dapr_store_combined/check_gaps.py",
        ):
            src = (root / rel).read_text(encoding="utf-8")
            self.assertIn("except (OSError, ValueError, RecursionError):", src)
            self.assertIn("return data if isinstance(data, dict) else None", src)

        demo = (root / "playground" / "privacy" / "demo.py").read_text(encoding="utf-8")
        self.assertIn("rec.active_stream_key(VAULT_LEDGER)", demo)
        self.assertIn("write-config payload must be a JSON object", demo)
        self.assertIn("with contextlib.suppress(Exception):", demo)

        html = (root / "src" / "dapr_ledger" / "reference" / "dashboard.html").read_text(
            encoding="utf-8"
        )
        self.assertIn("new AbortController()", html)
        self.assertIn("apiGet(path, signal)", html)
        self.assertIn("Number.isInteger(parsed)", html)
        cp_fn_start = html.index("async function loadCheckpointVersion(")
        cp_fn_end = html.index("function openStreamDrawer(", cp_fn_start)
        cp_fn = html[cp_fn_start:cp_fn_end]
        cp_catch = cp_fn[cp_fn.index("catch (err) {") :]
        self.assertLess(
            cp_catch.index('if (signal.aborted || (err && err.name === "AbortError"))'),
            cp_catch.index("Error loading checkpoint:"),
        )

        for p in sorted((root / "playground").rglob("docker-compose.yml")):
            text = p.read_text(encoding="utf-8")
            self.assertNotIn("urllib.request.urlopen(", text, msg=str(p))
        for rel in (
            "playground/loadtest_dapr_store_combined/run.sh",
            "playground/privacy/run_demo.sh",
        ):
            self.assertIn("--noproxy '*'", (root / rel).read_text(encoding="utf-8"))

        for rel, stop_attr in (
            ("playground/loadtest/worker.py", "self._stop_signal.set()"),
            (
                "playground/loadtest_dapr_store_combined/worker_test_harness.py",
                "self.stop_signal.set()",
            ),
        ):
            text = (root / rel).read_text(encoding="utf-8")
            self.assertIn("def _request_stop() -> None:", text)
            self.assertIn(stop_attr, text)
            self.assertIn("self.rate.wake()", text)
            self.assertIn("loop.add_signal_handler(sig, _request_stop)", text)

        for rel, client_marker in (
            ("playground/loadtest/check_gaps.py", "self.mongo_client:"),
            ("playground/loadtest_dapr_store_combined/check_gaps.py", "self.storage ="),
        ):
            text = (root / rel).read_text(encoding="utf-8")
            self.assertLess(text.index("self.policy ="), text.index(client_marker))
            self.assertLess(text.index("self.summary ="), text.index(client_marker))

        dash = (root / "playground" / "loadtest_direct_worm" / "dashboard_app.py").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "except BaseException:\n            await self.stop()\n            raise",
            dash,
        )
