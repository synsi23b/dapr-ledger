from __future__ import annotations

import asyncio
import base64
import hashlib
import sys
import tempfile
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_azure import (  # noqa: E402
    FakeBlobClient as _FakeBlobClient,
)
from _fake_azure import (  # noqa: E402
    FakeBlobServiceClient as _FakeBlobServiceClient,
)
from _fake_azure import (  # noqa: E402
    ResourceNotFoundError,
)

from dapr_ledger._internal import close_resource, close_resources  # noqa: E402
from dapr_ledger.allowlist import AllowlistPolicy  # noqa: E402
from dapr_ledger.azure import (  # noqa: E402
    AzureBlobCheckpointStorage,
    AzureBlobClient,
    AzureKeyVaultKeyResolver,
    AzureKeyVaultSigner,
    _close_on_init_error,
    _jwk_to_ec_public_key,
    _require_azure_keyvault,
    if_not_modified_match_condition,
    is_azure_error,
    is_blob_conflict,
)
from dapr_ledger.checkpoint import CheckpointReceiver  # noqa: E402
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    KeyNotFoundError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.ledger import Ledger  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import verify_es256_signature, verify_stream_snapshot  # noqa: E402


class HttpResponseError(Exception):
    def __init__(self, status_code: int, message: str = "http error") -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class _FakeJwk:
    x: bytes
    y: bytes


class _FakeKeyClient:
    def __init__(self, keys: dict[tuple[str, str | None], Any]) -> None:
        self._keys = keys
        self.calls: list[tuple[str, str | None]] = []

    def get_key(self, name: str, *, version: str | None = None) -> Any:
        self.calls.append((name, version))
        entry = self._keys.get((name, version))
        if isinstance(entry, Exception):
            raise entry
        if entry is None:
            raise ResourceNotFoundError(f"missing {name}/{version}")
        return entry


class _FakeCryptoClient:
    def __init__(self, priv_key: ec.EllipticCurvePrivateKey) -> None:
        self._priv = priv_key

    def sign(self, _algorithm: Any, digest: bytes) -> Any:
        der = self._priv.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der)
        return SimpleNamespace(signature=r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class TestAzureAdapters(unittest.IsolatedAsyncioTestCase):
    async def test_keyvault_signer_and_resolver_with_injected_clients(self) -> None:
        priv = ec.generate_private_key(ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        jwk = _FakeJwk(x=nums.x.to_bytes(32, "big"), y=nums.y.to_bytes(32, "big"))
        kid = "https://my-vault.vault.azure.net/keys/signing/v1"
        key_obj = SimpleNamespace(id=kid, key=jwk)

        kc = _FakeKeyClient(
            {
                ("signing", None): key_obj,
                ("signing", "v1"): key_obj,
                ("signing", "forbidden"): HttpResponseError(403, "denied"),
                ("signing", "outage"): HttpResponseError(503, "busy"),
            }
        )
        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client=_FakeCryptoClient(priv),
        )
        self.assertEqual(signer.key_id, kid)

        digest = hashlib.sha256(b"hello").digest()
        sig = await signer.sign(digest)
        sig_b64 = base64.b64encode(sig).decode("ascii")
        self.assertTrue(verify_es256_signature(signer.public_key, digest, sig_b64))

        resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["my-vault.vault.azure.net"],
            key_client_factory=lambda _url: kc,
        )
        self.assertEqual(resolver.allowed_vault_hosts, frozenset({"my-vault.vault.azure.net"}))
        unsafe_resolver = AzureKeyVaultKeyResolver.create_unsafe(key_client_factory=lambda _url: kc)
        self.assertIsNone(unsafe_resolver.allowed_vault_hosts)
        resolved1 = await resolver.get_public_key(kid)
        resolved2 = await resolver.get_public_key(kid)
        self.assertEqual(resolved1.public_numbers(), resolved2.public_numbers())
        # Cached after first lookup
        self.assertEqual(kc.calls.count(("signing", "v1")), 1)

        with self.assertRaises(KeyNotFoundError):
            await resolver.get_public_key("not-a-vault-url")
        with self.assertRaises(KeyNotFoundError):
            await resolver.get_public_key("https://my-vault.vault.azure.net/keys/signing/missing")
        with self.assertRaises(KeyNotFoundError):
            await resolver.get_public_key("https://my-vault.vault.azure.net/keys/signing/forbidden")
        with self.assertRaises(KeyResolutionTransientError):
            await resolver.get_public_key("https://my-vault.vault.azure.net/keys/signing/outage")

    async def test_blob_checkpoint_storage_with_injected_service_client(self) -> None:
        with tempfile.TemporaryDirectory():
            svc = _FakeBlobServiceClient()
            storage = AzureBlobCheckpointStorage(blob_service_client=svc)
            await storage.ensure_containers()
            # Idempotent when containers already exist
            await storage.ensure_containers()

            entry = LedgerEntryData(
                app_id="orders",
                ledger_id="orders_ledger",
                ledger_module_version="0.1.0",
                stream_key="ord-1",
                version=1,
                actor="alice",
                notes="init",
                timestamp="2026-12-12T12:00:00Z",
                prev_hash=None,
                payload={"ok": True},
            )
            cp = CheckpointRecord(
                entry=entry,
                entry_hash="a" * 64,
                checkpoint_hash="b" * 64,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id="kid-1",
                algorithm="ES256",
                signature="c" * 88,
                accepted_at="2026-12-12T12:00:00Z",
            )
            self.assertIsNone(await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 1))
            await storage.put_checkpoint_if_absent(cp)
            loaded = await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 1)
            self.assertEqual(loaded, cp)
            with self.assertRaises(BlobAlreadyExistsError):
                await storage.put_checkpoint_if_absent(cp)

            cur = StreamCursor(
                app_id="orders",
                ledger_id="orders_ledger",
                stream_key="ord-1",
                start_version=1,
                last_version=1,
                last_entry_hash=cp.entry_hash,
                last_checkpoint_hash=cp.checkpoint_hash,
                status="active",
                updated_at="2026-12-12T12:00:00Z",
            )
            self.assertEqual(
                await storage.get_cursor("orders", "orders_ledger", "ord-1"), (None, None)
            )
            await storage.put_cursor(cur, None)
            with self.assertRaises(PreconditionFailedError):
                await storage.put_cursor(cur, None)
            loaded_cur, etag = await storage.get_cursor("orders", "orders_ledger", "ord-1")
            self.assertEqual(loaded_cur, cur)
            assert etag is not None
            await storage.put_cursor(cur.model_copy(update={"status": "halted"}), etag)
            with self.assertRaises(PreconditionFailedError):
                await storage.put_cursor(cur, "stale-etag")
            self.assertEqual(len(await storage.list_cursors()), 1)

            inc = SecurityIncident(
                incident_id="inc-1",
                detected_at="2026-12-12T12:01:00Z",
                reason="entry_hash_mismatch",
                raw_event={"bad": True},
            )
            await storage.put_incident(inc)
            self.assertEqual(await storage.list_incidents(), [inc])

            svc.fail_next = RuntimeError("network timeout")
            with self.assertRaises(StorageUnavailableError):
                await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 1)

            await storage.close()
            self.assertFalse(svc.closed)


class TestAzureHelpersAndEdgeCases(unittest.IsolatedAsyncioTestCase):
    async def test_require_azure_keyvault_success_and_missing(self) -> None:
        with patch.dict(sys.modules, {"azure.identity": None, "azure.keyvault.keys": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[azure\]"):
                _require_azure_keyvault()

        try:
            cred_cls, kc_cls, cc_cls, alg_cls = _require_azure_keyvault()
        except ImportError:
            self.skipTest("azure extra not installed")
        self.assertIsNotNone(cred_cls)
        self.assertIsNotNone(kc_cls)
        self.assertIsNotNone(cc_cls)
        self.assertIsNotNone(alg_cls)

    async def test_is_azure_error_and_match_condition_fallbacks(self) -> None:
        with patch.dict(sys.modules, {"azure.core": None, "azure.core.exceptions": None}):
            self.assertTrue(is_azure_error(ResourceNotFoundError("x"), "ResourceNotFoundError"))
            self.assertFalse(is_azure_error(ValueError("x"), "ResourceNotFoundError"))
            self.assertEqual(if_not_modified_match_condition(), "IfNotModified")
            self.assertTrue(is_blob_conflict(RuntimeError("ConditionNotMet")))
            self.assertTrue(is_blob_conflict(RuntimeError("BlobAlreadyExists")))
            self.assertFalse(is_blob_conflict(ValueError("other")))

        try:
            from azure.core import MatchConditions
            from azure.core import exceptions as az_exc
        except ImportError:
            self.skipTest("azure-core not installed")
        self.assertTrue(is_azure_error(az_exc.ResourceNotFoundError("x"), "ResourceNotFoundError"))
        self.assertEqual(if_not_modified_match_condition(), MatchConditions.IfNotModified)
        err412 = az_exc.HttpResponseError("pre")
        err412.status_code = 412
        self.assertTrue(is_blob_conflict(err412))
        err500 = az_exc.HttpResponseError("boom")
        err500.status_code = 500
        self.assertFalse(is_blob_conflict(err500))

    async def test_azure_blob_checkpoint_storage_ownership_and_context_manager(self) -> None:
        with self.assertRaisesRegex(ValueError, "concurrency must be >= 1"):
            AzureBlobClient(blob_service_client=_FakeBlobServiceClient(), concurrency=0)

        injected = _FakeBlobServiceClient()
        async with AzureBlobCheckpointStorage(blob_service_client=injected) as storage:
            await storage.ensure_containers()
        self.assertFalse(injected.closed)

        owned = _FakeBlobServiceClient()
        blob_aio_mod = ModuleType("azure.storage.blob.aio")
        blob_aio_mod.BlobServiceClient = SimpleNamespace(  # type: ignore[attr-defined]
            from_connection_string=lambda _conn: owned
        )
        with patch.dict(sys.modules, {"azure.storage.blob.aio": blob_aio_mod}):
            async with AzureBlobCheckpointStorage(
                connection_string="UseDevelopmentStorage=true"
            ) as storage:
                await storage.ensure_containers()
        self.assertTrue(owned.closed)

    async def test_close_resource_and_close_resources(self) -> None:
        events: list[str] = []

        class _SyncObj:
            def close(self) -> None:
                events.append("sync")

        class _AsyncObj:
            async def close(self) -> None:
                events.append("async")

        class _FailingSync:
            def __init__(self, msg: str) -> None:
                self._msg = msg

            def close(self) -> None:
                events.append(f"fail:{self._msg}")
                raise RuntimeError(self._msg)

        await close_resource(None)
        await close_resource(object())
        await close_resources(None, _SyncObj(), _AsyncObj())
        self.assertEqual(events, ["sync", "async"])

        events.clear()
        with self.assertRaisesRegex(RuntimeError, "first"):
            await close_resources(_FailingSync("first"), _FailingSync("second"), _SyncObj())
        self.assertEqual(events, ["fail:first", "fail:second", "sync"])

    async def test_close_on_init_error_inside_running_loop(self) -> None:
        closed: list[str] = []

        class _SyncOk:
            def close(self) -> None:
                closed.append("sync")

        class _AsyncOk:
            async def close(self) -> None:
                closed.append("async")

        class _SyncRaises:
            def close(self) -> None:
                raise OSError("ignore me")

        _close_on_init_error(None, object(), _SyncOk(), _AsyncOk(), _SyncRaises())
        await asyncio.sleep(0)
        self.assertEqual(closed, ["sync", "async"])

    async def test_jwk_to_ec_public_key_validation(self) -> None:
        with self.assertRaisesRegex(KeyNotFoundError, "has no JWK"):
            _jwk_to_ec_public_key(SimpleNamespace(key=None), "kid")

        with self.assertRaisesRegex(KeyNotFoundError, "not an EC key"):
            _jwk_to_ec_public_key(SimpleNamespace(key=SimpleNamespace(kty="RSA")), "kid")

        with self.assertRaisesRegex(KeyNotFoundError, "not P-256"):
            _jwk_to_ec_public_key(
                SimpleNamespace(key=SimpleNamespace(kty="EC-HSM", crv="P-384")), "kid"
            )

        with self.assertRaisesRegex(KeyNotFoundError, "no EC public coordinates"):
            _jwk_to_ec_public_key(
                SimpleNamespace(
                    key=SimpleNamespace(kty="EC", crv="P-256", x="not-bytes", y=b"\x01")
                ),
                "kid",
            )

        with self.assertRaisesRegex(KeyNotFoundError, "Invalid P-256 public key"):
            _jwk_to_ec_public_key(
                SimpleNamespace(
                    key=SimpleNamespace(
                        kty="EC",
                        crv="P-256",
                        x=b"\x00" * 31 + b"\x01",
                        y=b"\x00" * 31 + b"\x01",
                    )
                ),
                "kid",
            )


class TestAzureSyncHelpers(unittest.TestCase):
    def test_close_on_init_error_outside_event_loop(self) -> None:
        closed: list[str] = []

        class _AsyncCloser:
            async def close(self) -> None:
                closed.append("async-run")

        _close_on_init_error(_AsyncCloser())
        self.assertEqual(closed, ["async-run"])


class TestAzureKeyVaultProductionAndErrorPaths(unittest.IsolatedAsyncioTestCase):
    async def test_signer_init_validation_production_paths_and_fallback_sign(self) -> None:
        priv = ec.generate_private_key(ec.SECP256R1())
        p384 = ec.generate_private_key(ec.SECP384R1()).public_key()
        rsa_pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        nums = priv.public_key().public_numbers()
        jwk = _FakeJwk(x=nums.x.to_bytes(32, "big"), y=nums.y.to_bytes(32, "big"))
        kid = "https://my-vault.vault.azure.net/keys/signing/v1"
        key_obj = SimpleNamespace(id=kid, key=jwk)

        with self.assertRaisesRegex(ValueError, "Expected EC P-256"):
            AzureKeyVaultSigner(
                crypto_client=_FakeCryptoClient(priv),
                key_id=kid,
                public_key=p384,
            )
        with self.assertRaisesRegex(ValueError, "Expected EC P-256"):
            AzureKeyVaultSigner(
                crypto_client=_FakeCryptoClient(priv),
                key_id=kid,
                public_key=rsa_pub,  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(ValueError, "Injected crypto_client requires"):
            AzureKeyVaultSigner(crypto_client=_FakeCryptoClient(priv))
        with self.assertRaisesRegex(ValueError, "vault_url and key_name are required"):
            AzureKeyVaultSigner(vault_url="https://my-vault.vault.azure.net")

        closed_items: list[str] = []

        class _OwnedCredential:
            def close(self) -> None:
                closed_items.append("cred")

        class _OwnedKeyClient:
            def __init__(self, *, vault_url: str, credential: Any) -> None:
                self.vault_url = vault_url
                self.credential = credential

            def get_key(self, name: str) -> Any:
                if name == "boom":
                    raise RuntimeError("key fetch failed")
                return key_obj

            def close(self) -> None:
                closed_items.append("key_client")

        class _OwnedCryptoClient(_FakeCryptoClient):
            def __init__(self, key: Any, *, credential: Any) -> None:
                super().__init__(priv)
                self.key = key
                self.credential = credential

            def close(self) -> None:
                closed_items.append("crypto")

        fake_tuple = (_OwnedCredential, _OwnedKeyClient, _OwnedCryptoClient, SimpleNamespace())
        with patch("dapr_ledger.azure._require_azure_keyvault", return_value=fake_tuple):
            signer = AzureKeyVaultSigner("https://my-vault.vault.azure.net", "signing")
            self.assertEqual(signer.key_id, kid)
            digest = hashlib.sha256(b"payload").digest()
            with patch.dict(sys.modules, {"azure.keyvault.keys.crypto": None}):
                sig = await signer.sign(digest)
            self.assertEqual(len(sig), 64)
            await signer.close()
            self.assertEqual(closed_items, ["crypto", "key_client", "cred"])

            # Injected key_client is reused and not closed on signer.close()
            closed_items.clear()
            injected_kc = _OwnedKeyClient(
                vault_url="https://my-vault.vault.azure.net", credential=None
            )
            signer2 = AzureKeyVaultSigner(
                "https://my-vault.vault.azure.net",
                "signing",
                key_client=injected_kc,
            )
            await signer2.close()
            self.assertEqual(closed_items, ["crypto", "cred"])

            # Init error triggers cleanup of owned KeyClient and credential
            closed_items.clear()
            with self.assertRaisesRegex(RuntimeError, "key fetch failed"):
                AzureKeyVaultSigner("https://my-vault.vault.azure.net", "boom")
            self.assertEqual(closed_items, ["key_client", "cred"])

        class _BadLengthCrypto:
            def sign(self, _alg: Any, _digest: bytes) -> Any:
                return SimpleNamespace(signature=b"short")

        bad_signer = AzureKeyVaultSigner(
            crypto_client=_BadLengthCrypto(),
            key_id=kid,
            public_key=priv.public_key(),
        )
        with self.assertRaisesRegex(ValueError, "Expected 64-byte ES256 signature"):
            await bad_signer.sign(b"0" * 32)

    async def test_resolver_validation_production_paths_and_close(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid Key Vault host"):
            AzureKeyVaultKeyResolver(allowed_vault_hosts=["https://bad.vault.azure.net"])
        with self.assertRaisesRegex(ValueError, "allowed_vault_hosts is required"):
            AzureKeyVaultKeyResolver(allowed_vault_hosts=["   ", ""])
        with self.assertRaisesRegex(ValueError, "allowed_key_names cannot be empty"):
            AzureKeyVaultKeyResolver(
                allowed_vault_hosts=["my-vault.vault.azure.net"],
                allowed_key_names=["", "   "],
                key_client_factory=lambda _u: None,
            )

        priv = ec.generate_private_key(ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        jwk = _FakeJwk(x=nums.x.to_bytes(32, "big"), y=nums.y.to_bytes(32, "big"))
        kid = "https://my-vault.vault.azure.net/keys/signing/v1"
        key_obj = SimpleNamespace(id=kid, key=jwk)

        closed_items: list[str] = []

        class _ProdCredential:
            async def close(self) -> None:
                closed_items.append("cred")

        class _ProdKeyClient:
            def __init__(self, *, vault_url: str, credential: Any) -> None:
                self.vault_url = vault_url

            def get_key(self, name: str, *, version: str | None = None) -> Any:
                if version == "conn-err":
                    raise ConnectionError("socket reset")
                return key_obj

            def close(self) -> None:
                closed_items.append("kc")

        fake_tuple = (_ProdCredential, _ProdKeyClient, object, object)
        with patch("dapr_ledger.azure._require_azure_keyvault", return_value=fake_tuple):
            resolver = AzureKeyVaultKeyResolver(
                allowed_vault_hosts=["my-vault.vault.azure.net"],
                allowed_key_names=["signing"],
            )
            pub = await resolver.get_public_key(kid)
            self.assertEqual(pub.public_numbers(), priv.public_key().public_numbers())

            for bad_kid in (
                "https://my-vault.vault.azure.net:99999/keys/signing/v1",
                "https://my-vault.vault.azure.net:/keys/signing/v1",
                "https://my-vault.vault.azure.net/keys/signing/v1?x=1",
                "https://my-vault.vault.azure.net/secrets/signing/v1",
                "https://other.vault.azure.net/keys/signing/v1",
                "https://my-vault.vault.azure.net/keys/other/v1",
            ):
                with self.assertRaises(KeyNotFoundError):
                    await resolver.get_public_key(bad_kid)

            with self.assertRaisesRegex(KeyResolutionTransientError, "Key Vault unavailable"):
                await resolver.get_public_key(
                    "https://my-vault.vault.azure.net/keys/signing/conn-err"
                )

            await resolver.close()
            self.assertEqual(closed_items, ["kc", "cred"])

        unsafe = AzureKeyVaultKeyResolver.create_unsafe(
            key_client_factory=lambda _u: _FakeKeyClient({("signing", "v1"): key_obj}),
            allowed_key_names=["signing"],
        )
        self.assertIsNotNone(
            await unsafe.get_public_key("https://any-vault.vault.azure.net/keys/signing/v1")
        )
        await unsafe.close()


class TestAzureBlobStorageProductionAndErrorPaths(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _sample_cp(version: int = 1, stream_key: str = "ord-1") -> CheckpointRecord:
        entry = LedgerEntryData(
            app_id="orders",
            ledger_id="orders_ledger",
            ledger_module_version="0.1.0",
            stream_key=stream_key,
            version=version,
            actor="alice",
            notes="init",
            timestamp="2026-12-12T12:00:00Z",
            prev_hash=None if version == 1 else "0" * 64,
            payload={"ok": True},
        )
        return CheckpointRecord(
            entry=entry,
            entry_hash="a" * 64,
            checkpoint_hash="b" * 64,
            prev_checkpoint_hash=None,
            start_version=1,
            key_id="kid-1",
            algorithm="ES256",
            signature="c" * 88,
            accepted_at="2026-12-12T12:00:00Z",
        )

    async def test_storage_init_paths_and_close(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be distinct"):
            AzureBlobCheckpointStorage(
                checkpoints_container="same",
                incidents_container="same",
                blob_service_client=_FakeBlobServiceClient(),
            )

        with patch.dict(sys.modules, {"azure.storage.blob.aio": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[azure\]"):
                AzureBlobCheckpointStorage(connection_string="UseDevelopmentStorage=true")

        events: list[str] = []

        class _FakeAsyncCredential:
            async def close(self) -> None:
                events.append("cred-closed")

        class _FakeBlobServiceCtor:
            def __init__(self, *, account_url: str, credential: Any) -> None:
                if "fail" in account_url:
                    raise RuntimeError("bad account_url")
                self.account_url = account_url
                self.credential = credential

            @classmethod
            def from_connection_string(cls, conn: str) -> _FakeBlobServiceCtor:
                obj = cls(account_url=f"conn:{conn}", credential=None)
                return obj

            async def close(self) -> None:
                events.append(f"svc-closed:{self.account_url}")

        blob_aio_mod = ModuleType("azure.storage.blob.aio")
        blob_aio_mod.BlobServiceClient = _FakeBlobServiceCtor  # type: ignore[attr-defined]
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
                AzureBlobCheckpointStorage()

            st_conn = AzureBlobCheckpointStorage(connection_string="conn-str")
            await st_conn.close()
            self.assertEqual(events, ["svc-closed:conn:conn-str"])

            events.clear()
            st_url = AzureBlobCheckpointStorage(account_url="https://acct.blob.core.windows.net")
            await st_url.close()
            self.assertEqual(
                events,
                ["svc-closed:https://acct.blob.core.windows.net", "cred-closed"],
            )

            events.clear()
            with self.assertRaisesRegex(RuntimeError, "bad account_url"):
                AzureBlobCheckpointStorage(account_url="https://fail.blob.core.windows.net")
            await asyncio.sleep(0)
            self.assertEqual(events, ["cred-closed"])

    async def test_storage_latest_checkpoint_halts_and_error_paths(self) -> None:
        svc = _FakeBlobServiceClient()
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()

        # ensure_containers normalizes non-ResourceExistsError to StorageUnavailableError
        class _FailCreateContainer:
            async def create_container(self) -> None:
                raise PermissionError("forbidden")

        with patch.object(svc, "get_container_client", return_value=_FailCreateContainer()):
            with self.assertRaisesRegex(StorageUnavailableError, "Azure container create failed"):
                await storage.ensure_containers()

        # Empty stream -> None
        self.assertIsNone(await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1"))

        # Multiple versions + non-matching noise blobs -> picks highest valid numeric .json
        cp1 = self._sample_cp(1)
        cp3 = self._sample_cp(3)
        cp2 = self._sample_cp(2)
        await storage.put_checkpoint_if_absent(cp1)
        await storage.put_checkpoint_if_absent(cp3)
        await storage.put_checkpoint_if_absent(cp2)
        prefix = "orders/orders_ledger/ord-1/"
        svc.containers["checkpoints"][f"{prefix}extra/0000000099.json"] = (b"{}", '"1"')
        svc.containers["checkpoints"][f"{prefix}0000000099.txt"] = (b"{}", '"1"')
        svc.containers["checkpoints"][f"{prefix}notanumber.json"] = (b"{}", '"1"')

        orig_get_container = svc.get_container_client

        class _NoisyContainer:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            async def list_blobs(self, *, name_starts_with: str = ""):
                yield SimpleNamespace(name="unrelated/0000000999.json")
                async for item in self._inner.list_blobs(name_starts_with=name_starts_with):
                    yield item

        with patch.object(
            svc,
            "get_container_client",
            side_effect=lambda name: _NoisyContainer(orig_get_container(name)),
        ):
            latest = await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1")
            self.assertEqual(latest, cp3)

        # list_blobs error in get_latest_checkpoint -> StorageUnavailableError
        class _FailingListContainer:
            async def list_blobs(self, *, name_starts_with: str = ""):
                raise RuntimeError("list boom")
                yield  # pragma: no cover

        with patch.object(svc, "get_container_client", return_value=_FailingListContainer()):
            with self.assertRaisesRegex(StorageUnavailableError, "Failed listing checkpoints"):
                await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1")

        # download_blob errors in get_latest_checkpoint
        svc.fail_next = ResourceNotFoundError("raced delete")
        self.assertIsNone(await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1"))

        svc.fail_next = RuntimeError("read boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed reading checkpoint"):
            await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1")

        # Corrupted checkpoint in get_checkpoint and get_latest_checkpoint
        svc.containers["checkpoints"][f"{prefix}0000000003.json"] = (b"{corrupt", '"1"')
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted checkpoint"):
            await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 3)
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted checkpoint"):
            await storage.get_latest_checkpoint("orders", "orders_ledger", "ord-1")

        # Non-conflict errors on put_checkpoint_if_absent, get_cursor, put_cursor
        svc.fail_next = RuntimeError("write boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed writing checkpoint"):
            await storage.put_checkpoint_if_absent(self._sample_cp(4))

        svc.fail_next = RuntimeError("cursor read boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed reading cursor"):
            await storage.get_cursor("orders", "orders_ledger", "ord-1")

        cur = StreamCursor(
            app_id="orders",
            ledger_id="orders_ledger",
            stream_key="ord-1",
            start_version=1,
            last_version=1,
            last_entry_hash="a" * 64,
            last_checkpoint_hash="b" * 64,
            status="active",
            updated_at="2026-12-12T12:00:00Z",
        )
        svc.fail_next = RuntimeError("cursor write boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed writing cursor"):
            await storage.put_cursor(cur, None)

        # _list_and_parse validation, skipped blobs, and list/download errors
        with self.assertRaisesRegex(ValueError, "limit must be a non-negative integer"):
            await storage.list_incidents(limit=-1)
        with self.assertRaisesRegex(ValueError, "limit must be a non-negative integer"):
            await storage.list_incidents(limit=True)  # type: ignore[arg-type]
        self.assertEqual(await storage.list_incidents(limit=0), [])

        with patch.object(svc, "get_container_client", return_value=_FailingListContainer()):
            with self.assertRaisesRegex(StorageUnavailableError, "Failed listing cursors"):
                await storage.list_cursors()

        await storage.put_cursor(cur, None)
        svc.containers["receiver-state"]["cursors/wrong/path/ord-1.json"] = (
            cur.model_dump_json().encode("utf-8"),
            '"1"',
        )
        svc.containers["receiver-state"]["cursors/orders/orders_ledger/corrupt.json"] = (
            b"{corrupt",
            '"1"',
        )
        with self.assertLogs("dapr_ledger.azure", level="WARNING"):
            listed_cursors = await storage.list_cursors()
        self.assertEqual(listed_cursors, [cur])

        # Disappeared blob during parallel list download is skipped cleanly
        class _PhantomContainer:
            async def list_blobs(self, *, name_starts_with: str = ""):
                yield SimpleNamespace(name="cursors/orders/orders_ledger/gone.json")
                yield SimpleNamespace(name="cursors/orders/orders_ledger/ord-1.json")

        with patch.object(svc, "get_container_client", return_value=_PhantomContainer()):
            self.assertEqual(await storage.list_cursors(), [cur])

        svc.fail_next = RuntimeError("blob download boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed reading blob"):
            await storage.list_cursors()

        # Incidents, halts, idempotency, and error paths
        halted_inc = SecurityIncident(
            incident_id="inc-halt",
            detected_at="2026-12-12T12:05:00Z",
            reason="fork_detected:v2",
            halted=True,
            app_id="orders",
            ledger_id="orders_ledger",
            stream_key="ord-1",
            raw_event={"fork": True},
        )
        self.assertIsNone(await storage.get_halt("orders", "orders_ledger", "ord-1"))
        await storage.put_incident(halted_inc)
        # Idempotent duplicate incident + halt marker
        await storage.put_incident(halted_inc)
        self.assertEqual(await storage.get_halt("orders", "orders_ledger", "ord-1"), halted_inc)
        self.assertEqual(await storage.list_halts(), [halted_inc])

        svc.fail_next = RuntimeError("incident write boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed writing incident"):
            await storage.put_incident(halted_inc)

        # Second upload (halt marker) fails with non-exists error
        halt_blob_key = "halts/orders/orders_ledger/ord-1.json"
        orig_get_blob = svc.get_blob_client

        class _FailHaltUploadBlob(_FakeBlobClient):
            async def upload_blob(self, *args: Any, **kwargs: Any) -> dict[str, str]:
                raise RuntimeError("halt write boom")

        with patch.object(
            svc,
            "get_blob_client",
            side_effect=lambda container, blob: (
                _FailHaltUploadBlob(svc, container, blob)
                if blob == halt_blob_key
                else orig_get_blob(container, blob)
            ),
        ):
            with self.assertRaisesRegex(StorageUnavailableError, "Failed writing halt marker"):
                await storage.put_incident(halted_inc)

        svc.fail_next = RuntimeError("halt read boom")
        with self.assertRaisesRegex(StorageUnavailableError, "Failed reading halt marker"):
            await storage.get_halt("orders", "orders_ledger", "ord-1")

        svc.containers["incidents"][halt_blob_key] = (b"{bad", '"1"')
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted halt record"):
            await storage.get_halt("orders", "orders_ledger", "ord-1")


class _TrackingCryptoClient(_FakeCryptoClient):
    def __init__(
        self,
        priv_key: ec.EllipticCurvePrivateKey,
        *,
        on_sign_entered: threading.Event | None = None,
        release_sign: threading.Event | None = None,
        entered_count_lock: threading.Lock | None = None,
        entered_counter: list[int] | None = None,
    ) -> None:
        super().__init__(priv_key)
        self.close_count = 0
        self._on_sign_entered = on_sign_entered
        self._release_sign = release_sign
        self._entered_count_lock = entered_count_lock
        self._entered_counter = entered_counter

    def sign(self, _algorithm: Any, digest: bytes) -> Any:
        if self._entered_count_lock is not None and self._entered_counter is not None:
            with self._entered_count_lock:
                self._entered_counter[0] += 1
        if self._on_sign_entered is not None:
            self._on_sign_entered.set()
        if self._release_sign is not None:
            self._release_sign.wait(timeout=5.0)
        return super().sign(_algorithm, digest)

    def close(self) -> None:
        self.close_count += 1


class _RotatableKeyClient:
    def __init__(self, active_key: Any, by_version: dict[str, Any] | None = None) -> None:
        self.active_key = active_key
        self.by_version: dict[str, Any] = dict(by_version or {})
        self.calls: list[tuple[str, str | None]] = []
        self.error: Exception | None = None

    def get_key(self, name: str, *, version: str | None = None) -> Any:
        self.calls.append((name, version))
        if version is not None:
            item = self.by_version.get(version)
            if item is None:
                raise ResourceNotFoundError(f"missing {name}/{version}")
            return item
        if self.error is not None:
            raise self.error
        return self.active_key


def _make_kv_key(version: str) -> tuple[str, ec.EllipticCurvePrivateKey, SimpleNamespace]:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    jwk = _FakeJwk(x=nums.x.to_bytes(32, "big"), y=nums.y.to_bytes(32, "big"))
    kid = f"https://my-vault.vault.azure.net/keys/signing/{version}"
    return kid, priv, SimpleNamespace(id=kid, key=jwk)


class TestAzureKeyVaultSignerRotation(unittest.IsolatedAsyncioTestCase):
    async def test_rotation_validation_errors(self) -> None:
        kid, priv, key_obj = _make_kv_key("v1")
        kc = _RotatableKeyClient(key_obj)

        for bad_interval in (0, -1.0, True, float("nan"), float("inf")):
            with self.assertRaisesRegex(ValueError, "refresh_interval_seconds"):
                AzureKeyVaultSigner(
                    key_name="signing",
                    key_client=kc,
                    crypto_client_factory=lambda _k: _FakeCryptoClient(priv),
                    refresh_interval_seconds=bad_interval,  # type: ignore[arg-type]
                )

        with self.assertRaisesRegex(ValueError, "not both"):
            AzureKeyVaultSigner(
                key_name="signing",
                key_client=kc,
                crypto_client=_FakeCryptoClient(priv),
                crypto_client_factory=lambda _k: _FakeCryptoClient(priv),
            )

        with self.assertRaisesRegex(ValueError, "refresh_interval_seconds requires"):
            AzureKeyVaultSigner(
                crypto_client=_FakeCryptoClient(priv),
                key_id=kid,
                public_key=priv.public_key(),
                refresh_interval_seconds=5.0,
            )

        with self.assertRaisesRegex(ValueError, "Injected crypto_client_factory requires"):
            AzureKeyVaultSigner(
                key_name="signing",
                crypto_client_factory=lambda _k: _FakeCryptoClient(priv),
            )

        with self.assertRaisesRegex(ValueError, "Injected crypto_client_factory requires"):
            AzureKeyVaultSigner(
                key_client=kc,
                crypto_client_factory=lambda _k: _FakeCryptoClient(priv),
            )

    async def test_static_signer_reload_returns_false(self) -> None:
        kid, priv, key_obj = _make_kv_key("v1")
        crypto1 = _TrackingCryptoClient(priv)
        s1 = AzureKeyVaultSigner(
            crypto_client=crypto1,
            key_id=kid,
            public_key=priv.public_key(),
        )
        self.assertIsNone(s1.refresh_interval_seconds)
        self.assertFalse(await s1.reload())
        self.assertFalse(await s1.reload(force=True))
        await s1.close()
        self.assertEqual(crypto1.close_count, 0)

        kc = _RotatableKeyClient(key_obj)
        crypto2 = _TrackingCryptoClient(priv)
        s2 = AzureKeyVaultSigner(key_name="signing", key_client=kc, crypto_client=crypto2)
        self.assertFalse(await s2.reload())
        self.assertFalse(await s2.reload(force=True))
        self.assertEqual(len(kc.calls), 1)
        await s2.close()
        self.assertEqual(crypto2.close_count, 0)

    async def test_explicit_reload_rotates_and_closes_idle_client(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        keys_by_id = {kid1: priv1, kid2: priv2}
        created: dict[str, _TrackingCryptoClient] = {}

        def factory(kv_key: Any) -> _TrackingCryptoClient:
            client = _TrackingCryptoClient(keys_by_id[str(kv_key.id)])
            created[str(kv_key.id)] = client
            return client

        kc = _RotatableKeyClient(key1)
        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client_factory=factory,
        )
        self.assertEqual(signer.key_id, kid1)
        digest = hashlib.sha256(b"entry").digest()
        sig1, ret_kid1, ret_alg1 = await signer.sign_with_metadata(digest)
        self.assertEqual((ret_kid1, ret_alg1), (kid1, "ES256"))
        self.assertTrue(
            verify_es256_signature(
                priv1.public_key(), digest, base64.b64encode(sig1).decode("ascii")
            )
        )

        # Unchanged key version returns False and leaves active client open
        self.assertFalse(await signer.reload())
        self.assertEqual(created[kid1].close_count, 0)
        self.assertNotIn(kid2, created)

        # Rotate to v2 -> closes idle v1 client immediately
        kc.active_key = key2
        self.assertTrue(await signer.reload())
        self.assertEqual(signer.key_id, kid2)
        self.assertEqual(signer.public_key.public_numbers(), priv2.public_key().public_numbers())
        self.assertEqual(created[kid1].close_count, 1)
        self.assertEqual(created[kid2].close_count, 0)

        sig2, ret_kid2, ret_alg2 = await signer.sign_with_metadata(digest)
        self.assertEqual((ret_kid2, ret_alg2), (kid2, "ES256"))
        self.assertTrue(
            verify_es256_signature(
                priv2.public_key(), digest, base64.b64encode(sig2).decode("ascii")
            )
        )
        await signer.close()
        self.assertEqual(created[kid2].close_count, 1)

    async def test_periodic_refresh_throttle_force_and_coalescing(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        kid3, priv3, key3 = _make_kv_key("v3")
        kid4, priv4, key4 = _make_kv_key("v4")
        keys_by_id = {kid1: priv1, kid2: priv2, kid3: priv3, kid4: priv4}
        created: dict[str, _TrackingCryptoClient] = {}
        now = [0.0]

        def factory(kv_key: Any) -> _TrackingCryptoClient:
            client = _TrackingCryptoClient(keys_by_id[str(kv_key.id)])
            created[str(kv_key.id)] = client
            return client

        kc = _RotatableKeyClient(key1)
        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client_factory=factory,
            refresh_interval_seconds=10.0,
            clock=lambda: now[0],
        )
        self.assertEqual(signer.refresh_interval_seconds, 10.0)
        self.assertEqual(len(kc.calls), 1)
        digest = hashlib.sha256(b"periodic").digest()

        # Before interval elapses, sign does not poll Key Vault
        now[0] = 5.0
        kc.active_key = key2
        sig1 = await signer.sign(digest)
        self.assertEqual(len(kc.calls), 1)
        self.assertEqual(signer.key_id, kid1)
        self.assertTrue(
            verify_es256_signature(
                priv1.public_key(), digest, base64.b64encode(sig1).decode("ascii")
            )
        )

        # At interval boundary, sign auto-rotates to v2
        now[0] = 10.0
        sig2 = await signer.sign(digest)
        self.assertEqual(len(kc.calls), 2)
        self.assertEqual(signer.key_id, kid2)
        self.assertEqual(created[kid1].close_count, 1)
        self.assertTrue(
            verify_es256_signature(
                priv2.public_key(), digest, base64.b64encode(sig2).decode("ascii")
            )
        )

        # Throttled reload skips polling; force=True bypasses throttle
        kc.active_key = key3
        now[0] = 12.0
        self.assertFalse(await signer.reload(force=False))
        self.assertEqual(len(kc.calls), 2)
        self.assertTrue(await signer.reload(force=True))
        self.assertEqual(len(kc.calls), 3)
        self.assertEqual(signer.key_id, kid3)
        self.assertEqual(created[kid2].close_count, 1)

        # Concurrent reloads after interval coalesce under _refresh_lock
        kc.active_key = key4
        now[0] = 25.0

        async with signer._refresh_lock:
            t1 = asyncio.create_task(signer.reload(force=False))
            t2 = asyncio.create_task(signer.reload(force=False))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
        r1, r2 = await asyncio.gather(t1, t2)
        self.assertEqual(sorted([r1, r2]), [False, True])
        self.assertEqual(len(kc.calls), 4)
        self.assertEqual(signer.key_id, kid4)
        await signer.close()
        self.assertEqual(created[kid4].close_count, 1)

    async def test_reload_fail_safe_keeps_active_key(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        created: list[_TrackingCryptoClient] = []

        def factory(kv_key: Any) -> _TrackingCryptoClient:
            client = _TrackingCryptoClient(priv1)
            created.append(client)
            return client

        kc = _RotatableKeyClient(key1)
        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client_factory=factory,
        )

        # Outage during reload logs warning and retains active v1
        kc.error = RuntimeError("kv unavailable")
        with self.assertLogs("dapr_ledger.azure", level="WARNING") as cm:
            self.assertFalse(await signer.reload(force=True))
        self.assertIn("Failed refreshing Azure Key Vault signing key", cm.output[0])
        self.assertEqual(signer.key_id, kid1)
        self.assertEqual(created[0].close_count, 0)

        # Invalid non-P-256 key logs warning and retains active v1
        kc.error = None
        kc.active_key = SimpleNamespace(
            id="https://my-vault.vault.azure.net/keys/signing/bad",
            key=SimpleNamespace(kty="RSA"),
        )
        with self.assertLogs("dapr_ledger.azure", level="WARNING") as cm:
            self.assertFalse(await signer.reload(force=True))
        self.assertIn("Failed refreshing Azure Key Vault signing key", cm.output[0])
        self.assertEqual(signer.key_id, kid1)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].close_count, 0)

        digest = hashlib.sha256(b"still-works").digest()
        sig, ret_kid, _ = await signer.sign_with_metadata(digest)
        self.assertEqual(ret_kid, kid1)
        self.assertTrue(
            verify_es256_signature(
                priv1.public_key(), digest, base64.b64encode(sig).decode("ascii")
            )
        )
        await signer.close()

    async def test_concurrent_rotation_no_tearing_and_deferred_close(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        kid3, priv3, key3 = _make_kv_key("v3")
        keys_by_id = {kid1: priv1, kid2: priv2, kid3: priv3}
        created: dict[str, _TrackingCryptoClient] = {}
        entered1 = threading.Event()
        release1 = threading.Event()
        lock1 = threading.Lock()
        count1 = [0]
        entered2 = threading.Event()
        release2 = threading.Event()

        def factory(kv_key: Any) -> _TrackingCryptoClient:
            kid = str(kv_key.id)
            if kid == kid1:
                client = _TrackingCryptoClient(
                    keys_by_id[kid],
                    on_sign_entered=entered1,
                    release_sign=release1,
                    entered_count_lock=lock1,
                    entered_counter=count1,
                )
            elif kid == kid2:
                client = _TrackingCryptoClient(
                    keys_by_id[kid],
                    on_sign_entered=entered2,
                    release_sign=release2,
                )
            else:
                client = _TrackingCryptoClient(keys_by_id[kid])
            created[kid] = client
            return client

        kc = _RotatableKeyClient(key1)
        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client_factory=factory,
        )
        digest = hashlib.sha256(b"race").digest()

        # Start two in-flight signs on v1, rotate to v2 while both are blocked
        s1a = asyncio.create_task(signer.sign_with_metadata(digest))
        s1b = asyncio.create_task(signer.sign_with_metadata(digest))
        s2: asyncio.Task[tuple[bytes, str, str]] | None = None
        try:
            async with asyncio.timeout(5.0):
                while True:
                    with lock1:
                        if count1[0] >= 2:
                            break
                    for task in (s1a, s1b):
                        if task.done():
                            await task
                    await asyncio.sleep(0.005)

            kc.active_key = key2
            self.assertTrue(await signer.reload(force=True))
            self.assertEqual(signer.key_id, kid2)
            self.assertEqual(created[kid1].close_count, 0)

            release1.set()
            (sig_a, ret_kid_a, alg_a), (sig_b, ret_kid_b, alg_b) = await asyncio.gather(s1a, s1b)
            for sig, ret_kid, alg in ((sig_a, ret_kid_a, alg_a), (sig_b, ret_kid_b, alg_b)):
                self.assertEqual((ret_kid, alg), (kid1, "ES256"))
                b64 = base64.b64encode(sig).decode("ascii")
                self.assertTrue(verify_es256_signature(priv1.public_key(), digest, b64))
                self.assertFalse(verify_es256_signature(priv2.public_key(), digest, b64))
            self.assertEqual(created[kid1].close_count, 1)

            # close() while retired state v2 is still in flight closes it once without double-close
            s2 = asyncio.create_task(signer.sign_with_metadata(digest))
            self.assertTrue(await asyncio.to_thread(entered2.wait, 5.0))
            kc.active_key = key3
            self.assertTrue(await signer.reload(force=True))
            self.assertEqual(created[kid2].close_count, 0)

            await signer.close()
            self.assertEqual(created[kid2].close_count, 1)
            self.assertEqual(created[kid3].close_count, 1)

            release2.set()
            sig2, ret_kid2, _ = await s2
            self.assertEqual(ret_kid2, kid2)
            self.assertTrue(
                verify_es256_signature(
                    priv2.public_key(), digest, base64.b64encode(sig2).decode("ascii")
                )
            )
            self.assertEqual(created[kid2].close_count, 1)
        finally:
            release1.set()
            release2.set()
            await asyncio.gather(
                s1a, s1b, *([s2] if s2 is not None else []), return_exceptions=True
            )

    async def test_production_signer_reload_path(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        keys_by_id = {kid1: priv1, kid2: priv2}
        events: list[str] = []
        active = [key1]
        now = [0.0]

        class _OwnedCred:
            def close(self) -> None:
                events.append("cred")

        class _OwnedKC:
            def __init__(self, *, vault_url: str, credential: Any) -> None:
                self.vault_url = vault_url

            def get_key(self, _name: str) -> Any:
                return active[0]

            def close(self) -> None:
                events.append("key_client")

        class _OwnedCC(_FakeCryptoClient):
            def __init__(self, key: Any, *, credential: Any) -> None:
                super().__init__(keys_by_id[str(key.id)])
                self.version = str(key.id).rsplit("/", 1)[-1]

            def close(self) -> None:
                events.append(f"crypto:{self.version}")

        fake_tuple = (_OwnedCred, _OwnedKC, _OwnedCC, SimpleNamespace())
        with patch("dapr_ledger.azure._require_azure_keyvault", return_value=fake_tuple):
            signer = AzureKeyVaultSigner(
                "https://my-vault.vault.azure.net",
                "signing",
                refresh_interval_seconds=5.0,
                clock=lambda: now[0],
            )
            self.assertEqual(signer.key_id, kid1)
            digest = hashlib.sha256(b"prod").digest()
            active[0] = key2
            now[0] = 5.0
            sig2, ret_kid2, ret_alg2 = await signer.sign_with_metadata(digest)
            self.assertEqual((ret_kid2, ret_alg2), (kid2, "ES256"))
            self.assertTrue(
                verify_es256_signature(
                    priv2.public_key(), digest, base64.b64encode(sig2).decode("ascii")
                )
            )
            self.assertEqual(events, ["crypto:v1"])
            await signer.close()
            self.assertEqual(events, ["crypto:v1", "crypto:v2", "key_client", "cred"])

    async def test_end_to_end_zero_restart_rotation_with_ledger_and_receiver(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        keys_by_id = {kid1: priv1, kid2: priv2}
        kc = _RotatableKeyClient(key1, by_version={"v1": key1, "v2": key2})
        entered_v2_append = threading.Event()
        release_v2_append = threading.Event()
        created: dict[str, _TrackingCryptoClient] = {}
        arm_block = [False]

        def factory(kv_key: Any) -> _TrackingCryptoClient:
            kid = str(kv_key.id)

            class _GatedCrypto(_TrackingCryptoClient):
                def sign(self, algorithm: Any, digest: bytes) -> Any:
                    if kid == kid1 and arm_block[0]:
                        entered_v2_append.set()
                        release_v2_append.wait(timeout=5.0)
                    return _FakeCryptoClient.sign(self, algorithm, digest)

            client = _GatedCrypto(keys_by_id[kid])
            created[kid] = client
            return client

        signer = AzureKeyVaultSigner(
            key_name="signing",
            key_client=kc,
            crypto_client_factory=factory,
        )
        resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["my-vault.vault.azure.net"],
            allowed_key_names=["signing"],
            key_client_factory=lambda _url: kc,
        )
        policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "orders": AppAllowlistEntry(
                        ledgers=["orders_ledger"],
                        key_ids=[kid1, kid2],
                    )
                }
            )
        )
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="orders",
            ledger_id="orders_ledger",
            stream_key="order_id",
            storage=InMemoryLedgerStorage(),
            signer=signer,
            publisher=pub,
            key_resolver=resolver,
            allowed_key_ids=[kid1, kid2],
        )
        receiver = CheckpointReceiver(
            storage=InMemoryCheckpointStorage(),
            key_resolver=resolver,
            policy=policy,
        )

        # v1 signed with key v1
        e1 = await ledger.append({"order_id": "ord-1", "step": 1}, actor="svc", notes="one")
        self.assertEqual(e1.key_id, kid1)

        # v2 starts signing on v1 while signer rotates in-place to v2 (must not tear key_id)
        arm_block[0] = True
        append_task = asyncio.create_task(
            ledger.append({"order_id": "ord-1", "step": 2}, actor="svc", notes="two")
        )
        self.assertTrue(await asyncio.to_thread(entered_v2_append.wait, 5.0))
        kc.active_key = key2
        self.assertTrue(await signer.reload(force=True))
        self.assertEqual(created[kid1].close_count, 0)
        release_v2_append.set()
        e2 = await append_task
        self.assertEqual(e2.key_id, kid1)
        self.assertEqual(created[kid1].close_count, 1)

        # v3 signed with key v2 on the exact same Ledger instance
        e3 = await ledger.append({"order_id": "ord-1", "step": 3}, actor="svc", notes="three")
        self.assertEqual(e3.key_id, kid2)

        self.assertTrue(await ledger.flush())
        self.assertEqual(len(pub.events), 3)
        for ev in pub.events:
            res = await receiver.process_raw_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS", res.detail)

        history = await ledger.get_history("ord-1")
        self.assertEqual([e.key_id for e in history], [kid1, kid1, kid2])

        snap = await ledger.create_snapshot("ord-1")
        assert snap is not None
        self.assertEqual(snap.key_id, kid2)
        snap_check = await verify_stream_snapshot(
            snap,
            key_resolver=resolver,
            expected_app_id="orders",
            expected_ledger_id="orders_ledger",
            expected_stream_key="ord-1",
            allowed_key_ids=[kid1, kid2],
        )
        self.assertTrue(snap_check.is_valid)

        await ledger.publish_head_attestation()
        self.assertEqual(len(pub.attestations), 1)
        self.assertEqual(pub.attestations[0].key_id, kid2)
        att_res = await receiver.process_head_attestation(
            pub.attestations[0].model_dump(mode="json")
        )
        self.assertEqual(att_res.action, "SUCCESS", att_res.detail)

        await signer.close()
        await resolver.close()

    async def test_retired_crypto_close_errors_are_logged_not_raised(self) -> None:
        kid1, priv1, key1 = _make_kv_key("v1")
        kid2, priv2, key2 = _make_kv_key("v2")
        kid3, priv3, key3 = _make_kv_key("v3")
        keys_by_id = {kid1: priv1, kid2: priv2, kid3: priv3}
        entered = threading.Event()
        release = threading.Event()

        class _FailingCloseCrypto(_TrackingCryptoClient):
            def close(self) -> None:
                self.close_count += 1
                raise OSError(f"close boom {self.close_count}")

        def factory(kv_key: Any) -> _FailingCloseCrypto:
            kid = str(kv_key.id)
            if kid == kid2:
                return _FailingCloseCrypto(
                    keys_by_id[kid], on_sign_entered=entered, release_sign=release
                )
            return _FailingCloseCrypto(keys_by_id[kid])

        kc = _RotatableKeyClient(key1)
        signer = AzureKeyVaultSigner(
            key_name="signing", key_client=kc, crypto_client_factory=factory
        )

        # reload() logs retired-client close error and still returns True
        kc.active_key = key2
        with self.assertLogs("dapr_ledger.azure", level="WARNING") as cm:
            self.assertTrue(await signer.reload(force=True))
        self.assertEqual(signer.key_id, kid2)
        self.assertTrue(any("close boom" in msg for msg in cm.output))

        # In-flight sign_with_metadata() logs retired-client close error and returns valid signature
        digest = hashlib.sha256(b"keep-sig").digest()
        task = asyncio.create_task(signer.sign_with_metadata(digest))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 5.0))
            kc.active_key = key3
            self.assertTrue(await signer.reload(force=True))
            release.set()
            with self.assertLogs("dapr_ledger.azure", level="WARNING") as cm2:
                sig, ret_kid, alg = await task
            self.assertEqual((ret_kid, alg), (kid2, "ES256"))
            self.assertTrue(
                verify_es256_signature(
                    priv2.public_key(), digest, base64.b64encode(sig).decode("ascii")
                )
            )
            self.assertTrue(any("close boom" in msg for msg in cm2.output))
        finally:
            release.set()
            await asyncio.gather(task, return_exceptions=True)

    async def test_blob_incident_pagination_downloads_only_requested_page(self) -> None:
        downloads: list[str] = []

        async def on_download(container: str, name: str) -> None:
            if container == "incidents":
                downloads.append(name)

        svc = _FakeBlobServiceClient(on_download=on_download)
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()
        for i in range(6):
            await storage.put_incident(
                SecurityIncident(
                    incident_id=f"inc-{i:02d}",
                    detected_at=f"2026-12-0{i + 1}T00:00:00Z",
                    reason=f"r-{i}",
                    app_id="app-a" if i % 2 == 0 else "app-b",
                    ledger_id="l1",
                    stream_key=f"s{i % 3}",
                    halted=(i % 2 == 0),
                    raw_event={},
                )
            )
        # Legacy incident without metadata is hydrated once and cached
        legacy_inc = SecurityIncident(
            incident_id="inc-legacy",
            detected_at="2026-12-09T00:00:00Z",
            reason="legacy",
            app_id="app-a",
            ledger_id="l1",
            stream_key="s0",
            halted=True,
            raw_event={},
        )
        svc.containers["incidents"]["incidents/2026-12-09T00-00-00Z_inc-legacy.json"] = (
            legacy_inc.model_dump_json().encode("utf-8")
        )
        svc.containers["incidents"]["incidents/2026-12-08T00-00-00Z_inc-bad.json"] = b"{bad"
        svc.containers["incidents"]["incidents/2026-12-00T00-00-00Z_inc-bad-old.json"] = b"{bad"
        # Unfiltered page fetches only limit=2 blobs
        from dapr_ledger._internal import validate_incident_query

        downloads.clear()
        page1 = await storage.query_incidents(validate_incident_query(limit=2, offset=0))
        self.assertEqual([i.incident_id for i in page1.items], ["inc-legacy", "inc-05"])
        self.assertEqual(page1.total, 8)
        self.assertEqual(len(downloads), 3)  # inc-bad skipped, next blob fetched to fill page

        # Filtered query hydrates inc-legacy + inc-bad-old (inc-bad is already tombstoned)
        downloads.clear()
        filtered = await storage.query_incidents(validate_incident_query(app_id="app-a", limit=2))
        self.assertEqual([i.incident_id for i in filtered.items], ["inc-legacy", "inc-04"])
        self.assertEqual(filtered.total, 4)
        self.assertEqual(len(downloads), 4)  # 2 legacy hydrates + 2 page blobs

        # Repeat filtered query hits legacy cache (downloads only the 2 page blobs)
        downloads.clear()
        filtered2 = await storage.query_incidents(validate_incident_query(app_id="app-a", limit=2))
        self.assertEqual([i.incident_id for i in filtered2.items], ["inc-legacy", "inc-04"])
        self.assertEqual(len(downloads), 2)

        # list_blobs_with_metadata wraps unexpected errors into StorageUnavailableError
        class _BrokenMetaContainer:
            async def list_blobs(self, **_kw: Any):
                raise RuntimeError("meta boom")
                yield  # pragma: no cover

        with (
            patch.object(svc, "get_container_client", return_value=_BrokenMetaContainer()),
            self.assertRaisesRegex(StorageUnavailableError, "Failed listing incidents: meta boom"),
        ):
            await storage.query_incidents(validate_incident_query(limit=2))

    async def test_blob_incident_oversized_metadata_omits_headers_and_writes_halt(self) -> None:
        from dapr_ledger._internal import validate_incident_query

        svc = _FakeBlobServiceClient()
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()

        emoji_256 = "\U0001f680" * 256
        inc_emoji = SecurityIncident(
            incident_id="inc-emoji",
            detected_at="2026-12-10T00:00:00Z",
            reason="emoji",
            app_id=emoji_256,
            ledger_id=emoji_256,
            stream_key=emoji_256,
            halted=False,
            raw_event={},
        )
        inc_halted = SecurityIncident(
            incident_id="inc-halt-emoji",
            detected_at="2026-12-11T00:00:00Z",
            reason="halt-oversized",
            app_id=emoji_256,
            ledger_id=emoji_256,
            stream_key=emoji_256,
            halted=True,
            raw_event={},
        )
        await storage.put_incident(inc_emoji)
        await storage.put_incident(inc_halted)

        # Oversized blobs stored without metadata
        for inc in (inc_emoji, inc_halted):
            key = f"incidents/{inc.detected_at.replace(':', '-')}_{inc.incident_id}.json"
            self.assertNotIn(("incidents", key), svc.metadata)

        # Halt marker written normally
        halt = await storage.get_halt(emoji_256, emoji_256, emoji_256)
        self.assertEqual(halt, inc_halted)

        # Unfiltered and filtered queries return oversized incidents
        unfiltered = await storage.query_incidents(validate_incident_query(limit=10))
        self.assertEqual(
            [i.incident_id for i in unfiltered.items],
            [inc_halted.incident_id, "inc-emoji"],
        )
        filtered = await storage.query_incidents(validate_incident_query(halted=True, limit=10))
        self.assertEqual([i.incident_id for i in filtered.items], [inc_halted.incident_id])

    async def test_blob_incident_space_separated_legacy_and_metadata_tombstone(self) -> None:
        from dapr_ledger._internal import validate_incident_query

        downloads: list[str] = []

        async def on_download(container: str, name: str) -> None:
            if container == "incidents":
                downloads.append(name)

        svc = _FakeBlobServiceClient(on_download=on_download)
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()

        # Legacy space-separated metadata-less blobs + mixed metadata-bearing entry
        leg1 = SecurityIncident(
            incident_id="leg-1", detected_at="2026-12-01 12:00:01Z", reason="l1", raw_event={}
        )
        leg2 = SecurityIncident(
            incident_id="leg-2", detected_at="2026-12-03 12:00:03Z", reason="l2", raw_event={}
        )
        mid = SecurityIncident(
            incident_id="mid-meta",
            detected_at="2026-12-02T12:00:02Z",
            reason="mid",
            app_id="app-m",
            ledger_id="l1",
            stream_key="s1",
            halted=False,
            raw_event={},
        )
        for inc in (leg1, leg2):
            svc.containers["incidents"][
                f"incidents/{inc.detected_at.replace(':', '-')}_{inc.incident_id}.json"
            ] = inc.model_dump_json().encode("utf-8")
        await storage.put_incident(mid)

        seen: list[str] = []
        cursor: str | None = None
        for _ in range(5):
            page = await storage.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            seen.extend(i.incident_id for i in page.items)
            if not page.has_more:
                break
            cursor = page.next_cursor
        self.assertEqual(seen, ["leg-2", "mid-meta", "leg-1"])

        # Corrupt blob WITH valid inc_v=1 metadata is tombstoned on page 1 and omitted on page 2
        svc2 = _FakeBlobServiceClient(on_download=on_download)
        st2 = AzureBlobCheckpointStorage(blob_service_client=svc2)
        await st2.ensure_containers()
        good = SecurityIncident(
            incident_id="good",
            detected_at="2026-12-01T00:00:00Z",
            reason="ok",
            app_id="app-1",
            ledger_id="l1",
            stream_key="s1",
            halted=False,
            raw_event={},
        )
        await st2.put_incident(good)
        bad_key = "incidents/2026-12-02T00-00-00Z_bad-meta.json"
        svc2.containers["incidents"][bad_key] = b"{corrupt"
        svc2.metadata[("incidents", bad_key)] = {
            "inc_v": "1",
            "inc_dt": "2026-12-02T00:00:00Z",
            "inc_id": "bad-meta",
            "inc_h": "0",
        }
        downloads.clear()
        with self.assertLogs("dapr_ledger.azure", level="WARNING"):
            p0 = await st2.query_incidents(validate_incident_query(limit=1, offset=0))
        self.assertEqual([i.incident_id for i in p0.items], ["good"])
        self.assertEqual(p0.total, 1)
        self.assertFalse(p0.has_more)
        self.assertEqual(len(downloads), 2)

        downloads.clear()
        p1 = await st2.query_incidents(validate_incident_query(limit=1, offset=1))
        self.assertEqual(p1.items, [])
        self.assertEqual(p1.total, 1)
        self.assertFalse(p1.has_more)
        self.assertEqual(downloads, [])

    async def test_incident_tombstone_recovers_after_ttl(self) -> None:
        from dapr_ledger._internal import INCIDENT_TOMBSTONE_TTL_SECONDS, validate_incident_query

        svc = _FakeBlobServiceClient()
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()
        repaired_key = "incidents/2026-12-02T00-00-00Z_bad-ttl.json"
        svc.containers["incidents"][repaired_key] = b"{corrupt"
        svc.metadata[("incidents", repaired_key)] = {
            "inc_v": "1",
            "inc_dt": "2026-12-02T00:00:00Z",
            "inc_id": "bad-ttl",
            "inc_h": "0",
        }
        now = [500.0]
        with unittest.mock.patch(
            "dapr_ledger._internal.time.monotonic", side_effect=lambda: now[0]
        ):
            with self.assertLogs("dapr_ledger.azure", level="WARNING"):
                p_bad = await storage.query_incidents(validate_incident_query(limit=10))
            self.assertEqual(p_bad.items, [])

            repaired = SecurityIncident(
                incident_id="bad-ttl",
                detected_at="2026-12-02T00:00:00Z",
                reason="repaired",
                app_id="app-1",
                ledger_id="l1",
                stream_key="s1",
                halted=False,
                raw_event={},
            )
            svc.containers["incidents"][repaired_key] = repaired.model_dump_json().encode("utf-8")

            p_cached = await storage.query_incidents(validate_incident_query(limit=10))
            self.assertEqual(p_cached.items, [])

            now[0] += INCIDENT_TOMBSTONE_TTL_SECONDS + 1.0
            p_recovered = await storage.query_incidents(validate_incident_query(limit=10))
        self.assertEqual([i.incident_id for i in p_recovered.items], ["bad-ttl"])

    async def test_cold_hyphenated_timestamp_pagination_avoids_exact_key_hydration(self) -> None:
        from dapr_ledger._internal import validate_incident_query

        downloads: list[str] = []

        async def on_download(container: str, name: str) -> None:
            if container == "incidents":
                downloads.append(name)

        svc = _FakeBlobServiceClient(on_download=on_download)
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()

        inc_hyphen = SecurityIncident(
            incident_id="inc-hyphen",
            detected_at="2026-12-01T12-59-00Z",
            reason="hyphen",
            raw_event={},
        )
        inc_colon = SecurityIncident(
            incident_id="inc-colon",
            detected_at="2026-12-01T12:00:00Z",
            reason="colon",
            raw_event={},
        )
        for inc in (inc_colon, inc_hyphen):
            key = f"incidents/{inc.detected_at.replace(':', '-')}_{inc.incident_id}.json"
            svc.containers["incidents"][key] = inc.model_dump_json().encode("utf-8")

        downloads.clear()
        page1 = await storage.query_incidents(validate_incident_query(limit=1))
        self.assertEqual(
            [(i.incident_id, i.detected_at) for i in page1.items],
            [("inc-hyphen", "2026-12-01T12-59-00Z")],
        )
        self.assertTrue(page1.has_more)
        self.assertEqual(len(downloads), 1)

        downloads.clear()
        page2 = await storage.query_incidents(
            validate_incident_query(limit=1, cursor=page1.next_cursor)
        )
        self.assertEqual(
            [(i.incident_id, i.detected_at) for i in page2.items],
            [("inc-colon", "2026-12-01T12:00:00Z")],
        )
        self.assertFalse(page2.has_more)
        self.assertEqual(len(downloads), 1)

    async def test_cold_separator_ambiguous_key_hydration_and_cursor_pagination(self) -> None:
        from dapr_ledger._internal import validate_incident_query
        from dapr_ledger.storage import incident_blob_name

        downloads: list[str] = []

        async def on_download(container: str, name: str) -> None:
            if container == "incidents":
                downloads.append(name)

        svc = _FakeBlobServiceClient(on_download=on_download)
        storage = AzureBlobCheckpointStorage(blob_service_client=svc)
        await storage.ensure_containers()

        inc_a = SecurityIncident(
            incident_id="a",
            detected_at="2026-12-01T12:00:00Z_extra",
            reason="ambiguous",
            raw_event={},
        )
        inc_z = SecurityIncident(
            incident_id="z",
            detected_at="2026-12-01T12:00:00Z",
            reason="canonical-z",
            raw_event={},
        )
        inc_b = SecurityIncident(
            incident_id="b",
            detected_at="2026-12-01T12:00:00Z",
            reason="canonical-b",
            raw_event={},
        )
        key_a = incident_blob_name(inc_a.detected_at, inc_a.incident_id)
        key_z = incident_blob_name(inc_z.detected_at, inc_z.incident_id)
        key_b = incident_blob_name(inc_b.detected_at, inc_b.incident_id)
        for inc, key in ((inc_a, key_a), (inc_z, key_z), (inc_b, key_b)):
            svc.containers["incidents"][key] = inc.model_dump_json().encode("utf-8")

        seen: list[str] = []
        cursor: str | None = None
        for page_idx in range(3):
            downloads.clear()
            page = await storage.query_incidents(validate_incident_query(limit=1, cursor=cursor))
            self.assertEqual(len(page.items), 1)
            seen.append(page.items[0].incident_id)
            if page_idx == 0:
                self.assertEqual(downloads, [key_a, key_a])
                self.assertNotIn(key_z, downloads)
                self.assertNotIn(key_b, downloads)
            if page_idx < 2:
                self.assertTrue(page.has_more)
                self.assertIsNotNone(page.next_cursor)
            else:
                self.assertFalse(page.has_more)
                self.assertIsNone(page.next_cursor)
            cursor = page.next_cursor

        self.assertEqual(seen, ["a", "z", "b"])


class TestAzureBlobOps(unittest.IsolatedAsyncioTestCase):
    async def test_delete_walk_and_lock_blob(self) -> None:
        from datetime import UTC, datetime

        from _fake_azure import ResourceModifiedError

        svc = _FakeBlobServiceClient(
            containers={
                "c1": {
                    "app/l1/s1/0001.json": b"one",
                    "app/l1/s2/0001.json": b"two",
                    "app/l2/s1/0001.json": b"three",
                    "app/root.json": b"root",
                }
            }
        )
        svc.last_modified[("c1", "app/root.json")] = datetime(2027, 1, 1, tzinfo=UTC)
        client = AzureBlobClient(blob_service_client=svc)

        # delete_blob: existing, missing ignored, missing raised, unexpected error.
        self.assertTrue(await client.delete_blob("c1", "app/root.json"))
        self.assertFalse(await client.delete_blob("c1", "app/root.json"))
        with self.assertRaises(StorageUnavailableError):
            await client.delete_blob("c1", "app/root.json", ignore_missing=False)
        svc.fail_next = RuntimeError("net down")
        with self.assertRaises(StorageUnavailableError):
            await client.delete_blob("c1", "app/l1/s1/0001.json")

        # walk_prefix via walk_blobs (with truncation and duplicate prefix handling).
        svc.containers["c1"]["app/root.json"] = b"root"
        svc.containers["c1"]["app/none.json"] = b"n"
        svc.containers["c1"]["app/str.json"] = b"s"
        svc.last_modified[("c1", "app/str.json")] = "2027-01-02"
        prefixes, blobs, truncated = await client.walk_prefix("c1", "app/", limit=10)
        self.assertEqual(prefixes, ["app/l1/", "app/l2/"])
        self.assertEqual(len(blobs), 3)
        by_name = {b["name"]: b for b in blobs}
        self.assertEqual(by_name["app/root.json"]["size"], 4)
        self.assertEqual(by_name["app/root.json"]["last_modified"], "2027-01-01T00:00:00+00:00")
        self.assertIsNone(by_name["app/none.json"]["last_modified"])
        self.assertEqual(by_name["app/str.json"]["last_modified"], "2027-01-02")
        self.assertFalse(truncated)

        p_lim, b_lim, trunc_lim = await client.walk_prefix("c1", "app/", limit=2)
        self.assertEqual(p_lim, ["app/l1/", "app/l2/"])
        self.assertEqual(b_lim, [])
        self.assertTrue(trunc_lim)

        p_lim1, _, trunc_lim1 = await client.walk_prefix("c1", "app/", limit=1)
        self.assertEqual(p_lim1, ["app/l1/"])
        self.assertTrue(trunc_lim1)

        with self.assertRaises(ValueError):
            await client.walk_prefix("c1", "app/", limit=0)

        # walk_prefix fallback when container lacks walk_blobs.
        orig_get_cc = svc.get_container_client

        class _NoWalkCC:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            async def list_blobs(self, **kw: Any) -> Any:
                async for item in self._inner.list_blobs(**kw):
                    yield item

        with patch.object(
            svc, "get_container_client", side_effect=lambda n: _NoWalkCC(orig_get_cc(n))
        ):
            fp, fb, ft = await client.walk_prefix("c1", "app/", limit=10)
            self.assertEqual(fp, ["app/l1/", "app/l2/"])
            self.assertEqual(
                [b["name"] for b in fb], ["app/none.json", "app/root.json", "app/str.json"]
            )
            self.assertFalse(ft)
            _, _, ft2 = await client.walk_prefix("c1", "app/", limit=1)
            self.assertTrue(ft2)
            _, _, ft3 = await client.walk_prefix("c1", "app/", limit=2)
            self.assertTrue(ft3)

        # Missing container returns empty or raises when ignore_missing_container=False.
        class _MissingCC:
            async def walk_blobs(self, **_kw: Any) -> Any:
                raise ResourceNotFoundError("no container")
                yield  # pragma: no cover

        with patch.object(svc, "get_container_client", return_value=_MissingCC()):
            self.assertEqual(await client.walk_prefix("missing"), ([], [], False))
            with self.assertRaises(StorageUnavailableError):
                await client.walk_prefix("missing", ignore_missing_container=False)

        # Advisory lock blob acquire, contention, renew, expiry, bad JSON, release.
        with self.assertRaises(ValueError):
            await client.try_acquire_lock_blob("c1", "locks/l1", "   ")
        self.assertTrue(await client.try_acquire_lock_blob("c1", "locks/l1", "owner-a", now=100.0))
        self.assertFalse(await client.try_acquire_lock_blob("c1", "locks/l1", "owner-b", now=110.0))
        self.assertTrue(await client.try_acquire_lock_blob("c1", "locks/l1", "owner-a", now=110.0))
        self.assertTrue(await client.try_acquire_lock_blob("c1", "locks/l1", "owner-b", now=300.0))

        # ETag conflict on acquire returns False.
        with patch.object(
            client, "upload_blob_with_etag", side_effect=PreconditionFailedError("etag")
        ):
            self.assertFalse(
                await client.try_acquire_lock_blob("c1", "locks/l2", "owner-a", now=1.0)
            )

        # Release: non-owner is no-op, missing is no-op, bad JSON is no-op, owner deletes.
        await client.release_lock_blob("c1", "locks/missing", "owner-a")
        await client.release_lock_blob("c1", "locks/l1", "owner-a")
        self.assertIn("locks/l1", svc.containers["c1"])
        svc.containers["c1"]["locks/bad"] = b"{not-json"
        self.assertTrue(await client.try_acquire_lock_blob("c1", "locks/bad", "owner-x", now=1.0))
        svc.containers["c1"]["locks/bad2"] = b"{not-json"
        await client.release_lock_blob("c1", "locks/bad2", "owner-x")
        await client.release_lock_blob("c1", "locks/l1", "owner-b")
        self.assertNotIn("locks/l1", svc.containers["c1"])

        # Release with None etag or conflict vs unexpected error.
        svc.containers["c1"]["locks/noetag"] = b'{"owner": "owner-a"}'
        with patch.object(
            client, "download_blob_with_etag", return_value=(b'{"owner":"owner-a"}', None)
        ):
            await client.release_lock_blob("c1", "locks/noetag", "owner-a")
        svc.containers["c1"]["locks/conf"] = b'{"owner": "owner-a"}'
        with patch.object(
            _FakeBlobClient, "delete_blob", side_effect=ResourceModifiedError("race")
        ):
            await client.release_lock_blob("c1", "locks/conf", "owner-a")
        with patch.object(_FakeBlobClient, "delete_blob", side_effect=RuntimeError("fatal")):
            with self.assertRaises(StorageUnavailableError):
                await client.release_lock_blob("c1", "locks/conf", "owner-a")


if __name__ == "__main__":
    unittest.main()
