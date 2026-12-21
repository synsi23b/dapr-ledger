from __future__ import annotations

import asyncio
import base64
import hashlib
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger._internal import close_resource, close_resources  # noqa: E402
from dapr_ledger.azure import (  # noqa: E402
    AzureBlobCheckpointStorage,
    AzureKeyVaultKeyResolver,
    AzureKeyVaultSigner,
    _close_on_init_error,
    _if_not_modified_match_condition,
    _is_azure_error,
    _jwk_to_ec_public_key,
    _require_azure_keyvault,
)
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    KeyNotFoundError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (  # noqa: E402
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.verification import verify_es256_signature  # noqa: E402


class ResourceNotFoundError(Exception):
    pass


class ResourceExistsError(Exception):
    pass


class ResourceModifiedError(Exception):
    pass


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


class _FakeDownloadStream:
    def __init__(self, data: bytes, etag: str) -> None:
        self._data = data
        self.properties = SimpleNamespace(etag=etag)

    async def readall(self) -> bytes:
        return self._data


class _FakeBlobClient:
    def __init__(self, service: _FakeBlobServiceClient, container: str, name: str) -> None:
        self._service = service
        self._container = container
        self._name = name

    async def download_blob(self) -> _FakeDownloadStream:
        if self._service.fail_next is not None:
            err = self._service.fail_next
            self._service.fail_next = None
            raise err
        bucket = self._service.containers.get(self._container, {})
        if self._name not in bucket:
            raise ResourceNotFoundError(self._name)
        data, etag = bucket[self._name]
        return _FakeDownloadStream(data, etag)

    async def upload_blob(
        self,
        data: bytes,
        *,
        overwrite: bool = False,
        if_none_match: str | None = None,
        etag: str | None = None,
        match_condition: Any = None,
    ) -> dict[str, str]:
        if self._service.fail_next is not None:
            err = self._service.fail_next
            self._service.fail_next = None
            raise err
        bucket = self._service.containers.setdefault(self._container, {})
        existing = bucket.get(self._name)
        if if_none_match == "*" and existing is not None:
            raise ResourceExistsError(self._name)
        if etag is not None:
            if existing is None or existing[1] != etag:
                raise ResourceModifiedError(self._name)
        next_ver = (int(existing[1]) + 1) if existing else 1
        new_etag = str(next_ver)
        bucket[self._name] = (data, new_etag)
        return {"etag": new_etag}


class _FakeContainerClient:
    def __init__(self, service: _FakeBlobServiceClient, name: str) -> None:
        self._service = service
        self._name = name

    async def create_container(self) -> None:
        if self._name in self._service.containers:
            raise ResourceExistsError(self._name)
        self._service.containers[self._name] = {}

    async def list_blobs(self, *, name_starts_with: str = ""):
        bucket = self._service.containers.get(self._name, {})
        for blob_name in sorted(bucket):
            if blob_name.startswith(name_starts_with):
                yield SimpleNamespace(name=blob_name)


class _FakeBlobServiceClient:
    def __init__(self) -> None:
        self.containers: dict[str, dict[str, tuple[bytes, str]]] = {}
        self.closed = False
        self.fail_next: Exception | None = None

    def get_container_client(self, name: str) -> _FakeContainerClient:
        return _FakeContainerClient(self, name)

    def get_blob_client(self, container: str, blob: str) -> _FakeBlobClient:
        return _FakeBlobClient(self, container, blob)

    async def close(self) -> None:
        self.closed = True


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
            self.assertTrue(svc.closed)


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
            self.assertTrue(_is_azure_error(ResourceNotFoundError("x"), "ResourceNotFoundError"))
            self.assertFalse(_is_azure_error(ValueError("x"), "ResourceNotFoundError"))
            self.assertEqual(_if_not_modified_match_condition(), "IfNotModified")

        try:
            from azure.core import MatchConditions
            from azure.core import exceptions as az_exc
        except ImportError:
            self.skipTest("azure-core not installed")
        self.assertTrue(_is_azure_error(az_exc.ResourceNotFoundError("x"), "ResourceNotFoundError"))
        self.assertEqual(_if_not_modified_match_condition(), MatchConditions.IfNotModified)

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

        # ensure_containers propagates non-ResourceExistsError
        class _FailCreateContainer:
            async def create_container(self) -> None:
                raise PermissionError("forbidden")

        with patch.object(svc, "get_container_client", return_value=_FailCreateContainer()):
            with self.assertRaises(PermissionError):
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
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted checkpoint blob"):
            await storage.get_checkpoint("orders", "orders_ledger", "ord-1", 3)
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted checkpoint blob"):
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
        with self.assertRaisesRegex(StorageUnavailableError, "Corrupted halt blob"):
            await storage.get_halt("orders", "orders_ledger", "ord-1")


if __name__ == "__main__":
    unittest.main()
