from __future__ import annotations

import base64
import hashlib
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger.azure import (  # noqa: E402
    AzureBlobCheckpointStorage,
    AzureKeyVaultKeyResolver,
    AzureKeyVaultSigner,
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


if __name__ == "__main__":
    unittest.main()
