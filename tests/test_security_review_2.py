from __future__ import annotations

import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    ConcurrentWriteError,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    FileCheckpointStorage,
    Ledger,
    LedgerRollbackError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.azure import (  # noqa: E402
    AzureBlobCheckpointStorage,
    AzureKeyVaultKeyResolver,
    _jwk_to_ec_public_key,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import (  # noqa: E402
    KeyNotFoundError,
    StorageUnavailableError,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import checkpoint_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import (  # noqa: E402
    canonical_attestation_digest,
    verify_chain,
    verify_es256_signature,
)

APP, LEDGER, STREAM = "svc", "cfg", "s1"


def _make_cp(
    version: int, *, ts: str = "2026-12-12T12:00:00Z", stream: str = STREAM
) -> CheckpointRecord:
    return CheckpointRecord(
        entry=LedgerEntryData(
            app_id=APP,
            ledger_id=LEDGER,
            ledger_module_version="0.1.0",
            stream_key=stream,
            version=version,
            actor="alice",
            notes=f"v{version}",
            timestamp=ts,
            prev_hash=None if version == 1 else f"{version - 1:064d}",
            payload={"n": version},
        ),
        entry_hash=f"{version:064d}",
        checkpoint_hash=f"{version + 1000:064d}",
        prev_checkpoint_hash=None if version == 1 else f"{version + 999:064d}",
        start_version=1,
        key_id="kid-1",
        algorithm="ES256",
        signature="c" * 88,
        accepted_at="2026-12-12T12:00:00Z",
    )


class TestSecurityReview2(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.signer = LocalSigner(self.tmp / "k.pem")
        self.storage = InMemoryLedgerStorage()
        self.pub = InMemoryEventPublisher()

    def tearDown(self) -> None:
        dapr_ledger.reset()
        self._tmp.cleanup()

    def _receiver(
        self,
        cp_storage: object | None = None,
        *,
        expected_start_versions: dict[str, int | str] | None = None,
        skew: float = 0.0,
    ) -> CheckpointReceiver:
        return CheckpointReceiver(
            storage=cp_storage or InMemoryCheckpointStorage(),  # type: ignore[arg-type]
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
            policy=AllowlistPolicy(
                AllowlistConfig(
                    apps={APP: AppAllowlistEntry(ledgers=[LEDGER], key_ids=[self.signer.key_id])},
                    expected_start_versions=expected_start_versions or {},
                )
            ),
            attestation_clock_skew_seconds=skew,
        )

    async def test_f1_keyvault_fail_closed_url_canonicalization_and_allowed_key_ids(self) -> None:
        # Fail closed when allowed_vault_hosts is omitted or empty
        with self.assertRaises(ValueError):
            AzureKeyVaultKeyResolver(key_client_factory=lambda _u: None)
        with self.assertRaises(ValueError):
            AzureKeyVaultKeyResolver(allowed_vault_hosts=["  "], key_client_factory=lambda _u: None)

        priv = ec.generate_private_key(ec.SECP256R1())
        nums = priv.public_key().public_numbers()
        jwk = SimpleNamespace(
            kty="EC", crv="P-256", x=nums.x.to_bytes(32, "big"), y=nums.y.to_bytes(32, "big")
        )
        calls: list[tuple[str, str, str | None]] = []

        def _factory(vault_url: str) -> object:
            class _KC:
                def get_key(self, name: str, *, version: str | None = None):
                    calls.append((vault_url, name, version))
                    return SimpleNamespace(id=f"{vault_url}/keys/{name}/{version}", key=jwk)

            return _KC()

        resolver = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["my-vault.vault.azure.net"],
            allowed_key_names=["allowed-key"],
            key_client_factory=_factory,
        )
        # Disallowed key name & malformed URLs rejected before contacting client
        for bad_kid in (
            "https://my-vault.vault.azure.net/keys/other-key/v1",
            "https://my-vault.vault.azure.net/keys/allowed-key/v1?x=1",
            "https://my-vault.vault.azure.net/keys/allowed-key/v1?",
            "https://my-vault.vault.azure.net/keys/allowed-key/v1#frag",
            "https://user@my-vault.vault.azure.net/keys/allowed-key/v1",
            "https://my-vault.vault.azure.net//keys//allowed-key//v1",
            "https://my-vault.vault.azure.net/keys/allowed-key/v1/",
        ):
            with self.assertRaises(KeyNotFoundError, msg=bad_kid):
                await resolver.get_public_key(bad_kid)
        self.assertEqual(calls, [])

        # Canonical cache key deduplicates uppercase host / :443
        await resolver.get_public_key("https://my-vault.vault.azure.net/keys/allowed-key/v1")
        await resolver.get_public_key("https://MY-VAULT.VAULT.AZURE.NET:443/keys/allowed-key/v1")
        self.assertEqual(len(calls), 1)

        # create_unsafe() explicitly opts in to arbitrary HTTPS hosts
        unsafe_res = AzureKeyVaultKeyResolver.create_unsafe(key_client_factory=_factory)
        self.assertIsNotNone(
            await unsafe_res.get_public_key("https://other.vault.azure.net/keys/k/v1")
        )

        # Producer-side allowed_key_ids blocks forged/unwanted key before calling key_resolver
        rogue = LocalSigner(self.tmp / "rogue.pem")
        probe_calls: list[str] = []

        class _TrackingResolver:
            def __init__(self) -> None:
                self._inner = LocalPemKeyResolver(
                    inline_pems={
                        self.signer_kid: self.signer_pem,
                        rogue.key_id: rogue.public_pem,
                    }
                )

            signer_kid = self.signer.key_id
            signer_pem = self.signer.public_pem

            async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
                probe_calls.append(key_id)
                return await self._inner.get_public_key(key_id)

        tracker = _TrackingResolver()
        rt = LedgerRuntime.create(
            app_id=APP,
            storage=self.storage,
            signer=rogue,
            publisher=NullPublisher(),
            key_resolver=tracker,
            allowed_key_ids=[self.signer.key_id],
        )
        rogue_led = rt.get_ledger(LEDGER, stream_key="stream_key")
        await rogue_led.append({"x": 1}, actor="mallory", notes="forged", stream_key=STREAM)
        with self.assertRaises(LedgerTamperedError) as ctx:
            await rogue_led.get_latest(STREAM)
        self.assertIn("v1:unauthorized_key_id", ctx.exception.reasons)
        self.assertEqual(probe_calls, [])

        chain_res = await verify_chain(
            await self.storage.get_history(LEDGER, STREAM),
            key_resolver=tracker,
            allowed_key_ids=[self.signer.key_id],
        )
        self.assertEqual(chain_res[0].tamper_reasons, ["unauthorized_key_id"])
        self.assertEqual(probe_calls, [])

    async def test_f2_append_verifies_head_and_rejects_corruption(self) -> None:
        warm = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await warm.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)

        # Tampered head entry_hash on cold pod -> LedgerTamperedError before signing
        self.storage.docs[LEDGER][0]["entry_hash"] = "0" * 64
        cold = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        with self.assertRaises(LedgerTamperedError):
            await cold.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        self.assertEqual(len(self.storage.docs[LEDGER]), 1)

        # Restore v1 and inject an unsigned fake v2 -> warm pod rejects before signing v3
        await warm.append({"n": 1}, actor="a", notes="v1", stream_key="clean")
        self.storage.docs[LEDGER].append(
            {
                "app_id": APP,
                "ledger_id": LEDGER,
                "ledger_module_version": "0.1.0",
                "stream_key": "clean",
                "version": 2,
                "actor": "eve",
                "notes": "fake",
                "timestamp": "2026-12-12T12:00:00Z",
                "prev_hash": self.storage.docs[LEDGER][-1]["entry_hash"],
                "payload": {"n": 99},
                "entry_hash": "f" * 64,
                "key_id": self.signer.key_id,
                "algorithm": "ES256",
                "signature": "AA==",
            }
        )
        with self.assertRaises(LedgerTamperedError):
            await warm.append({"n": 3}, actor="a", notes="v3", stream_key="clean")

        # Corrupted head version=0 / non-int raises LedgerTamperedError
        self.storage.docs[LEDGER].append({"stream_key": "bad0", "version": 0, "entry_hash": "a"})
        with self.assertRaises(LedgerTamperedError):
            await cold.append({"n": 1}, actor="a", notes="v1", stream_key="bad0")

        # Dapr sentinel head raises LedgerTamperedError
        sidecar = FakeDaprSidecar()
        async with DaprStateLedgerStorage("statestore", transport=sidecar.transport()) as dst:
            dled = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=dst,
                signer=self.signer,
                publisher=NullPublisher(),
            )
            await dled.append({"n": 1}, actor="a", notes="v1", stream_key="s")
            sidecar.items[dst._head_key(LEDGER, "s")] = ({"version": "bad", "entry_hash": "x"}, 2)
            with self.assertRaises(LedgerTamperedError):
                await dled.append({"n": 2}, actor="a", notes="v2", stream_key="s")

    async def test_f3_f14_azure_incidents_container_and_credential_close(self) -> None:
        with self.assertRaises(ValueError):
            AzureBlobCheckpointStorage(
                connection_string="UseDevelopmentStorage=true",
                incidents_container="receiver-state",
            )

        written_containers: list[str] = []
        created_containers: list[str] = []
        closed_cred = False

        class _FakeBlob:
            def __init__(
                self, container: str, name: str, store: dict[tuple[str, str], bytes]
            ) -> None:
                self._c, self._n, self._store = container, name, store

            async def upload_blob(self, data: bytes, **_kw: object) -> None:
                written_containers.append(self._c)
                self._store[(self._c, self._n)] = data

            async def download_blob(self):
                data = self._store[(self._c, self._n)]

                class _S:
                    properties = SimpleNamespace(etag="1")

                    async def readall(self) -> bytes:
                        return data

                return _S()

        class _FakeSvc:
            def __init__(self) -> None:
                self.blobs: dict[tuple[str, str], bytes] = {}
                self.closed = False

            def get_container_client(self, name: str):
                blobs = self.blobs

                class _C:
                    async def create_container(self) -> None:
                        created_containers.append(name)

                    async def list_blobs(self, *, name_starts_with: str = ""):
                        for c, b in sorted(blobs):
                            if c == name and b.startswith(name_starts_with):
                                yield SimpleNamespace(name=b)

                return _C()

            def get_blob_client(self, container: str, blob: str):
                return _FakeBlob(container, blob, self.blobs)

            async def close(self) -> None:
                self.closed = True

        svc = _FakeSvc()
        az = AzureBlobCheckpointStorage(
            blob_service_client=svc,
            checkpoints_container="cp",
            incidents_container="inc-worm",
            state_container="state",
        )
        await az.ensure_containers()
        self.assertEqual(created_containers, ["cp", "inc-worm", "state"])
        inc = SecurityIncident(
            incident_id="i1", detected_at="2026-12-12T00:00:00Z", reason="fork", raw_event={}
        )
        await az.put_incident(inc)
        self.assertEqual(written_containers, ["inc-worm"])
        self.assertEqual(await az.list_incidents(), [inc])

        # Corrupted single blob -> StorageUnavailableError; corrupted listing item isolated
        svc.blobs[("cp", checkpoint_blob_name(APP, LEDGER, STREAM, 1))] = b"{corrupt"
        with self.assertRaises(StorageUnavailableError):
            await az.get_checkpoint(APP, LEDGER, STREAM, 1)
        svc.blobs[("inc-worm", "incidents/2026-12-12T00-00-01Z_bad.json")] = b"{corrupt"
        self.assertEqual(await az.list_incidents(), [inc])

        class _FakeCred:
            async def close(self) -> None:
                nonlocal closed_cred
                closed_cred = True

        az._credential = _FakeCred()
        await az.close()
        self.assertTrue(svc.closed and closed_cred)

    async def test_f4_attestation_detects_rollback_below_start_version(self) -> None:
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        for i in range(1, 5):
            await led.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await led.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        # Onboard stream mid-history at v3 (start_version=3, last_version=4)
        rcv = self._receiver(expected_start_versions={f"{APP}/*/*": "any"}, skew=60.0)
        self.assertEqual((await rcv.handle_event(evs[2])).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(evs[3])).action, "SUCCESS")

        async def _attest(version: int, attested_at: str) -> object:
            data = HeadAttestationData(
                app_id=APP,
                ledger_id=LEDGER,
                ledger_module_version="0.1.0",
                attested_at=attested_at,
                heads=[
                    {
                        "stream_key": STREAM,
                        "version": version,
                        "entry_hash": evs[version - 1]["entry_hash"],
                    }
                ],
            )
            d = canonical_attestation_digest(data)
            sig = base64.b64encode(await self.signer.sign(d)).decode("ascii")
            return await rcv.handle_event(
                HeadAttestationEvent(
                    event_id=d.hex(),
                    attestation=data,
                    attestation_hash=d.hex(),
                    key_id=self.signer.key_id,
                    algorithm="ES256",
                    signature=sig,
                ).model_dump(mode="json")
            )

        # Within skew -> stale (not halted)
        stale = await _attest(2, evs[2]["entry"]["timestamp"])
        self.assertEqual((stale.action, stale.detail), ("SUCCESS", "attestation_checked:stale=1"))

        # Past skew -> rollback_detected and stream halted
        rb = await _attest(2, "2099-01-01T00:00:00Z")
        self.assertEqual(rb.action, "DROP")
        assert rb.incident is not None
        self.assertEqual(rb.incident.reason, "rollback_detected:attested_v2_checkpointed_v4")
        cur = await rcv.get_cursor(APP, LEDGER, STREAM)
        assert cur is not None
        self.assertEqual(cur.status, "halted")

    async def test_f5_f15_dapr_partition_consistency_genesis_race_and_url_quoting(self) -> None:
        sidecar = FakeDaprSidecar()
        async with DaprStateLedgerStorage("statestore", transport=sidecar.transport()) as st:
            led = Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=st,
                signer=self.signer,
                publisher=NullPublisher(),
            )
            await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
            self.assertEqual((await led.get_latest(STREAM)).version, 1)
            self.assertEqual(len(await led.get_history(STREAM)), 1)
            await st.mark_published(LEDGER, STREAM, 1)
            self.assertEqual(await st.list_stream_keys(LEDGER), [STREAM])

            # Verify strong consistency and partitionKey query params on state GETs
            gets = [u for m, u, _, _ in sidecar.requests if m == "GET"]
            self.assertTrue(gets)
            self.assertTrue(
                all(
                    "consistency=strong" in u and f"metadata.partitionKey={LEDGER}" in u
                    for u in gets
                )
            )

            # Genesis clobber guard (simulating state.redis ignoring first-write on etag=None)
            def _clobber_genesis(_body: object) -> None:
                hkey = st._head_key(LEDGER, "race-stream")
                sidecar.items[hkey] = ({"version": 1, "entry_hash": "other-pod"}, 1)
                sidecar.partitions[hkey] = LEDGER

            sidecar.on_before_transaction = _clobber_genesis
            with self.assertRaises(ConcurrentWriteError):
                await led.append({"n": 1}, actor="a", notes="v1", stream_key="race-stream")

        # Finding 15: URL-quoting pubsub_name, topic, store_name
        seen_urls: list[str] = []

        def _handler(req: httpx2.Request) -> httpx2.Response:
            seen_urls.append(req.url.raw_path.decode())
            return httpx2.Response(204)

        http = DaprHttpClient(
            dapr_http_url="http://dapr:3500", transport=httpx2.MockTransport(_handler)
        )
        await http.publish("ps/1", "top/ic", {"ok": True})
        await http.state_get("st/1", "k1")
        await http.close()
        self.assertEqual(seen_urls[0], "/v1.0/publish/ps%2F1/top%2Fic")
        self.assertTrue(seen_urls[1].startswith("/v1.0/state/st%2F1/k1"))

    async def test_f6_non_string_event_id_and_oversized_ids(self) -> None:
        rcv = self._receiver()
        for bad_id in (123, {"nested": 1}, ["list"], "x" * 10_000):
            res_entry = await rcv.handle_event({"event_id": bad_id, "bad": "schema"})
            self.assertEqual(res_entry.action, "DROP")
            assert res_entry.incident is not None
            self.assertTrue(res_entry.incident.reason.startswith("invalid_event_schema:"))

            res_att = await rcv.handle_event(
                {"event_type": "head_attestation", "event_id": bad_id, "bad": "schema"}
            )
            self.assertEqual(res_att.action, "DROP")

        # Huge key_id + event_id on unauthorized event are capped <= 512 chars
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await led.flush()
        ev = self.pub.events[0].model_dump(mode="json")
        ev["key_id"] = "k" * 500
        ev["event_id"] = "e" * 500
        res = await rcv.handle_event(ev)
        self.assertEqual(res.action, "DROP")
        assert res.incident is not None
        self.assertLessEqual(len(res.incident.key_id or ""), 512)
        self.assertLessEqual(len(res.incident.event_id or ""), 512)
        self.assertLessEqual(len(res.incident.reason), 512)

    async def test_f7_multichunk_batch_isolation_and_transient_error_retention(self) -> None:
        class _FailListOnce(InMemoryCheckpointStorage):
            fail_list = False

            async def list_cursors(self):
                if self.fail_list:
                    self.fail_list = False
                    raise StorageUnavailableError("transient list outage")
                return await super().list_cursors()

        cp = _FailListOnce()
        rcv = self._receiver(cp, skew=60.0)
        led1 = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        with patch("dapr_ledger.ledger.utc_now_iso", return_value="2026-12-12T12:00:00Z"):
            for sk in ("a", "b", "c"):
                await led1.append({"n": 1}, actor="a", notes="v1", stream_key=sk)
            await led1.flush()
            for ev in self.pub.events:
                self.assertEqual(
                    (await rcv.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )
            self.pub.records.clear()

            # Two pods attest in the same second while stream "d" is added between them
            await led1.publish_head_attestation(max_streams_per_event=2)
            pod1_chunks = [a.model_dump(mode="json") for a in self.pub.attestations]
            self.pub.records.clear()

            await led1.append({"n": 1}, actor="a", notes="v1", stream_key="d")
            await led1.flush()
            self.assertEqual(
                (await rcv.handle_event(self.pub.events[-1].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            self.pub.records.clear()

            await led1.publish_head_attestation(max_streams_per_event=2)
            pod2_chunks = [a.model_dump(mode="json") for a in self.pub.attestations]

        self.assertNotEqual(
            pod1_chunks[0]["attestation"]["batch_id"], pod2_chunks[0]["attestation"]["batch_id"]
        )
        # Interleaving chunk 0 from pod2 and chunk 1 from pod1 must NOT trigger false rollback
        self.assertEqual((await rcv.handle_event(pod2_chunks[0])).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(pod1_chunks[1])).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(pod1_chunks[0])).action, "SUCCESS")
        self.assertEqual((await rcv.handle_event(pod2_chunks[1])).action, "SUCCESS")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, "b")).status, "active")

        # Transient error during list_cursors on final chunk keeps chunks for retry
        self.storage.docs[LEDGER] = [d for d in self.storage.docs[LEDGER] if d["stream_key"] != "a"]
        self.pub.records.clear()
        with patch("dapr_ledger.ledger.utc_now_iso", return_value="2026-12-12T12:05:00Z"):
            with self.assertRaises(LedgerRollbackError):
                await led1.publish_head_attestation(max_streams_per_event=2)
        c0, c1 = [a.model_dump(mode="json") for a in self.pub.attestations]
        self.assertEqual((await rcv.handle_event(c0)).action, "SUCCESS")
        cp.fail_list = True
        self.assertEqual((await rcv.handle_event(c1)).action, "RETRY")
        res_retry = await rcv.handle_event(c1)
        self.assertEqual(res_retry.action, "DROP")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, "a")).status, "halted")

    async def test_f8_logarithmic_worm_scan_and_any_pin_recovery(self) -> None:
        # Large 25,000-version stream recovers in O(log N) calls (well above old 10k cap)
        class _SparseLargeStorage(InMemoryCheckpointStorage):
            def __init__(self, max_ver: int) -> None:
                super().__init__()
                self.max_ver = max_ver
                self.get_calls = 0

            async def get_checkpoint(
                self, app_id: str, ledger_id: str, stream_key: str, version: int
            ):
                self.get_calls += 1
                if (
                    1 <= version <= self.max_ver
                    and app_id == APP
                    and ledger_id == LEDGER
                    and stream_key == STREAM
                ):
                    return _make_cp(version)
                return None

        from dapr_ledger.worm_state import heal_worm_stream

        sparse = _SparseLargeStorage(25_000)
        rcv_large = self._receiver(sparse)
        state = await heal_worm_stream(
            rcv_large._storage, APP, LEDGER, STREAM, probe_versions=[1, 25_005]
        )
        self.assertEqual(state.status, "active")
        assert state.cursor is not None
        self.assertEqual(state.cursor.last_version, 25_000)
        self.assertLess(sparse.get_calls, 50)

        # "any"-pinned mid-history stream (v50..v52) with deleted cursor blocks re-genesis on v54
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        for i in range(1, 7):
            await led.append({"n": i}, actor="a", notes=f"v{i}", stream_key=STREAM)
        await led.flush()
        evs = [e.model_dump(mode="json") for e in self.pub.events]

        backends: list[tuple[str, object]] = [
            ("memory", InMemoryCheckpointStorage()),
            ("file", FileCheckpointStorage(self.tmp / "file-cp")),
        ]
        sidecar = FakeDaprSidecar()
        backends.append(
            ("dapr", DaprStateCheckpointStorage("statestore", transport=sidecar.transport()))
        )
        for name, cp_st in backends:
            with self.subTest(backend=name):
                rcv = self._receiver(cp_st, expected_start_versions={f"{APP}/*/*": "any"})
                self.assertEqual((await rcv.handle_event(evs[2])).action, "SUCCESS")  # v3
                self.assertEqual((await rcv.handle_event(evs[3])).action, "SUCCESS")  # v4
                if isinstance(cp_st, InMemoryCheckpointStorage):
                    cp_st.cursors.clear()
                elif isinstance(cp_st, FileCheckpointStorage):
                    cp_st._cursor_path(APP, LEDGER, STREAM).unlink()
                else:
                    sidecar.items.pop(cp_st._cursor_key(APP, LEDGER, STREAM), None)
                # v6 arrives with gap v5 -> recovers tip v4 and returns RETRY
                res_gap = await rcv.handle_event(evs[5])
                self.assertEqual(
                    (res_gap.action, res_gap.detail), ("RETRY", "version_gap:expected_5_got_6")
                )
                restored = await rcv.get_cursor(APP, LEDGER, STREAM)
                assert restored is not None
                self.assertEqual((restored.start_version, restored.last_version), (3, 4))
                if hasattr(cp_st, "close"):
                    await cp_st.close()  # type: ignore[attr-defined]

    async def test_f10_f11_f12_dot_stream_fork_and_attestation_isolation(self) -> None:
        # Finding 10: FileCheckpointStorage.list_cursors includes dot-prefixed stream_key
        fst = FileCheckpointStorage(self.tmp / "dot-cp")
        rcv = self._receiver(fst)
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await led.append({"k": 1}, actor="a", notes="v1", stream_key=".config")
        await led.flush()
        self.assertEqual(
            (await rcv.handle_event(self.pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
        )
        self.assertEqual([c.stream_key for c in await fst.list_cursors()], [".config"])
        self.storage.docs[LEDGER].clear()
        self.pub.records.clear()
        fresh = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await fresh.publish_head_attestation()
        res_del = await rcv.handle_event(self.pub.attestations[0].model_dump(mode="json"))
        self.assertEqual(res_del.action, "DROP")
        self.assertEqual((await rcv.get_cursor(APP, LEDGER, ".config")).status, "halted")

        # Finding 11: _guard_head never swallows fork even if storage advances to v3' on re-read
        adv_storage = InMemoryLedgerStorage()
        warm = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=adv_storage,
            signer=self.signer,
            publisher=NullPublisher(),
        )
        await warm.append({"n": 1}, actor="a", notes="v1", stream_key="fk")
        await warm.append({"n": 2}, actor="a", notes="v2", stream_key="fk")
        v2_entry = adv_storage.docs[LEDGER].pop()
        forker = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=adv_storage,
            signer=self.signer,
            publisher=NullPublisher(),
        )
        await forker.append({"n": 200}, actor="b", notes="v2'", stream_key="fk")

        orig_get_history = adv_storage.get_history

        async def _advancing_get_history(ledger_id: str, stream_key: str, *, min_version: int = 1):
            raise AssertionError("_guard_head must not re-read on fork")

        adv_storage.get_history = _advancing_get_history  # type: ignore[method-assign]
        with self.assertRaises(LedgerRollbackError) as fk_ctx:
            await warm._guard_head("fk", (2, "forked-hash"))
        self.assertEqual(fk_ctx.exception.reasons, ["fork:known_v2_hash_changed"])
        adv_storage.get_history = orig_get_history  # type: ignore[method-assign]
        _ = v2_entry

        # Finding 12: one corrupted stream does not abort attestation for healthy streams
        bad_storage = InMemoryLedgerStorage()
        att_pub = InMemoryEventPublisher()
        att_led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=bad_storage,
            signer=self.signer,
            publisher=att_pub,
        )
        await att_led.append({"n": 1}, actor="a", notes="v1", stream_key="healthy")
        bad_storage.docs[LEDGER].append(
            {"stream_key": "corrupt-v0", "version": 0, "entry_hash": "abc"}
        )
        self.assertEqual(await att_led.publish_head_attestation(), 1)
        self.assertEqual(
            [h.stream_key for h in att_pub.attestations[0].attestation.heads], ["healthy"]
        )

    async def test_f13_f14_p256_curves_pem_scan_lock_race_and_dapr_cursor_index(self) -> None:
        # Finding 13: reject non-P-256 keys everywhere
        p384_priv = ec.generate_private_key(ec.SECP384R1())
        p384_path = self.tmp / "p384.pem"
        p384_path.write_bytes(
            p384_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        with self.assertRaises(ValueError):
            LocalSigner(p384_path)
        self.assertFalse(
            verify_es256_signature(
                p384_priv.public_key(), b"a" * 32, base64.b64encode(b"x" * 64).decode()
            )
        )

        p384_nums = p384_priv.public_key().public_numbers()
        with self.assertRaises(KeyNotFoundError):
            _jwk_to_ec_public_key(
                SimpleNamespace(
                    key=SimpleNamespace(
                        kty="EC",
                        crv="P-384",
                        x=p384_nums.x.to_bytes(48, "big"),
                        y=p384_nums.y.to_bytes(48, "big"),
                    )
                ),
                "kid",
            )
        with self.assertRaises(KeyNotFoundError):
            _jwk_to_ec_public_key(
                SimpleNamespace(key=SimpleNamespace(kty="EC", crv="P-256", x=b"" * 32, y=b"" * 32)),
                "kid",
            )

        # Directory scan skips private keys and malformed PEMs
        scan_dir = self.tmp / "scan"
        scan_dir.mkdir()
        (scan_dir / "01-private.pem").write_bytes(
            ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (scan_dir / "02-garbage.pem").write_text("not a pem", encoding="utf-8")
        (scan_dir / "03-rsa.pem").write_bytes(
            rsa.generate_private_key(65537, 2048)
            .public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        (scan_dir / "04-valid.pub.pem").write_bytes(self.signer.public_pem)
        pem_res = LocalPemKeyResolver(key_path=scan_dir)
        self.assertIsNotNone(await pem_res.get_public_key(self.signer.key_id))

        # FileExistsError fallback in LocalSigner loads existing key without overwriting
        race_path = self.tmp / "race.pem"
        first = LocalSigner(race_path)
        orig_open = os.open

        def _simulate_race_open(path: object, flags: int, mode: int = 0o777) -> int:
            if Path(str(path)) == race_path and (flags & os.O_EXCL):
                raise FileExistsError("won by peer")
            return orig_open(path, flags, mode)

        with patch.object(
            Path, "read_bytes", side_effect=[FileNotFoundError(), race_path.read_bytes()]
        ):
            with patch("dapr_ledger.signing.os.open", side_effect=_simulate_race_open):
                second = LocalSigner(race_path)
        self.assertEqual(first.key_id, second.key_id)

        # Finding 14: DaprStateCheckpointStorage indexes before save and chunks >500
        sidecar = FakeDaprSidecar()
        async with DaprStateCheckpointStorage("statestore", transport=sidecar.transport()) as cp_st:
            cur = StreamCursor(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="idx-test",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                updated_at="2026-12-12T00:00:00Z",
            )
            # Transient failure during index update retries cleanly without losing cursor
            sidecar.fail_next_status = 503
            with self.assertRaises(StorageUnavailableError):
                await cp_st.put_cursor(cur, None)
            await cp_st.put_cursor(cur, None)
            self.assertEqual([c.stream_key for c in await cp_st.list_cursors()], ["idx-test"])

            # Bulk get chunking (> 500 cursors)
            idx_key = cp_st._cursors_index_key()
            many_keys = [cp_st._cursor_key(APP, LEDGER, f"idx-{i}") for i in range(520)]
            sidecar.items[idx_key] = (many_keys, 99)
            for i, k in enumerate(many_keys):
                item_cur = cur.model_copy(update={"stream_key": f"idx-{i}"})
                sidecar.items[k] = (item_cur.model_dump(mode="json"), 1)
            sidecar.requests.clear()
            listed = await cp_st.list_cursors()
            self.assertEqual(len(listed), 520)
            bulk_reqs = [
                b for _, u, _, b in sidecar.requests if httpx2.URL(u).path.endswith("/bulk")
            ]
            self.assertEqual([len(b["keys"]) for b in bulk_reqs], [500, 20])

            # Corrupted single checkpoint -> StorageUnavailableError; corrupted item skipped in list
            sidecar.items[cp_st._cp_key(APP, LEDGER, STREAM, 1)] = ({"bad": 1}, 1)
            with self.assertRaises(StorageUnavailableError):
                await cp_st.get_checkpoint(APP, LEDGER, STREAM, 1)
            sidecar.items[many_keys[0]] = ({"bad": 1}, 1)
            self.assertEqual(len(await cp_st.list_cursors()), 519)


if __name__ == "__main__":
    unittest.main()
