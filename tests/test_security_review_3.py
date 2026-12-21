from __future__ import annotations

import asyncio
import base64
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import os  # noqa: E402
from unittest.mock import patch  # noqa: E402

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    FileCheckpointStorage,
    Ledger,
    LedgerRollbackError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.azure import AzureBlobCheckpointStorage  # noqa: E402
from dapr_ledger.dapr_http import DaprHttpClient, resolve_dapr_http_url  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import canonical_attestation_digest, canonical_entry_digest  # noqa: E402

APP, LEDGER, STREAM = "svc", "cfg", "s1"


class ResourceNotFoundError(Exception):
    pass


class ResourceExistsError(Exception):
    pass


class _FakeBlobClient:
    def __init__(self, container: str, name: str, store: dict[tuple[str, str], bytes]) -> None:
        self._c, self._n, self._store = container, name, store

    async def upload_blob(
        self, data: bytes, *, if_none_match: str | None = None, **_kw: object
    ) -> None:
        if if_none_match == "*" and (self._c, self._n) in self._store:
            raise ResourceExistsError("BlobAlreadyExists")
        self._store[(self._c, self._n)] = data

    async def download_blob(self):
        if (self._c, self._n) not in self._store:
            raise ResourceNotFoundError("not found")
        data = self._store[(self._c, self._n)]

        class _Stream:
            properties = SimpleNamespace(etag="1")

            async def readall(self) -> bytes:
                return data

        return _Stream()


class _FakeBlobSvc:
    def __init__(self) -> None:
        self.blobs: dict[tuple[str, str], bytes] = {}

    def get_container_client(self, name: str):
        blobs = self.blobs

        class _Container:
            async def create_container(self) -> None:
                return None

            async def list_blobs(self, *, name_starts_with: str = ""):
                for c, b in sorted(blobs):
                    if c == name and b.startswith(name_starts_with):
                        yield SimpleNamespace(name=b)

        return _Container()

    def get_blob_client(self, container: str, blob: str):
        return _FakeBlobClient(container, blob, self.blobs)

    async def close(self) -> None:
        return None


class TestSecurityReview3(unittest.IsolatedAsyncioTestCase):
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
        )

    async def _make_events(self, count: int = 3) -> list[dict[str, object]]:
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        for i in range(1, count + 1):
            await led.append({"n": i}, actor="alice", notes=f"v{i}", stream_key=STREAM)
        await led.flush()
        return [e.model_dump(mode="json") for e in self.pub.events]

    async def test_f1_worm_halt_persistence_and_mid_history_v1_recovery(self) -> None:
        evs = await self._make_events(3)
        # Forked v2 and forked v1 (prev_hash mismatch / conflicting genesis)
        fork_storage = InMemoryLedgerStorage()
        fork_pub = InMemoryEventPublisher()
        fork_led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=fork_storage,
            signer=self.signer,
            publisher=fork_pub,
        )
        await fork_led.append({"n": 99}, actor="alice", notes="evil-v1", stream_key=STREAM)
        await fork_led.flush()
        fork_v1 = fork_pub.events[0].model_dump(mode="json")

        fake_svc = _FakeBlobSvc()
        sidecar = FakeDaprSidecar()
        backends: list[tuple[str, object]] = [
            ("memory", InMemoryCheckpointStorage()),
            ("file", FileCheckpointStorage(self.tmp / "file-halt")),
            ("dapr", DaprStateCheckpointStorage("statestore", transport=sidecar.transport())),
            ("azure", AzureBlobCheckpointStorage(blob_service_client=fake_svc)),
        ]
        for name, st in backends:
            with self.subTest(backend=name, case="halt_with_checkpoint"):
                rcv = self._receiver(st)
                self.assertEqual((await rcv.handle_event(evs[0])).action, "SUCCESS")
                self.assertEqual((await rcv.handle_event(fork_v1)).action, "DROP")
                # Tamper mutable cursor back to active or delete it entirely
                if isinstance(st, InMemoryCheckpointStorage):
                    k = next(iter(st.cursors))
                    cur_d = json.loads(st.cursors[k][0])
                    cur_d["status"] = "active"
                    st.cursors[k] = (json.dumps(cur_d), st.cursors[k][1])
                elif isinstance(st, FileCheckpointStorage):
                    p = st._cursor_path(APP, LEDGER, STREAM)
                    cur_d = json.loads(p.read_text(encoding="utf-8"))
                    cur_d["status"] = "active"
                    p.write_text(json.dumps(cur_d), encoding="utf-8")
                elif isinstance(st, DaprStateCheckpointStorage):
                    ck = st._cursor_key(APP, LEDGER, STREAM)
                    cur_d = dict(sidecar.items[ck][0])
                    cur_d["status"] = "active"
                    sidecar.items[ck] = (cur_d, sidecar.items[ck][1])
                else:
                    fake_svc.blobs.pop(("receiver-state", f"cursors/{APP}/{LEDGER}/{STREAM}.json"))

                rcv2 = self._receiver(st)
                res_v2 = await rcv2.handle_event(evs[1])
                self.assertEqual(res_v2.action, "DROP")
                self.assertIn("stream_halted", res_v2.detail)
                restored = await rcv2.get_cursor(APP, LEDGER, STREAM)
                assert restored is not None
                self.assertEqual(restored.status, "halted")

        # Halt at genesis with 0 checkpoints in WORM survives mutable cursor deletion
        zero_sidecar = FakeDaprSidecar()
        for name, st in [
            ("memory", InMemoryCheckpointStorage()),
            ("file", FileCheckpointStorage(self.tmp / "file-zero")),
            ("dapr", DaprStateCheckpointStorage("statestore", transport=zero_sidecar.transport())),
            ("azure", AzureBlobCheckpointStorage(blob_service_client=_FakeBlobSvc())),
        ]:
            with self.subTest(backend=name, case="halt_with_zero_checkpoints"):
                bad_entry = LedgerEntryData(
                    app_id=APP,
                    ledger_id=LEDGER,
                    ledger_module_version="0.1.0",
                    stream_key=STREAM,
                    version=1,
                    actor="alice",
                    notes="bad-genesis",
                    timestamp="2026-12-12T12:00:00Z",
                    prev_hash="a" * 64,
                    payload={"bad": True},
                )
                digest = canonical_entry_digest(bad_entry)
                sig = base64.b64encode(await self.signer.sign(digest)).decode("ascii")
                bad_ev = LedgerEntryAppendedEvent(
                    event_id=digest.hex(),
                    entry=bad_entry,
                    entry_hash=digest.hex(),
                    key_id=self.signer.key_id,
                    algorithm="ES256",
                    signature=sig,
                ).model_dump(mode="json")
                rcv_z = self._receiver(st)
                self.assertEqual((await rcv_z.handle_event(bad_ev)).action, "DROP")
                # Wipe mutable cursors completely
                if isinstance(st, InMemoryCheckpointStorage):
                    st.cursors.clear()
                elif isinstance(st, FileCheckpointStorage):
                    st._cursor_path(APP, LEDGER, STREAM).unlink()
                elif isinstance(st, DaprStateCheckpointStorage):
                    zero_sidecar.items.pop(st._cursor_key(APP, LEDGER, STREAM), None)
                else:
                    st._service.blobs.pop(
                        ("receiver-state", f"cursors/{APP}/{LEDGER}/{STREAM}.json")
                    )
                rcv_z2 = self._receiver(st)
                res = await rcv_z2.handle_event(evs[0])
                self.assertEqual(res.action, "DROP")
                self.assertIn("invalid_genesis_prev_hash", res.detail)
                if hasattr(st, "close"):
                    await st.close()  # type: ignore[attr-defined]

        # Mid-history stream ("any" and pinned start_version=2) recovers cursor when v1 arrives
        for pin in ("any", 2):
            with self.subTest(pin=pin):
                cp_mid = InMemoryCheckpointStorage()
                rcv_mid = self._receiver(cp_mid, expected_start_versions={f"{APP}/*/*": pin})
                self.assertEqual((await rcv_mid.handle_event(evs[1])).action, "SUCCESS")
                self.assertEqual((await rcv_mid.handle_event(evs[2])).action, "SUCCESS")
                cp_mid.cursors.clear()
                res_v1 = await rcv_mid.handle_event(evs[0])
                self.assertEqual(res_v1.action, "DROP")
                self.assertEqual(res_v1.detail, "version_before_start:1<2")
                self.assertIsNone(await cp_mid.get_checkpoint(APP, LEDGER, STREAM, 1))
                if hasattr(cp_mid, "close"):
                    await cp_mid.close()  # type: ignore[attr-defined]
        await backends[2][1].close()  # type: ignore[attr-defined]

    async def test_f2_concurrent_read_race_tail_fork_and_verify_stream(self) -> None:
        base_res = LocalPemKeyResolver(inline_pems={self.signer.key_id: self.signer.public_pem})
        gate = asyncio.Event()
        pause_reads = False

        class _SlowReadResolver:
            async def get_public_key(self, key_id: str):
                if pause_reads:
                    gate.set()
                    await asyncio.sleep(0.02)
                return await base_res.get_public_key(key_id)

        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=_SlowReadResolver(),
        )
        await led.append({"n": 1}, actor="alice", notes="v1", stream_key=STREAM)
        warm = await led.get_latest(STREAM)
        assert warm is not None and warm.version == 1

        # Concurrent append during warm get_latest and get_history must not raise rollback
        async def _writer() -> None:
            await gate.wait()
            await led.append({"n": 2}, actor="alice", notes="v2", stream_key=STREAM)

        pause_reads = True
        gate.clear()
        w1 = asyncio.create_task(_writer())
        latest = await led.get_latest(STREAM)
        await w1
        self.assertIsNotNone(latest)

        gate.clear()
        w2 = asyncio.create_task(_writer())
        hist = await led.get_history(STREAM)
        await w2
        self.assertGreaterEqual(len(hist), 2)
        pause_reads = False

        # Tampered fork at anchor raises LedgerRollbackError before LedgerTamperedError
        saved = copy.deepcopy(self.storage.docs[LEDGER][-1])
        self.storage.docs[LEDGER][-1]["entry_hash"] = "f" * 64
        self.storage.docs[LEDGER][-1]["payload"] = {"n": 999}
        with self.assertRaises(LedgerRollbackError) as rb_ctx:
            await led.get_latest(STREAM)
        self.assertTrue(any(r.startswith("fork:") for r in rb_ctx.exception.reasons))

        # verify_stream checks _known_heads and _wrap_verified_docs marks bad envelope
        self.storage.docs[LEDGER][-1] = saved
        popped = self.storage.docs[LEDGER].pop()
        vs_rb = await led.verify_stream(STREAM)
        self.assertEqual(vs_rb[-1].status, "tampered")
        self.assertTrue(any(r.startswith("rollback:") for r in vs_rb[-1].tamper_reasons))

        self.storage.docs[LEDGER].append(popped)
        bad_env = led._wrap_verified_docs(
            await led._verify_docs(
                STREAM,
                [{**self.storage.docs[LEDGER][0], "notes": "n" * 501}],
            )
        )
        self.assertEqual(bad_env[0].status, "tampered")
        self.assertIn("invalid_entry_envelope", bad_env[0].tamper_reasons)

    def test_f3_dapr_url_port_and_header_protection(self) -> None:
        for bad_port in ("0", "65536", "-1", "80@evil:8080#", "abc"):
            with patch.dict(os.environ, {"DAPR_HTTP_PORT": bad_port}, clear=True):
                with self.assertRaises(ValueError):
                    resolve_dapr_http_url()
        for bad_url in (
            "ftp://localhost:3500",
            "http://user:pass@localhost:3500",
            "http://localhost:3500?x=1",
            "http://localhost:3500#frag",
            "http://localhost:99999",
        ):
            with self.assertRaises(ValueError):
                resolve_dapr_http_url(bad_url)

        self.assertEqual(resolve_dapr_http_url("http://127.0.0.1:3500/"), "http://127.0.0.1:3500")
        client = DaprHttpClient(
            api_token="real-secret",
            trace_injector=lambda h: h.update({"Dapr-Api-Token": "spoofed", "traceparent": "00"}),
        )
        hdrs = client.build_headers({"dapr-api-token": "also-spoofed"})
        self.assertEqual(hdrs.get("dapr-api-token"), "real-secret")
        self.assertNotIn("Dapr-Api-Token", hdrs)
        self.assertEqual(hdrs.get("traceparent"), "00")

    async def test_f5_corrupted_record_isolation_in_file_and_memory_listings(self) -> None:
        cur = StreamCursor(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key=STREAM,
            start_version=1,
            last_version=1,
            last_entry_hash="a" * 64,
            last_checkpoint_hash="b" * 64,
            updated_at="2026-12-12T12:00:00Z",
        )
        inc = SecurityIncident(
            incident_id="inc-1",
            detected_at="2026-12-12T12:00:00Z",
            reason="fork",
            raw_event={},
        )

        fst = FileCheckpointStorage(self.tmp / "iso-file")
        await fst.ensure_containers()
        await fst.put_cursor(cur, None)
        await fst.put_incident(inc)
        bad_cur = fst.cursors_dir / APP / LEDGER / "corrupt.json"
        bad_cur.write_text("{bad-json", encoding="utf-8")
        # Direct partial corruption in _inc_offsets simulated alongside good record
        fst._inc_offsets["inc-bad"] = ("2026-12-12T11:00:00Z_bad", 0, 1)
        self.assertEqual([c.stream_key for c in await fst.list_cursors()], [STREAM])
        self.assertEqual([i.incident_id for i in await fst.list_incidents()], ["inc-1"])

        mst = InMemoryCheckpointStorage()
        await mst.put_cursor(cur, None)
        await mst.put_incident(inc)
        mst.cursors["corrupt.json"] = ("{bad", "1")
        mst.incidents["bad.json"] = "{bad"
        self.assertEqual([c.stream_key for c in await mst.list_cursors()], [STREAM])
        self.assertEqual([i.incident_id for i in await mst.list_incidents()], ["inc-1"])

    async def test_f6_strict_wire_ints_bounds_batch_id_and_sanitization(self) -> None:
        from dapr_ledger.verification import verify_chain

        evs = await self._make_events(1)
        ev = evs[0]
        rcv = self._receiver()

        # Coerced string/float/bool version and oversized actor rejected by wire schema
        for field_patch in (
            {"entry": {**ev["entry"], "version": "1"}},  # type: ignore[dict-item]
            {"entry": {**ev["entry"], "version": True}},  # type: ignore[dict-item]
            {"event_version": "1"},
            {"entry": {**ev["entry"], "actor": "a" * 513}},  # type: ignore[dict-item]
            {"signature": "s" * 513},
        ):
            bad_res = await rcv.handle_event({**ev, **field_patch})
            self.assertEqual(bad_res.action, "DROP")
            self.assertTrue(bad_res.detail.startswith("invalid_event_schema:"))

        # Producer and verify_chain reject >512 actor too
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        with self.assertRaises(ValueError):
            await led.append({"x": 1}, actor="a" * 513, notes="ok", stream_key=STREAM)
        vc = await verify_chain(
            [{**self.storage.docs[LEDGER][0], "actor": "a" * 513}],
            key_resolver=LocalPemKeyResolver(
                inline_pems={self.signer.key_id: self.signer.public_pem}
            ),
        )
        self.assertIn("actor_missing_or_invalid", vc[0].tamper_reasons)

        # Control chars sanitized in _cap_str; recursive dict safe in _cap_raw_event
        crlf_res = await rcv.handle_event({"bad": 1, "event_id": "evt\r\ninjected\x1b[31m"})
        assert crlf_res.incident is not None and crlf_res.incident.event_id is not None
        self.assertNotIn("\n", crlf_res.incident.event_id)
        self.assertNotIn("\r", crlf_res.incident.event_id)
        self.assertNotIn("\x1b", crlf_res.incident.event_id)

        cyc: dict[str, object] = {}
        cyc["self"] = cyc
        cyc_res = await rcv.handle_event(cyc)
        assert cyc_res.incident is not None
        self.assertTrue(cyc_res.incident.raw_event.get("unserializable"))

        # Multi-chunk attestation without batch_id rejected
        att_data = HeadAttestationData(
            app_id=APP,
            ledger_id=LEDGER,
            ledger_module_version="0.1.0",
            attested_at="2026-12-12T12:00:00Z",
            heads=[],
            batch_id=None,
            chunk_index=0,
            total_chunks=2,
        )
        adigest = canonical_attestation_digest(att_data)
        asig = base64.b64encode(await self.signer.sign(adigest)).decode("ascii")
        att_ev = HeadAttestationEvent(
            event_id=adigest.hex(),
            attestation=att_data,
            attestation_hash=adigest.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=asig,
        ).model_dump(mode="json")
        att_res = await rcv.handle_event(att_ev)
        self.assertEqual(
            (att_res.action, att_res.detail),
            ("DROP", "attestation_rejected:invalid_attestation_chunks"),
        )

    def test_f7_atomic_local_signer_creation_and_export(self) -> None:
        import concurrent.futures

        key_path = self.tmp / "race" / "signer.pem"
        pub_path = self.tmp / "race" / "signer.pub.pem"

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            signers = list(
                pool.map(lambda _: LocalSigner(key_path, public_key_export_path=pub_path), range(6))
            )

        self.assertEqual(len({s.key_id for s in signers}), 1)
        self.assertEqual(list(key_path.parent.glob("*.tmp")), [])
        self.assertEqual((key_path.stat().st_mode & 0o777), 0o600)
        self.assertEqual((pub_path.stat().st_mode & 0o777), 0o644)

        # Fallback when os.link raises OSError (non-hardlink FS)
        fallback_key = self.tmp / "no-link" / "signer.pem"
        with patch("dapr_ledger.signing.os.link", side_effect=OSError("no hardlink")):
            s_fb = LocalSigner(fallback_key, public_key_export_path=self.tmp / "no-link" / "p.pem")
        self.assertTrue(fallback_key.exists())
        self.assertEqual(LocalSigner(fallback_key).key_id, s_fb.key_id)

    async def test_f8_keyvault_hosts_close_signer_p256_and_ledger_key_allowlist(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        from dapr_ledger.azure import AzureKeyVaultKeyResolver, AzureKeyVaultSigner

        # Ledger rejects empty allowed_key_ids and skips caching rogue head
        with self.assertRaises(ValueError):
            Ledger(
                app_id=APP,
                ledger_id=LEDGER,
                stream_key="stream_key",
                storage=self.storage,
                signer=self.signer,
                publisher=self.pub,
                allowed_key_ids=[],
            )
        rogue = LocalSigner(self.tmp / "rogue8.pem")
        led_r = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=rogue,
            publisher=self.pub,
            allowed_key_ids=[self.signer.key_id],
        )
        await led_r.append({"n": 1}, actor="mallory", notes="v1", stream_key=STREAM)
        self.assertEqual(led_r._verified_heads, {})

        # Reject URL/path/whitespace in allowed_vault_hosts
        for bad_host in (
            "https://my-vault.vault.azure.net",
            "my-vault.vault.azure.net/keys",
            "my-vault.vault.azure.net?x=1",
            "bad host.vault.azure.net",
        ):
            with self.assertRaises(ValueError):
                AzureKeyVaultKeyResolver(
                    allowed_vault_hosts=[bad_host], key_client_factory=lambda _u: None
                )

        # Resolver close() closes cached clients and credential
        closed: list[str] = []

        class _ClosableClient:
            def get_key(self, *_a: object, **_kw: object) -> object:
                return SimpleNamespace(key=None)

            def close(self) -> None:
                closed.append("kv_client")

        class _ClosableCred:
            def close(self) -> None:
                closed.append("kv_cred")

        res = AzureKeyVaultKeyResolver(
            allowed_vault_hosts=["my-vault.vault.azure.net"],
            key_client_factory=lambda _u: _ClosableClient(),
        )
        res._credential = _ClosableCred()
        res._clients["https://my-vault.vault.azure.net"] = _ClosableClient()
        await res.close()
        self.assertEqual(closed, ["kv_client", "kv_cred"])

        # AzureKeyVaultSigner validates P-256 curve on injected key, 64-byte signature, and closes
        wrong_curve_pub = ec.generate_private_key(ec.SECP384R1()).public_key()
        with self.assertRaises(ValueError):
            AzureKeyVaultSigner(
                crypto_client=SimpleNamespace(),
                key_id="https://v.vault.azure.net/keys/k/1",
                public_key=wrong_curve_pub,
            )

        sig_bytes = b"a" * 64
        fake_crypto = SimpleNamespace(sign=lambda _alg, _d: SimpleNamespace(signature=sig_bytes))
        kv_signer = AzureKeyVaultSigner(
            crypto_client=fake_crypto,
            key_id="https://v.vault.azure.net/keys/k/1",
            public_key=self.signer.public_key,
        )
        self.assertEqual(await kv_signer.sign(b"x" * 32), b"a" * 64)
        sig_bytes = b"short"
        with self.assertRaises(ValueError):
            await kv_signer.sign(b"x" * 32)
        await kv_signer.close()

    async def test_f9_corrupted_history_retention_stream_dedup_and_azure_retry(self) -> None:
        # InMemoryLedgerStorage.get_history(min_version>1) retains invalid versions
        led = Ledger(
            app_id=APP,
            ledger_id=LEDGER,
            stream_key="stream_key",
            storage=self.storage,
            signer=self.signer,
            publisher=self.pub,
        )
        await led.append({"n": 1}, actor="a", notes="v1", stream_key=STREAM)
        await led.append({"n": 2}, actor="a", notes="v2", stream_key=STREAM)
        self.storage.docs[LEDGER].append({**self.storage.docs[LEDGER][1], "version": "bad"})
        hist = await self.storage.get_history(LEDGER, STREAM, min_version=2)
        self.assertTrue(any(isinstance(d, dict) and d.get("version") == "bad" for d in hist))

        # DaprStateLedgerStorage.list_stream_keys deduplicates entries
        sidecar = FakeDaprSidecar()
        dapr_st = DaprStateLedgerStorage("statestore", transport=sidecar.transport())
        sidecar.items[dapr_st._streams_key(LEDGER)] = (["s2", "s1", "s1"], 1)
        sidecar.partitions[dapr_st._streams_key(LEDGER)] = LEDGER
        self.assertEqual(await dapr_st.list_stream_keys(LEDGER), ["s1", "s2"])
        await dapr_st.close()

        # MongoLedgerStorage.list_stream_keys deduplicates entries
        from dapr_ledger.mongo import MongoLedgerStorage

        class _DupDistinctCol:
            def with_options(self, **_kw: object) -> _DupDistinctCol:
                return self

            async def distinct(self, _field: str) -> list[str]:
                return ["b", "a", "b"]

        self.assertEqual(
            await MongoLedgerStorage({LEDGER: _DupDistinctCol()}).list_stream_keys(LEDGER),
            ["a", "b"],
        )

        # AzureBlobCheckpointStorage.put_incident is idempotent on ResourceExistsError retry
        az = AzureBlobCheckpointStorage(blob_service_client=_FakeBlobSvc())
        inc = SecurityIncident(
            incident_id="i-dup",
            detected_at="2026-12-12T12:00:00Z",
            reason="fork_detected:v1",
            app_id=APP,
            ledger_id=LEDGER,
            stream_key=STREAM,
            version=1,
            halted=True,
            raw_event={},
        )
        await az.put_incident(inc)
        await az.put_incident(inc)
        halt = await az.get_halt(APP, LEDGER, STREAM)
        assert halt is not None
        self.assertEqual(halt.incident_id, "i-dup")

    def test_f10_allowlist_config_validates_identifiers_and_patterns(self) -> None:
        from pydantic import ValidationError

        ok = AllowlistConfig(
            apps={"svc": AppAllowlistEntry(ledgers=["cfg"], key_ids=["k1"])},
            expected_start_versions={"*/*/*": 1, "svc/cfg/*": "any", "svc/*/s1": 10},
        )
        self.assertEqual(len(ok.expected_start_versions), 3)

        bad_configs: list[dict[str, object]] = [
            {"apps": {"../bad": AppAllowlistEntry(ledgers=["cfg"], key_ids=["k1"])}},
            {"apps": {"svc": AppAllowlistEntry(ledgers=["system.admin"], key_ids=["k1"])}},
            {"expected_start_versions": {"svc/cfg": 1}},
            {"expected_start_versions": {"svc/cfg/s1/extra": 1}},
            {"expected_start_versions": {"svc/system.cfg/*": 1}},
            {"expected_start_versions": {"../svc/cfg/*": 1}},
            {"expected_start_versions": {"svc/cfg/bad*": 1}},
        ]
        for raw_cfg in bad_configs:
            with self.assertRaises(ValidationError):
                AllowlistConfig.model_validate(raw_cfg)
