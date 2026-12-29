from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from dapr_ledger import (
    AllowlistDenialReason,
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NoopKeyResolver,
    NoopSigner,
    Reconciler,
    verify_checkpoint_chain,
)
from dapr_ledger.config import (
    NoopKeyResolverSpec,
    resolve_key_resolver_backend,
    resolve_key_resolver_spec,
)
from dapr_ledger.errors import KeyNotFoundError
from dapr_ledger.models import (
    UNSIGNED_ALGORITHM,
    UNSIGNED_KEY_ID,
    AllowlistConfig,
    AppAllowlistEntry,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StreamHead,
    StreamSnapshot,
    StreamSnapshotData,
)
from dapr_ledger.reconcile_io import GateTransports, ReconcileGateConfig, open_gate_resources
from dapr_ledger.signing import SignerKeyResolver, is_authorized_signer, is_supported_algorithm
from dapr_ledger.testing import InMemoryCheckpointStorage, InMemoryLedgerStorage
from dapr_ledger.verification import (
    DropReason,
    canonical_attestation_digest,
    canonical_entry_digest,
    canonical_snapshot_digest,
    verify_chain,
    verify_entry,
    verify_head_attestation,
    verify_incoming_attestation,
    verify_incoming_entry,
    verify_stream_snapshot,
)
from dapr_ledger.watermark import InMemoryWatermarkStore
from dapr_ledger.worm_publisher import FileWormPublisher, InMemoryWormPublisher


def _make_unsigned_event(
    *,
    app_id: str = "app-a",
    ledger_id: str = "ledger-1",
    stream_key: str = "stream-1",
    version: int = 1,
    prev_hash: str | None = None,
    payload: dict[str, object] | None = None,
    key_id: str = UNSIGNED_KEY_ID,
    algorithm: str = UNSIGNED_ALGORITHM,
    signature: str = "",
) -> LedgerEntryAppendedEvent:
    entry = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version="0.4.1",
        stream_key=stream_key,
        version=version,
        actor="user@example.com",
        notes="unsigned entry",
        timestamp="2026-01-01T00:00:00Z",
        prev_hash=prev_hash,
        payload=payload if payload is not None else {"amount": version},
    )
    digest = canonical_entry_digest(entry)
    return LedgerEntryAppendedEvent(
        event_id=f"{app_id}:{ledger_id}:{stream_key}:v{version}",
        entry=entry,
        entry_hash=digest.hex(),
        key_id=key_id,
        algorithm=algorithm,
        signature=signature,
    )


def _unsigned_allowlist(
    *,
    app_id: str = "app-a",
    ledger_id: str = "ledger-1",
    allow_unsigned: bool = True,
    chain_reset: bool = False,
) -> AllowlistPolicy:
    return AllowlistPolicy(
        AllowlistConfig(
            apps={
                app_id: AppAllowlistEntry(
                    ledgers=[ledger_id],
                    chain_reset_ledgers=[ledger_id] if chain_reset else [],
                    allow_unsigned=allow_unsigned,
                )
            }
        )
    )


class TestUnsignedPrimitives(unittest.IsolatedAsyncioTestCase):
    async def test_noop_signer_and_resolver_contracts(self) -> None:
        signer = NoopSigner()
        self.assertEqual(signer.algorithm, UNSIGNED_ALGORITHM)
        self.assertEqual(signer.key_id, UNSIGNED_KEY_ID)
        self.assertIsNone(signer.public_key)
        self.assertEqual(await signer.sign(b"0" * 32), b"")

        noop_resolver = NoopKeyResolver()
        with self.assertRaises(KeyNotFoundError):
            await noop_resolver.get_public_key(UNSIGNED_KEY_ID)

        skr = SignerKeyResolver(signer)
        with self.assertRaises(KeyNotFoundError):
            await skr.get_public_key(UNSIGNED_KEY_ID)

        self.assertTrue(is_supported_algorithm("ES256", skr))
        self.assertFalse(is_supported_algorithm(UNSIGNED_ALGORITHM, skr))
        self.assertTrue(is_supported_algorithm(UNSIGNED_ALGORITHM, noop_resolver))
        self.assertTrue(is_supported_algorithm("ES256", noop_resolver))
        self.assertFalse(is_supported_algorithm("HS256", noop_resolver))
        self.assertTrue(is_authorized_signer(UNSIGNED_KEY_ID, UNSIGNED_ALGORITHM, noop_resolver))
        self.assertFalse(
            is_authorized_signer(
                UNSIGNED_KEY_ID,
                UNSIGNED_ALGORITHM,
                noop_resolver,
                allowed_key_ids=["other-key"],
            )
        )
        self.assertFalse(is_authorized_signer("k1", UNSIGNED_ALGORITHM, skr))

    def test_allowlist_rejects_none_in_key_ids_and_enforces_flag(self) -> None:
        with self.assertRaisesRegex(ValueError, "allow_unsigned=True"):
            AllowlistConfig(
                apps={"app-a": AppAllowlistEntry(ledgers=["ledger-1"], key_ids=["none"])}
            )

        strict_policy = _unsigned_allowlist(allow_unsigned=False)
        dec_denied = strict_policy.is_authorized("app-a", "ledger-1", UNSIGNED_KEY_ID)
        self.assertFalse(dec_denied)
        self.assertEqual(dec_denied.reason, AllowlistDenialReason.UNAUTHORIZED_KEY_ID)

        open_policy = _unsigned_allowlist(allow_unsigned=True)
        self.assertTrue(open_policy.is_authorized("app-a", "ledger-1", UNSIGNED_KEY_ID))
        self.assertEqual(
            open_policy.is_authorized("other", "ledger-1", UNSIGNED_KEY_ID).reason,
            AllowlistDenialReason.UNAUTHORIZED_APP_ID,
        )
        self.assertEqual(
            open_policy.is_authorized("app-a", "other", UNSIGNED_KEY_ID).reason,
            AllowlistDenialReason.UNAUTHORIZED_LEDGER_ID,
        )
        self.assertEqual(
            open_policy.is_authorized("app-a", "ledger-1", "rogue-key").reason,
            AllowlistDenialReason.UNAUTHORIZED_KEY_ID,
        )

    async def test_anti_downgrade_non_noop_resolvers_reject_unsigned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "priv.pem")
            local_resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            ev = _make_unsigned_event()
            policy = _unsigned_allowlist(allow_unsigned=True)

            ent_res = await verify_entry(
                ev.entry,
                entry_hash=ev.entry_hash,
                key_id=ev.key_id,
                algorithm=ev.algorithm,
                signature=ev.signature,
                key_resolver=local_resolver,
            )
            self.assertEqual(ent_res.tamper_reasons, ["unsupported_algorithm"])

            chain_res = await verify_chain(
                [
                    ev.entry.model_dump()
                    | ev.model_dump(include={"entry_hash", "key_id", "algorithm", "signature"})
                ],
                key_resolver=local_resolver,
            )
            self.assertEqual(chain_res[0].tamper_reasons, ["unsupported_algorithm"])

            snap_data = StreamSnapshotData(
                app_id="app-a",
                ledger_id="ledger-1",
                ledger_module_version="0.4.1",
                stream_key="stream-1",
                version=1,
                entry_hash=ev.entry_hash,
                created_at="2026-01-01T00:00:00Z",
            )
            snap = StreamSnapshot(
                snapshot=snap_data,
                snapshot_hash=canonical_snapshot_digest(snap_data).hex(),
                key_id=UNSIGNED_KEY_ID,
                algorithm=UNSIGNED_ALGORITHM,
                signature="",
            )
            snap_res = await verify_stream_snapshot(snap, key_resolver=local_resolver)
            self.assertEqual(snap_res.tamper_reasons, ["unsupported_algorithm"])

            att_data = HeadAttestationData(
                app_id="app-a",
                ledger_id="ledger-1",
                ledger_module_version="0.4.1",
                attested_at="2026-01-01T00:00:00Z",
                heads=[StreamHead(stream_key="stream-1", version=1, entry_hash=ev.entry_hash)],
            )
            att_ev = HeadAttestationEvent(
                event_id="att-1",
                attestation=att_data,
                attestation_hash=canonical_attestation_digest(att_data).hex(),
                key_id=UNSIGNED_KEY_ID,
                algorithm=UNSIGNED_ALGORITHM,
                signature="",
            )
            att_res = await verify_head_attestation(
                att_data,
                attestation_hash=att_ev.attestation_hash,
                key_id=att_ev.key_id,
                algorithm=att_ev.algorithm,
                signature=att_ev.signature,
                key_resolver=local_resolver,
            )
            self.assertEqual(att_res.tamper_reasons, ["unsupported_algorithm"])

            inc_ent = await verify_incoming_entry(
                ev.model_dump(mode="json"), key_resolver=local_resolver, policy=policy
            )
            self.assertEqual(inc_ent.reason, DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM)  # type: ignore[union-attr]

            inc_att = await verify_incoming_attestation(
                att_ev.model_dump(mode="json"), key_resolver=local_resolver, policy=policy
            )
            self.assertEqual(inc_att.reason, DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM)  # type: ignore[union-attr]

            rx = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=local_resolver,
                policy=policy,
            )
            rx_res = await rx.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(rx_res.action, "DROP")

            worm_rep = await verify_checkpoint_chain(
                [ev], key_resolver=local_resolver, policy=policy
            )
            self.assertFalse(worm_rep.valid)

    async def test_noop_resolver_validation_and_tamper_checks(self) -> None:
        noop = NoopKeyResolver()
        ev = _make_unsigned_event()

        ok = await verify_entry(
            ev.entry,
            entry_hash=ev.entry_hash,
            key_id=ev.key_id,
            algorithm=ev.algorithm,
            signature=ev.signature,
            key_resolver=noop,
        )
        self.assertTrue(ok.is_valid)

        bad_hash = await verify_entry(
            ev.entry,
            entry_hash="0" * 64,
            key_id=ev.key_id,
            algorithm=ev.algorithm,
            signature=ev.signature,
            key_resolver=noop,
        )
        self.assertEqual(bad_hash.tamper_reasons, ["entry_hash_mismatch"])

        bad_kid = await verify_entry(
            ev.entry,
            entry_hash=ev.entry_hash,
            key_id="some-other-key",
            algorithm=ev.algorithm,
            signature=ev.signature,
            key_resolver=noop,
        )
        self.assertEqual(bad_kid.tamper_reasons, ["unknown_signing_key"])

        bad_sig = await verify_entry(
            ev.entry,
            entry_hash=ev.entry_hash,
            key_id=ev.key_id,
            algorithm=ev.algorithm,
            signature="unexpected-bytes",
            key_resolver=noop,
        )
        self.assertEqual(bad_sig.tamper_reasons, ["signature_invalid"])

        bad_allowed = await verify_entry(
            ev.entry,
            entry_hash=ev.entry_hash,
            key_id=ev.key_id,
            algorithm=ev.algorithm,
            signature=ev.signature,
            key_resolver=noop,
            allowed_key_ids=["only-this-key"],
        )
        self.assertEqual(bad_allowed.tamper_reasons, ["unauthorized_key_id"])

        es256_ev = _make_unsigned_event(algorithm="ES256", key_id="kv-key-1", signature="AA==")
        bad_es256 = await verify_entry(
            es256_ev.entry,
            entry_hash=es256_ev.entry_hash,
            key_id=es256_ev.key_id,
            algorithm=es256_ev.algorithm,
            signature=es256_ev.signature,
            key_resolver=noop,
        )
        self.assertEqual(bad_es256.tamper_reasons, ["unknown_signing_key"])

        inc_ok = await verify_incoming_entry(
            ev.model_dump(mode="json"),
            key_resolver=noop,
            policy=_unsigned_allowlist(allow_unsigned=True),
        )
        self.assertEqual(inc_ok.event.key_id, UNSIGNED_KEY_ID)  # type: ignore[union-attr]

    @unittest.skipIf(
        importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("jwt") is None,
        "fastapi/pyjwt not installed",
    )
    def test_reference_insecure_settings_blocks_unsigned_mode(self) -> None:
        from dapr_ledger.reference.app import create_app
        from dapr_ledger.reference.auth import AuthConfig
        from dapr_ledger.reference.config import ReferenceConfig, insecure_settings

        probs_backend = insecure_settings(
            storage=InMemoryCheckpointStorage(),
            storage_backend="azure",
            auth_mode="entra",
            key_resolver_backend="none",
        )
        self.assertTrue(any("unsigned mode" in p for p in probs_backend))

        probs_resolver = insecure_settings(
            storage=InMemoryCheckpointStorage(),
            storage_backend="azure",
            auth_mode="entra",
            key_resolver=NoopKeyResolver(),
        )
        self.assertTrue(any("unsigned mode" in p for p in probs_resolver))

        probs_policy = insecure_settings(
            storage=InMemoryCheckpointStorage(),
            storage_backend="azure",
            auth_mode="entra",
            policy=_unsigned_allowlist(allow_unsigned=True),
        )
        self.assertTrue(any("allow_unsigned=true" in p for p in probs_policy))

        cfg_prod = ReferenceConfig(
            storage_backend="file",
            auth=AuthConfig(mode="entra"),
            key_resolver_backend="none",
            app_api_token="test-token",
            insecure_dev=False,
        )
        with self.assertRaisesRegex(ValueError, "unsigned mode"):
            create_app(config=cfg_prod)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text('{"apps":{"orders":{}}}')
            policy = AllowlistPolicy.from_source(allowlist_path=path, reload_interval_seconds=0)
            create_app(
                config=ReferenceConfig(
                    storage_backend="file", auth=AuthConfig(mode="entra"), app_api_token="test"
                ),
                policy=policy,
            )
            path.write_text('{"apps":{"orders":{"allow_unsigned":true}}}')
            self.assertFalse(policy.active_config().apps["orders"].allow_unsigned)
            path.write_text('{"apps":{"orders":{"ledgers":["sales"]}}}')
            self.assertEqual(policy.active_config().apps["orders"].ledgers, ["sales"])

            # Default AllowlistPolicy(...) allows initial allow_all_local but rejects it on reload
            dev_path = Path(tmp) / "dev_policy.json"
            dev_path.write_text('{"allow_all_local":true,"apps":{}}')
            default_pol = AllowlistPolicy(
                AllowlistConfig(allow_all_local=True),
                source_path=dev_path,
                reload_interval_seconds=0,
            )
            default_pol.config = AllowlistConfig(
                apps={"orders": AppAllowlistEntry(ledgers=["sales"], key_ids=["k1"])}
            )
            dev_path.write_text('{"allow_all_local":true,"apps":{}}')
            self.assertFalse(default_pol.active_config().allow_all_local)

            # Explicit strict=False allows reloading allow_all_local without apps
            lax_pol = AllowlistPolicy(
                AllowlistConfig(allow_all_local=True),
                source_path=dev_path,
                reload_interval_seconds=0,
                strict=False,
            )
            lax_pol.config = AllowlistConfig(
                apps={"orders": AppAllowlistEntry(ledgers=["sales"], key_ids=["k1"])}
            )
            dev_path.write_text('{"allow_all_local":true,"apps":{},"expected_start_versions":{}}')
            self.assertTrue(lax_pol.active_config().allow_all_local)

            # enforce_receiver_restrictions() is atomic on invalid config
            bad_pol = AllowlistPolicy(
                AllowlistConfig(
                    apps={"orders": AppAllowlistEntry(ledgers=["sales"], allow_unsigned=True)}
                ),
                strict=False,
                forbid_unsigned=False,
            )
            with self.assertRaisesRegex(ValueError, "allow_unsigned"):
                bad_pol.enforce_receiver_restrictions()
            self.assertFalse(bad_pol._strict)
            self.assertFalse(bad_pol._forbid_unsigned)

        cfg_dev = ReferenceConfig(
            storage_backend="memory",
            auth=AuthConfig(mode="local"),
            key_resolver_backend="none",
            app_api_token="test-token",
            insecure_dev=True,
        )
        app = create_app(
            config=cfg_dev,
            key_resolver=NoopKeyResolver(),
            policy=_unsigned_allowlist(allow_unsigned=True),
        )
        self.assertIsNotNone(app)


class TestUnsignedEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def test_runtime_direct_worm_reconcile_watermark_restore_and_cutover(self) -> None:
        with self.assertRaises(TypeError):
            LedgerRuntime.create(storage=InMemoryLedgerStorage(), app_id="app-a")  # type: ignore[call-arg]

        storage = InMemoryLedgerStorage()
        pub = InMemoryWormPublisher()
        with self.assertLogs("dapr_ledger.registry", level="WARNING"):
            rt = LedgerRuntime.create(
                storage=storage,
                signer=None,
                app_id="app-a",
                publisher=pub,
                snapshot_interval=2,
                background_worker=False,
            )
        ledger = rt.get_ledger("ledger-1", stream_key="stream_key")
        e1 = await ledger.append({"stream_key": "s1", "n": 1}, actor="u", notes="first")
        e2 = await ledger.append({"stream_key": "s1", "n": 2}, actor="u", notes="second")
        self.assertEqual(e1.algorithm, UNSIGNED_ALGORITHM)
        self.assertEqual(e1.key_id, UNSIGNED_KEY_ID)
        self.assertEqual(e1.signature, "")
        self.assertEqual((await ledger.get_latest("s1")).version, 2)  # type: ignore[union-attr]
        self.assertEqual(len(await ledger.get_history("s1")), 2)
        iter_items = [item async for item in ledger.iter_history("s1")]
        self.assertEqual([x.version for x in iter_items], [1, 2])
        self.assertEqual((await ledger.verify_stream("s1"))[0].status, "valid")
        self.assertEqual((await ledger.verify_all())[0].status, "valid")

        self.assertTrue(await ledger.flush())
        self.assertEqual(len(pub.events), 2)

        policy = _unsigned_allowlist(allow_unsigned=True)
        worm_rep = await verify_checkpoint_chain(
            list(pub.events.values()), key_resolver=NoopKeyResolver(), policy=policy
        )
        self.assertTrue(worm_rep.valid)

        wm_store = InMemoryWatermarkStore()
        rec = Reconciler(
            app_id="app-a",
            producer_storage=storage,
            worm_reader=pub,
            key_resolver=NoopKeyResolver(),
            policy=policy,
            watermark_store=wm_store,
        )
        plan1 = await rec.inspect("ledger-1", "s1")
        self.assertEqual(plan1.report.status, "in_sync")

        # Tamper DB payload and confirm tamper detection
        orig_payload = dict(storage.docs["ledger-1"][0]["payload"])
        storage.docs["ledger-1"][0]["payload"] = {"stream_key": "s1", "n": 999}
        with self.assertRaises(LedgerTamperedError):
            await ledger.get_history("s1")
        storage.docs["ledger-1"][0]["payload"] = orig_payload

        # Rollback DB and restore from verified WORM
        storage.docs["ledger-1"].pop()
        rec_restore = Reconciler(
            app_id="app-a",
            producer_storage=storage,
            worm_reader=pub,
            key_resolver=NoopKeyResolver(),
            policy=policy,
        )
        plan = await rec_restore.inspect("ledger-1", "s1")
        restore_res = await plan.restore()
        self.assertEqual(restore_res.restored_versions, [2])
        restored_head = await storage.get_latest("ledger-1", "s1")
        assert restored_head is not None
        self.assertEqual(e2.entry_hash, restored_head.entry_hash)

        # Cutover to new epoch stream
        cut_plan = await rec_restore.inspect("ledger-1", "s1")
        cut_res = await cut_plan.cutover(
            ledger=ledger, new_stream_key="s1-epoch2", actor="ops@example.com", notes="epoch 2"
        )
        self.assertEqual(cut_res.new_stream_key, "s1-epoch2")
        await rt.close()

    async def test_chain_reset_seal_and_file_worm_publisher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            worm_file = Path(tmp) / "events.jsonl"
            storage = InMemoryLedgerStorage()
            pub = FileWormPublisher(worm_file)
            ledger = Ledger(
                app_id="app-a",
                ledger_id="ledger-reset",
                stream_key="stream_key",
                storage=storage,
                signer=NoopSigner(),
                publisher=pub,
                on_tamper="continue",
            )
            await ledger.append({"stream_key": "rs1", "v": 1}, actor="u", notes="v1")
            await ledger.flush()
            storage.docs["ledger-reset"][0]["notes"] = "tampered"
            e2 = await ledger.append({"stream_key": "rs1", "v": 2}, actor="u", notes="v2-reset")
            self.assertTrue(e2.allow_chain_reset)
            self.assertIsNone(e2.prev_hash)
            await ledger.flush()
            lines = [json.loads(line) for line in worm_file.read_text().splitlines() if line]
            self.assertEqual(len(lines), 2)
            rep = await verify_checkpoint_chain(
                lines,
                key_resolver=NoopKeyResolver(),
                policy=_unsigned_allowlist(ledger_id="ledger-reset", chain_reset=True),
            )
            self.assertTrue(rep.valid)

    async def test_config_and_reconcile_gate_none_backend(self) -> None:
        self.assertEqual(resolve_key_resolver_backend(environ={}), "local")
        self.assertEqual(
            resolve_key_resolver_backend(environ={"KEY_RESOLVER_BACKEND": "none"}), "none"
        )
        self.assertIsInstance(resolve_key_resolver_spec(backend="none"), NoopKeyResolverSpec)
        self.assertIsInstance(resolve_key_resolver_spec(backend="none").build(), NoopKeyResolver)

        with tempfile.TemporaryDirectory() as tmp:
            worm_file = Path(tmp) / "worm.jsonl"
            worm_file.write_text("", encoding="utf-8")
            cfg = ReconcileGateConfig.from_env_and_args(
                argv=[
                    "--app-id",
                    "app-a",
                    "--ledger-id",
                    "ledger-1",
                    "--worm-source",
                    "jsonl",
                    "--worm-jsonl",
                    str(worm_file),
                    "--key-resolver-backend",
                    "none",
                ],
                environ={"POSTGRES_DSN": "postgresql://localhost/test"},
            )
            self.assertIsInstance(cfg.key_resolver, NoopKeyResolverSpec)

            cfg_rx = ReconcileGateConfig.from_env_and_args(
                argv=[
                    "--app-id",
                    "app-a",
                    "--ledger-id",
                    "ledger-1",
                    "--worm-source",
                    "receiver",
                    "--receiver-url",
                    "http://localhost:8000",
                    "--key-resolver-backend",
                    "none",
                ],
                environ={"POSTGRES_DSN": "postgresql://localhost/test"},
            )
            with self.assertLogs("dapr_ledger.reconcile_io", level="WARNING") as cm:
                async with open_gate_resources(
                    cfg_rx, transports=GateTransports(postgres_pool=object())
                ) as res:
                    self.assertIsInstance(res.key_resolver, NoopKeyResolver)
            self.assertTrue(any("disables signature verification" in m for m in cm.output))


if __name__ == "__main__":
    unittest.main()
