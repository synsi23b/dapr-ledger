from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistDecision,
    AllowlistDenialReason,
    AllowlistPolicy,
    DropReason,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger._internal import normalize_timestamp  # noqa: E402
from dapr_ledger.errors import KeyNotFoundError, KeyResolutionTransientError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    HeadAttestationData,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StreamSnapshot,
    StreamSnapshotData,
)
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402
from dapr_ledger.verification import (  # noqa: E402
    EntryVerificationResult,
    RejectedEvent,
    canonical_entry_digest,
    canonical_snapshot_digest,
    checkpoint_matches_event,
    checkpoint_records_equivalent,
    compute_checkpoint_hash,
    safe_compute_checkpoint_hash,
    verify_chain,
    verify_entry,
    verify_es256_signature,
    verify_head_attestation,
    verify_incoming,
    verify_incoming_attestation,
    verify_incoming_entry,
    verify_stream_snapshot,
)


class _StrictPayload(BaseModel):
    rps: int


class _TransientKeyResolver:
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        raise KeyResolutionTransientError("key backend temporarily down")


class TestVerificationModule(unittest.IsolatedAsyncioTestCase):
    def test_normalize_timestamp_and_digest_consistency(self) -> None:
        plus_two = datetime(2026, 12, 12, 14, 30, 0, tzinfo=timezone(timedelta(hours=2)))
        naive = datetime(2026, 12, 12, 12, 30, 0)
        self.assertEqual(normalize_timestamp(plus_two), "2026-12-12T12:30:00Z")
        self.assertEqual(normalize_timestamp(naive), "2026-12-12T12:30:00Z")
        self.assertEqual(normalize_timestamp("2026-12-12T14:30:00+02:00"), "2026-12-12T12:30:00Z")

        entry_dict = {
            "app_id": "cfg",
            "ledger_id": "app_cfg",
            "ledger_module_version": "0.1.0",
            "stream_key": "s1",
            "version": 1,
            "actor": "alice",
            "notes": "init",
            "timestamp": "2026-12-12T12:30:00Z",
            "prev_hash": None,
            "payload": {"rps": 100.0},
        }
        entry_model = LedgerEntryData.model_validate(entry_dict)
        self.assertEqual(
            canonical_entry_digest(entry_dict),
            canonical_entry_digest(entry_model),
        )

    async def test_verify_entry_outcomes_and_strict_local_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub1 = Path(tmp) / "k1.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=pub1)
            s2 = LocalSigner(Path(tmp) / "k2.pem")
            resolver = LocalPemKeyResolver(key_path=pub1)

            with self.assertRaises(KeyNotFoundError):
                await resolver.get_public_key("non-existent-key-id")

            entry = LedgerEntryData(
                app_id="cfg",
                ledger_id="app_cfg",
                ledger_module_version="0.1.0",
                stream_key="s1",
                version=1,
                actor="alice",
                notes="init",
                timestamp=datetime(2026, 12, 12, 12, 0, 0, tzinfo=UTC)
                .isoformat()
                .replace("+00:00", "Z"),
                prev_hash=None,
                payload={"rps": 100},
            )
            digest = canonical_entry_digest(entry)
            sig = base64.b64encode(await s1.sign(digest)).decode("ascii")

            ok = await verify_entry(
                entry,
                entry_hash=digest.hex(),
                key_id=s1.key_id,
                algorithm="ES256",
                signature=sig,
                key_resolver=resolver,
            )
            self.assertTrue(ok.is_valid)

            bad_alg = await verify_entry(
                entry,
                entry_hash=digest.hex(),
                key_id=s1.key_id,
                algorithm="RS256",
                signature=sig,
                key_resolver=resolver,
            )
            self.assertEqual(bad_alg.tamper_reasons, ["unsupported_algorithm"])

            bad_hash = await verify_entry(
                entry,
                entry_hash="0" * 64,
                key_id=s1.key_id,
                algorithm="ES256",
                signature=sig,
                key_resolver=resolver,
            )
            self.assertEqual(bad_hash.tamper_reasons, ["entry_hash_mismatch"])

            unknown_key = await verify_entry(
                entry,
                entry_hash=digest.hex(),
                key_id=s2.key_id,
                algorithm="ES256",
                signature=sig,
                key_resolver=resolver,
            )
            self.assertEqual(unknown_key.tamper_reasons, ["unknown_signing_key"])

            bad_sig = await verify_entry(
                entry,
                entry_hash=digest.hex(),
                key_id=s1.key_id,
                algorithm="ES256",
                signature=base64.b64encode(b"x" * 64).decode("ascii"),
                key_resolver=resolver,
            )
            self.assertEqual(bad_sig.tamper_reasons, ["signature_invalid"])

            with self.assertRaises(KeyResolutionTransientError):
                await verify_entry(
                    entry,
                    entry_hash=digest.hex(),
                    key_id=s1.key_id,
                    algorithm="ES256",
                    signature=sig,
                    key_resolver=_TransientKeyResolver(),
                )

    async def test_verify_chain_rotated_keys_and_tamper_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "k1.pub.pem"
            p2 = Path(tmp) / "k2.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=p1)
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=p2)
            storage = InMemoryLedgerStorage()
            pub = NullPublisher()

            resolver = LocalPemKeyResolver(keys_by_id={s1.key_id: p1, s2.key_id: p2})
            rt1 = LedgerRuntime.create(
                app_id="cfg", storage=storage, signer=s1, publisher=pub, key_resolver=resolver
            )
            await rt1.get_ledger("l1", stream_key="stream_key").append(
                {"rps": 10}, actor="a", notes="v1", stream_key="s1"
            )
            rt2 = LedgerRuntime.create(
                app_id="cfg", storage=storage, signer=s2, publisher=pub, key_resolver=resolver
            )
            await rt2.get_ledger("l1", stream_key="stream_key").append(
                {"rps": 20}, actor="a", notes="v2", stream_key="s1"
            )
            await rt2.get_ledger("l1", stream_key="stream_key").append(
                {"rps": 30}, actor="a", notes="v3", stream_key="s1"
            )

            docs = await storage.get_history("l1", "s1")

            ok_chain = await verify_chain(docs, key_resolver=resolver, schema=_StrictPayload)
            self.assertEqual([c.status for c in ok_chain], ["valid", "valid", "valid"])

            # Anchored partial chain starting at v2
            anchored = await verify_chain(
                docs[1:], key_resolver=resolver, schema=_StrictPayload, expected_start_version=2
            )
            self.assertEqual([c.status for c in anchored], ["valid", "valid"])

            # Inject version gap, prev_hash mismatch, schema violation, missing actor/notes
            broken: list[dict[str, Any]] = [
                docs[0].model_dump(mode="json"),
                {
                    **docs[2].model_dump(mode="json"),
                    "payload": {"rps": "not-an-int"},
                    "actor": " ",
                    "notes": "",
                },
            ]
            bad_chain = await verify_chain(broken, key_resolver=resolver, schema=_StrictPayload)
            self.assertEqual(bad_chain[1].status, "tampered")
            reasons = bad_chain[1].tamper_reasons
            self.assertIn("version_gap:expected_2_got_3", reasons)
            self.assertIn("prev_hash_mismatch", reasons)
            self.assertIn("schema_violation", reasons)
            self.assertIn("notes_missing_or_invalid", reasons)
            self.assertIn("actor_missing_or_invalid", reasons)

    async def test_signature_attestation_and_snapshot_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})

            # Malformed base64 and non-64-byte decoded signature
            self.assertFalse(verify_es256_signature(signer.public_key, b"0" * 32, "!!!not-b64!!!"))
            self.assertFalse(
                verify_es256_signature(
                    signer.public_key, b"0" * 32, base64.b64encode(b"short").decode("ascii")
                )
            )

            # Uncanonicalizable head attestation payload
            bad_att = HeadAttestationData.model_construct(
                app_id="\ud800",
                ledger_id="l1",
                ledger_module_version="0.1.0",
                attested_at="2026-12-12T12:00:00Z",
                streams={"s1": (1, "a" * 64)},
            )
            bad_att_res = await verify_head_attestation(
                bad_att,
                attestation_hash="0" * 64,
                key_id=signer.key_id,
                algorithm="ES256",
                signature=base64.b64encode(b"x" * 64).decode("ascii"),
                key_resolver=resolver,
            )
            self.assertEqual(bad_att_res.tamper_reasons, ["non_canonical_payload"])

            # Snapshot context mismatch + invalid timestamp + uncanonicalizable data
            bad_snap_data = StreamSnapshotData.model_construct(
                app_id="wrong-app",
                ledger_id="wrong-ledger",
                stream_key="\ud800",
                version=1,
                entry_hash="a" * 64,
                created_at="not-a-timestamp",
                ledger_module_version="0.1.0",
            )
            bad_snap = StreamSnapshot.model_construct(
                snapshot=bad_snap_data,
                snapshot_hash="0" * 64,
                key_id=signer.key_id,
                algorithm="ES256",
                signature=base64.b64encode(b"x" * 64).decode("ascii"),
            )
            bad_snap_res = await verify_stream_snapshot(
                bad_snap,
                key_resolver=resolver,
                expected_app_id="cfg",
                expected_ledger_id="l1",
                expected_stream_key="s1",
            )
            self.assertEqual(
                bad_snap_res.tamper_reasons,
                [
                    "context_mismatch:app_id",
                    "context_mismatch:ledger_id",
                    "context_mismatch:stream_key",
                    "timestamp_missing_or_invalid",
                    "non_canonical_payload",
                ],
            )

            # Valid canonicalizable snapshot with context mismatch + invalid timestamp -> combines
            snap_data = StreamSnapshotData(
                app_id="wrong-app",
                ledger_id="l1",
                stream_key="s1",
                version=1,
                entry_hash="a" * 64,
                created_at="bad-ts",
                ledger_module_version="0.1.0",
            )
            digest = canonical_snapshot_digest(snap_data)
            sig = base64.b64encode(await signer.sign(digest)).decode("ascii")
            snap = StreamSnapshot(
                snapshot=snap_data,
                snapshot_hash=digest.hex(),
                key_id=signer.key_id,
                algorithm="ES256",
                signature=sig,
            )
            snap_res = await verify_stream_snapshot(
                snap,
                key_resolver=resolver,
                expected_app_id="cfg",
                expected_ledger_id="l1",
                expected_stream_key="s1",
            )
            self.assertEqual(
                snap_res.tamper_reasons,
                ["context_mismatch:app_id", "timestamp_missing_or_invalid"],
            )

    def test_checkpoint_proof_helpers_and_edge_cases(self) -> None:
        entry = LedgerEntryData(
            app_id="cfg",
            ledger_id="l1",
            ledger_module_version="0.1.0",
            stream_key="s1",
            version=1,
            actor="alice",
            notes="init",
            timestamp="2026-12-12T12:00:00Z",
            prev_hash=None,
            payload={"ok": True},
        )
        cp_hash = compute_checkpoint_hash(
            entry_hash="a" * 64,
            prev_checkpoint_hash=None,
            start_version=1,
            key_id="kid-1",
            algorithm="ES256",
            signature="sig-a",
        )
        self.assertEqual(
            safe_compute_checkpoint_hash(
                entry_hash="a" * 64,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id="kid-1",
                algorithm="ES256",
                signature="sig-a",
            ),
            cp_hash,
        )
        self.assertIsNone(
            safe_compute_checkpoint_hash(
                entry_hash="a" * 64,
                prev_checkpoint_hash=None,
                start_version=(1 << 53) + 1,
                key_id="kid-1",
                algorithm="ES256",
                signature="sig-a",
            )
        )

        rec_a = CheckpointRecord(
            entry=entry,
            entry_hash="a" * 64,
            checkpoint_hash=cp_hash,
            prev_checkpoint_hash=None,
            start_version=1,
            key_id="kid-1",
            algorithm="ES256",
            signature="sig-a",
            accepted_at="2026-12-12T12:00:01Z",
        )
        rec_b = rec_a.model_copy(
            update={
                "entry": entry.model_copy(update={"timestamp": "2026-12-12T14:00:00+02:00"}),
                "signature": "sig-b",
            }
        )
        self.assertTrue(checkpoint_records_equivalent(rec_a, rec_b))
        self.assertFalse(
            checkpoint_records_equivalent(rec_a, rec_a.model_copy(update={"key_id": "kid-2"}))
        )
        bad_ts_rec = rec_a.model_copy(
            update={"entry": entry.model_copy(update={"timestamp": "not-a-timestamp"})}
        )
        self.assertFalse(checkpoint_records_equivalent(rec_a, bad_ts_rec))
        non_jcs_rec = rec_a.model_copy(
            update={"entry": entry.model_copy(update={"payload": {"big": (1 << 53) + 1}})}
        )
        self.assertFalse(checkpoint_records_equivalent(rec_a, non_jcs_rec))

        ev = LedgerEntryAppendedEvent(
            event_id="ev-1",
            entry=rec_b.entry,
            entry_hash="a" * 64,
            key_id="kid-1",
            algorithm="ES256",
            signature="sig-b",
        )
        self.assertTrue(checkpoint_matches_event(rec_a, ev))

    async def test_allowlist_decision_invariants_and_incoming_verification(self) -> None:
        with self.assertRaises(ValueError):
            AllowlistDecision(allowed=True, reason=AllowlistDenialReason.UNAUTHORIZED_APP_ID)
        with self.assertRaises(ValueError):
            AllowlistDecision(allowed=True, detail="oops")
        with self.assertRaises(ValueError):
            AllowlistDecision(allowed=False, reason=None, detail="missing_reason")
        with self.assertRaises(ValueError):
            AllowlistDecision(
                allowed=False, reason=AllowlistDenialReason.UNAUTHORIZED_APP_ID, detail=""
            )

        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )

            bad_ts_entry = LedgerEntryData(
                app_id="app1",
                ledger_id="orders",
                ledger_module_version="0.1.0",
                stream_key="s1",
                version=1,
                actor="alice",
                notes="init",
                timestamp="not-a-timestamp",
                prev_hash=None,
                payload={"x": 1},
            )
            bad_ts_res = await verify_entry(
                bad_ts_entry,
                entry_hash="0" * 64,
                key_id=signer.key_id,
                algorithm="ES256",
                signature="AA==",
                key_resolver=resolver,
            )
            self.assertEqual(bad_ts_res.tamper_reasons, ["invalid_timestamp"])

            with self.assertRaises(ValueError):
                await verify_incoming(
                    {}, key_resolver=resolver, policy=policy, expected_app_ids={"a"}
                )
            with self.assertRaises(ValueError):
                await verify_incoming_entry(
                    {}, key_resolver=resolver, policy=policy, allowed_key_ids={"k"}
                )

            good_ev = {
                "event_type": "ledger_entry_appended",
                "event_version": 1,
                "event_id": "ev-1",
                "entry": bad_ts_entry.model_copy(
                    update={"timestamp": "2026-12-12T12:00:00Z"}
                ).model_dump(mode="json"),
                "entry_hash": "0" * 64,
                "key_id": signer.key_id,
                "algorithm": "ES256",
                "signature": base64.b64encode(b"x" * 64).decode("ascii"),
            }
            with patch(
                "dapr_ledger.verification.verify_entry",
                return_value=EntryVerificationResult("h", b"d", ["unsupported_algorithm"]),
            ):
                rej_alg = await verify_incoming_entry(good_ev, key_resolver=resolver)
            assert isinstance(rej_alg, RejectedEvent)
            self.assertEqual(rej_alg.reason, DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM)

            with patch(
                "dapr_ledger.verification.verify_entry",
                return_value=EntryVerificationResult("h", b"d", ["unmapped_tamper"]),
            ):
                rej_unk = await verify_incoming_entry(good_ev, key_resolver=resolver)
            assert isinstance(rej_unk, RejectedEvent)
            self.assertEqual(rej_unk.reason, DropReason.SIGNATURE_INVALID)

            att_ev = {
                "event_type": "head_attestation",
                "event_version": 1,
                "event_id": "att-1",
                "attestation": {
                    "attestation_type": "dapr-ledger/head-attestation/v1",
                    "app_id": "other-app",
                    "ledger_id": "orders",
                    "ledger_module_version": "0.1.0",
                    "attested_at": "2026-12-12T12:00:00Z",
                    "heads": [],
                },
                "attestation_hash": "0" * 64,
                "key_id": signer.key_id,
                "algorithm": "ES256",
                "signature": base64.b64encode(b"x" * 64).decode("ascii"),
            }
            rej_att = await verify_incoming_attestation(
                att_ev, key_resolver=resolver, policy=policy
            )
            assert isinstance(rej_att, RejectedEvent)
            self.assertEqual(rej_att.reason, DropReason.UNAUTHORIZED_APP_ID)
            self.assertEqual(rej_att.detail, "attestation_rejected:unauthorized_app_id:other-app")


if __name__ == "__main__":
    unittest.main()
