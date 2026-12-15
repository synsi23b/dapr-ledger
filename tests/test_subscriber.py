from __future__ import annotations

import base64
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    DeliveryResult,
    DroppedEvent,
    DropReason,
    LedgerEntryAppendedEvent,
    LedgerSubscriber,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.errors import KeyResolutionTransientError, StorageUnavailableError  # noqa: E402
from dapr_ledger.jcs import canonicalize  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, LedgerEntryData  # noqa: E402
from dapr_ledger.verification import utc_now_iso  # noqa: E402


class _WorkTypePayload(BaseModel):
    type: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)


async def _signed_event(
    signer: LocalSigner,
    *,
    app_id: str = "time-tracker",
    ledger_id: str = "work_types",
    stream_key: str = "dev",
    version: int = 1,
    actor: str = "alice@example.com",
    notes: str = "init",
    prev_hash: str | None = None,
    payload: dict[str, Any] | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    entry = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version=dapr_ledger.__version__,
        stream_key=stream_key,
        version=version,
        actor=actor,
        notes=notes,
        timestamp=timestamp if timestamp is not None else utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload if payload is not None else {"type": stream_key, "label": "Development"},
    )
    digest = hashlib.sha256(canonicalize(entry.model_dump(mode="json"))).digest()
    sig = base64.b64encode(await signer.sign(digest)).decode("ascii")
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=digest.hex(),
        entry=entry,
        entry_hash=digest.hex(),
        key_id=signer.key_id,
        algorithm="ES256",
        signature=sig,
    ).model_dump(mode="json")


class TestLedgerSubscriber(unittest.IsolatedAsyncioTestCase):
    def test_init_validation_and_readonly_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            policy = AllowlistPolicy(AllowlistConfig(allow_all_local=True))

            sub = LedgerSubscriber(
                key_resolver=resolver,
                policy=policy,
                ledger_id="work_types",
                on_entry=lambda _ev, _payload: None,
            )
            self.assertIs(sub.policy, policy)
            with self.assertRaises(AttributeError):
                sub.policy = policy  # type: ignore[misc]

            with self.assertRaises(TypeError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    on_entry=lambda _ev, _payload: None,
                    schema=dict,  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    policy=policy,
                    expected_app_id="time-tracker",
                    on_entry=lambda _ev, _payload: None,
                )
            with self.assertRaises(ValueError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    policy=policy,
                    allowed_key_ids="kid-1",
                    on_entry=lambda _ev, _payload: None,
                )

    async def test_valid_delivery_with_and_without_schema_and_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            seen_models: list[tuple[LedgerEntryAppendedEvent, _WorkTypePayload]] = []

            async def _on_typed(ev: LedgerEntryAppendedEvent, model: _WorkTypePayload) -> None:
                seen_models.append((ev, model))

            sub_typed = LedgerSubscriber(
                key_resolver=resolver,
                schema=_WorkTypePayload,
                expected_app_id="time-tracker",
                ledger_id="work_types",
                allowed_key_ids=[signer.key_id],
                on_entry=_on_typed,
            )

            ev1 = await _signed_event(signer)
            r1 = await sub_typed.handle_event({"data": ev1})
            self.assertEqual(r1, DeliveryResult(action="SUCCESS", detail="accepted"))
            self.assertEqual(len(seen_models), 1)
            self.assertIsInstance(seen_models[0][0], LedgerEntryAppendedEvent)
            self.assertIsInstance(seen_models[0][1], _WorkTypePayload)
            self.assertEqual(seen_models[0][1].label, "Development")

            # Direct unwrapped process_raw_event also works
            r_raw_ok = await sub_typed.process_raw_event(ev1)
            self.assertEqual(r_raw_ok, DeliveryResult(action="SUCCESS", detail="accepted"))
            self.assertEqual(len(seen_models), 2)

            # Non-matching ledger_id is ignored with SUCCESS and never calls on_entry or on_drop
            ev_other_ledger = await _signed_event(
                signer,
                ledger_id="verified_days",
                payload={"user": "alice"},
            )
            r_ignored = await sub_typed.handle_event(ev_other_ledger)
            self.assertEqual(r_ignored, DeliveryResult(action="SUCCESS", detail="ignored_ledger"))
            self.assertEqual(len(seen_models), 2)

            # Without schema, raw dict payload is passed and custom DeliveryResult wins
            seen_raw: list[tuple[LedgerEntryAppendedEvent, dict[str, Any]]] = []

            def _on_raw(ev: LedgerEntryAppendedEvent, payload: dict[str, Any]) -> DeliveryResult:
                seen_raw.append((ev, payload))
                return DeliveryResult(action="DROP", detail="custom_handler_drop")

            sub_raw = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=_on_raw,
            )
            r_raw = await sub_raw.handle_event(ev1)
            self.assertEqual(r_raw, DeliveryResult(action="DROP", detail="custom_handler_drop"))
            self.assertIsInstance(seen_raw[0][1], dict)
            self.assertEqual(seen_raw[0][1]["type"], "dev")

    async def test_all_drop_reasons_and_on_drop_functor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            rogue = LocalSigner(Path(tmp) / "rogue.pem")
            resolver = LocalPemKeyResolver(key_path=pub)

            dropped_log: list[DroppedEvent] = []

            async def _on_drop(item: DroppedEvent) -> None:
                dropped_log.append(item)

            sub = LedgerSubscriber(
                key_resolver=resolver,
                schema=_WorkTypePayload,
                expected_app_id="time-tracker",
                allowed_key_ids=signer.key_id,
                on_entry=lambda _ev, _m: None,
                on_drop=_on_drop,
            )

            # 1. Malformed JSON bytes + non-dict payload
            res_json = await sub.handle_bytes(b"{not-json")
            self.assertEqual(res_json.action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_EVENT_PAYLOAD)

            res_wrap = await sub.handle_event({"data": ["not-a-dict"]})
            self.assertEqual(res_wrap.action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_EVENT_PAYLOAD)

            # 2. Invalid event schema (both str and non-str event_id)
            res_schema = await sub.handle_event({"event_id": "e-bad", "bad": 1})
            self.assertEqual(res_schema.action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_EVENT_SCHEMA)
            self.assertEqual(dropped_log[-1].event_id, "e-bad")

            res_schema_int = await sub.handle_event({"event_id": 123, "bad": 1})
            self.assertEqual(res_schema_int.action, "DROP")
            self.assertIsNone(dropped_log[-1].event_id)

            # 3. Unsupported version / algorithm
            base_ev = await _signed_event(signer)
            bad_ver = {**base_ev, "event_version": 2}
            self.assertEqual((await sub.handle_event(bad_ver)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM)

            bad_alg = {**base_ev, "algorithm": "HS256"}
            self.assertEqual((await sub.handle_event(bad_alg)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM)

            # 4. Unauthorized app_id via expected_app_id
            ev_spoof = await _signed_event(signer, app_id="evil-app")
            self.assertEqual((await sub.handle_event(ev_spoof)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.UNAUTHORIZED_APP_ID)

            # 5. Unauthorized key_id via allowed_key_ids
            ev_rogue = await _signed_event(rogue)
            self.assertEqual((await sub.handle_event(ev_rogue)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.UNAUTHORIZED_KEY_ID)

            # 6. Unknown signing key (no allowed_key_ids filter)
            sub_open = LedgerSubscriber(
                key_resolver=resolver,
                schema=_WorkTypePayload,
                on_entry=lambda _ev, _m: None,
                on_drop=_on_drop,
            )
            self.assertEqual((await sub_open.handle_event(ev_rogue)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.UNKNOWN_SIGNING_KEY)

            # 7. Entry hash mismatch
            tampered_hash = {
                **base_ev,
                "entry": {**base_ev["entry"], "notes": "tampered"},
            }
            self.assertEqual((await sub.handle_event(tampered_hash)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.ENTRY_HASH_MISMATCH)

            # 8. Signature invalid
            bad_sig = {**base_ev, "signature": base64.b64encode(b"\x01" * 64).decode("ascii")}
            self.assertEqual((await sub.handle_event(bad_sig)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.SIGNATURE_INVALID)

            # 9. Non-canonical payload (NaN)
            nan_ev = {
                **base_ev,
                "entry": {**base_ev["entry"], "payload": {"type": "dev", "label": float("nan")}},
            }
            self.assertEqual((await sub.handle_event(nan_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.NON_CANONICAL_PAYLOAD)

            # 10. Invalid timestamp caught directly through the interface (no monkeypatch)
            bad_ts_ev = {
                **base_ev,
                "entry": {**base_ev["entry"], "timestamp": "not-a-timestamp"},
            }
            self.assertEqual((await sub.handle_event(bad_ts_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_TIMESTAMP)

            # 11. Missing actor or notes (whitespace)
            ws_ev = await _signed_event(signer, actor="   ")
            self.assertEqual((await sub.handle_event(ws_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.MISSING_ACTOR_OR_NOTES)

            # 12. Invalid payload schema against Pydantic model
            bad_payload_ev = await _signed_event(signer, payload={"wrong": "shape"})
            self.assertEqual((await sub.handle_event(bad_payload_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_PAYLOAD_SCHEMA)

    async def test_policy_drop_reasons_attestations_and_transient_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            drops: list[DroppedEvent] = []

            def _custom_drop(d: DroppedEvent) -> DeliveryResult:
                drops.append(d)
                return DeliveryResult(action="DROP", detail=f"seen:{d.reason}")

            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "time-tracker": AppAllowlistEntry(
                            ledgers=["work_types"],
                            key_ids=[signer.key_id],
                        )
                    }
                )
            )
            sub = LedgerSubscriber(
                key_resolver=resolver,
                policy=policy,
                on_entry=lambda _ev, _p: None,
                on_drop=_custom_drop,
            )

            ev_bad_app = await _signed_event(signer, app_id="other-app")
            r_app = await sub.handle_event(ev_bad_app)
            self.assertEqual(r_app.detail, "seen:unauthorized_app_id")

            ev_bad_ledger = await _signed_event(signer, ledger_id="other_ledger")
            r_ldg = await sub.handle_event(ev_bad_ledger)
            self.assertEqual(r_ldg.detail, "seen:unauthorized_ledger_id")

            other_signer = LocalSigner(Path(tmp) / "other.pem")
            ev_bad_key = await _signed_event(other_signer)
            r_key = await sub.handle_event(ev_bad_key)
            self.assertEqual(r_key.detail, "seen:unauthorized_key_id")

            # Head attestations are always ignored by LedgerSubscriber
            att_body = {"event_type": "head_attestation", "event_id": "att-1"}
            r_att_ignored = await sub.handle_event(att_body)
            self.assertEqual(
                r_att_ignored, DeliveryResult(action="SUCCESS", detail="ignored_head_attestation")
            )

            # Transient errors -> RETRY in handle_event, process_raw_event, and on_entry
            valid_ev = await _signed_event(signer)
            with patch.object(
                resolver, "get_public_key", side_effect=KeyResolutionTransientError("kv down")
            ):
                r_kv_err = await sub.handle_event(valid_ev)
                r_raw_err = await sub.process_raw_event(valid_ev)
            self.assertEqual(r_kv_err, DeliveryResult(action="RETRY", detail="kv down"))
            self.assertEqual(r_raw_err, DeliveryResult(action="RETRY", detail="kv down"))

            def _raise_storage(_ev: LedgerEntryAppendedEvent, _p: dict[str, Any]) -> None:
                raise StorageUnavailableError("storage down")

            sub_err = LedgerSubscriber(
                key_resolver=resolver,
                policy=policy,
                on_entry=_raise_storage,
            )
            self.assertEqual(
                await sub_err.handle_event(valid_ev),
                DeliveryResult(action="RETRY", detail="storage down"),
            )
            self.assertEqual(
                await sub_err.handle_event({"bad": "event"}),
                DeliveryResult(action="DROP", detail="invalid_event_schema:6"),
            )


if __name__ == "__main__":
    unittest.main()
