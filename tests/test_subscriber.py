from __future__ import annotations

import base64
import builtins
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    DroppedEvent,
    DropReason,
    LedgerEntryAppendedEvent,
    LedgerSubscriber,
    LocalPemKeyResolver,
    LocalSigner,
    ProcessResult,
)
from dapr_ledger.errors import KeyResolutionTransientError, StorageUnavailableError  # noqa: E402
from dapr_ledger.jcs import canonicalize  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, LedgerEntryData  # noqa: E402
from dapr_ledger.verification import EntryVerificationResult, utc_now_iso  # noqa: E402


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
) -> dict[str, Any]:
    entry = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version=dapr_ledger.__version__,
        stream_key=stream_key,
        version=version,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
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
    def test_init_validation_and_subscription_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            sub = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=lambda _ev, _payload: None,
                pubsub_name="custom-ps",
                topic="custom-topic",
                route="/events/custom",
            )
            self.assertEqual(
                sub.subscription_config(),
                {
                    "pubsubname": "custom-ps",
                    "topic": "custom-topic",
                    "route": "/events/custom",
                },
            )

            with self.assertRaises(TypeError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    on_entry=lambda _ev, _payload: None,
                    schema=dict,  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    on_entry=lambda _ev, _payload: None,
                    pubsub_name="   ",
                )
            with self.assertRaises(ValueError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    on_entry=lambda _ev, _payload: None,
                    topic="   ",
                )
            with self.assertRaises(ValueError):
                LedgerSubscriber(
                    key_resolver=resolver,
                    on_entry=lambda _ev, _payload: None,
                    route="events/no-leading-slash",
                )

    async def test_valid_delivery_with_and_without_schema_and_callbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            seen_models: list[tuple[LedgerEntryAppendedEvent, _WorkTypePayload]] = []

            async def _on_typed(ev: LedgerEntryAppendedEvent, model: _WorkTypePayload) -> None:
                seen_models.append((ev, model))

            sub_typed = LedgerSubscriber[_WorkTypePayload](
                key_resolver=resolver,
                schema=_WorkTypePayload,
                expected_app_id="time-tracker",
                ledger_id="work_types",
                allowed_key_ids=[signer.key_id],
                on_entry=_on_typed,
            )

            ev1 = await _signed_event(signer)
            r1 = await sub_typed.handle_event({"data": ev1})
            self.assertEqual(r1, ProcessResult(action="SUCCESS", detail="accepted"))
            self.assertEqual(len(seen_models), 1)
            self.assertIsInstance(seen_models[0][0], LedgerEntryAppendedEvent)
            self.assertIsInstance(seen_models[0][1], _WorkTypePayload)
            self.assertEqual(seen_models[0][1].label, "Development")

            # Non-matching ledger_id is ignored with SUCCESS and never calls on_entry or on_drop
            ev_other_ledger = await _signed_event(
                signer,
                ledger_id="verified_days",
                payload={"user": "alice"},
            )
            r_ignored = await sub_typed.handle_event(ev_other_ledger)
            self.assertEqual(r_ignored, ProcessResult(action="SUCCESS", detail="ignored_ledger"))
            self.assertEqual(len(seen_models), 1)

            # Without schema, raw dict payload is passed and custom ProcessResult from on_entry wins
            seen_raw: list[tuple[LedgerEntryAppendedEvent, dict[str, Any]]] = []

            def _on_raw(ev: LedgerEntryAppendedEvent, payload: dict[str, Any]) -> ProcessResult:
                seen_raw.append((ev, payload))
                return ProcessResult(action="DROP", detail="custom_handler_drop")

            sub_raw = LedgerSubscriber[dict[str, Any]](
                key_resolver=resolver,
                on_entry=_on_raw,
            )
            r_raw = await sub_raw.handle_event(ev1)
            self.assertEqual(r_raw, ProcessResult(action="DROP", detail="custom_handler_drop"))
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

            sub = LedgerSubscriber[_WorkTypePayload](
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
            sub_open = LedgerSubscriber[_WorkTypePayload](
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

            # 10. Missing actor or notes (whitespace)
            ws_ev = await _signed_event(signer, actor="   ")
            self.assertEqual((await sub.handle_event(ws_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.MISSING_ACTOR_OR_NOTES)

            # 11. Invalid timestamp caught after verify_entry
            with patch("dapr_ledger.subscriber.normalize_timestamp", side_effect=ValueError("ts")):
                self.assertEqual((await sub.handle_event(base_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_TIMESTAMP)

            # 12. Invalid payload schema against Pydantic model
            bad_payload_ev = await _signed_event(signer, payload={"wrong": "shape"})
            self.assertEqual((await sub.handle_event(bad_payload_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.INVALID_PAYLOAD_SCHEMA)

            # 13. Fallback tamper mapping when verify_entry returns an unknown reason
            with patch(
                "dapr_ledger.subscriber.verify_entry",
                return_value=EntryVerificationResult("h", b"d", ["unmapped_reason"]),
            ):
                self.assertEqual((await sub.handle_event(base_ev)).action, "DROP")
            self.assertEqual(dropped_log[-1].reason, DropReason.SIGNATURE_INVALID)

    async def test_policy_drop_reasons_attestations_and_transient_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            drops: list[DroppedEvent] = []

            def _custom_drop(d: DroppedEvent) -> ProcessResult:
                drops.append(d)
                return ProcessResult(action="DROP", detail=f"seen:{d.reason}")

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

            class _RejectPolicy:
                def is_authorized(
                    self, app_id: str, ledger_id: str, key_id: str
                ) -> tuple[bool, str | None]:
                    return False, None

            sub.policy = _RejectPolicy()
            r_gen = await sub.handle_event(await _signed_event(signer))
            self.assertEqual(r_gen.detail, "seen:unauthorized_producer")
            self.assertEqual(drops[-1].reason, DropReason.UNAUTHORIZED_PRODUCER)

            # Attestations: ignored by default, routed when on_attestation is set
            sub.policy = None
            att_body = {"event_type": "head_attestation", "event_id": "att-1"}
            r_att_ignored = await sub.handle_event(att_body)
            self.assertEqual(
                r_att_ignored, ProcessResult(action="SUCCESS", detail="ignored_head_attestation")
            )

            sub_att_none = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=lambda _ev, _p: None,
                on_attestation=lambda _raw: None,
            )
            self.assertEqual(
                await sub_att_none.handle_event(att_body),
                ProcessResult(action="SUCCESS", detail="attestation_handled"),
            )

            sub_att_res = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=lambda _ev, _p: None,
                on_attestation=lambda _raw: ProcessResult(action="RETRY", detail="att_retry"),
            )
            self.assertEqual(
                await sub_att_res.handle_event(att_body),
                ProcessResult(action="RETRY", detail="att_retry"),
            )

            # Transient errors -> RETRY in both handle_event and process_raw_event
            def _raise_storage(_raw: dict[str, Any]) -> ProcessResult:
                raise StorageUnavailableError("storage down")

            sub_att_err = LedgerSubscriber(
                key_resolver=resolver,
                on_entry=lambda _ev, _p: None,
                on_attestation=_raise_storage,
            )
            r_att_err = await sub_att_err.handle_event(att_body)
            self.assertEqual(r_att_err.action, "RETRY")

            with patch.object(
                resolver, "get_public_key", side_effect=KeyResolutionTransientError("kv down")
            ):
                r_kv_err = await sub.handle_event(await _signed_event(signer))
            self.assertEqual(r_kv_err.action, "RETRY")

    async def test_mount_fastapi_routes_auth_and_size_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            received: list[str] = []
            dropped: list[DropReason] = []

            sub = LedgerSubscriber[_WorkTypePayload](
                key_resolver=resolver,
                schema=_WorkTypePayload,
                expected_app_id="time-tracker",
                ledger_id="work_types",
                on_entry=lambda ev, wt: received.append(f"{ev.entry.stream_key}:{wt.label}"),
                on_drop=lambda d: dropped.append(d.reason),
                pubsub_name="my-pubsub",
                topic="my-topic",
                route="/events/my-topic",
            )

            with self.assertRaises(ValueError):
                sub.mount_fastapi(FastAPI(), max_event_bytes=0)
            with self.assertRaises(ValueError):
                sub.mount_fastapi(FastAPI(), max_event_bytes=True)

            real_import = builtins.__import__

            def _block_fastapi(name: str, *args: Any, **kwargs: Any) -> Any:
                if name == "fastapi":
                    raise ImportError("no fastapi")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=_block_fastapi):
                with self.assertRaisesRegex(ImportError, "dapr-ledger\\[fastapi\\]"):
                    sub.mount_fastapi(FastAPI())

            # App with token auth
            app = FastAPI()
            sub.mount_fastapi(app, app_api_token="secret-token", max_event_bytes=2048)

            ev = await _signed_event(signer)
            with TestClient(app) as client:
                self.assertEqual(client.get("/dapr/subscribe").status_code, 401)
                self.assertEqual(
                    client.get("/dapr/subscribe", headers={"dapr-api-token": "wrong"}).status_code,
                    401,
                )
                sub_resp = client.get("/dapr/subscribe", headers={"dapr-api-token": "secret-token"})
                self.assertEqual(sub_resp.status_code, 200)
                self.assertEqual(
                    sub_resp.json(),
                    [
                        {
                            "pubsubname": "my-pubsub",
                            "topic": "my-topic",
                            "route": "/events/my-topic",
                        }
                    ],
                )

                # Oversized body rejected with 413 (stream check and content-length check)
                too_big = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token"},
                    content=b"x" * 2049,
                )
                self.assertEqual(too_big.status_code, 413)

                too_big_hdr = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token", "content-length": "999999"},
                    content=b"{}",
                )
                self.assertEqual(too_big_hdr.status_code, 413)

                # Valid delivery
                ok = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token"},
                    json={"data": ev},
                )
                self.assertEqual(ok.status_code, 200)
                self.assertEqual(ok.json(), {"status": "SUCCESS"})

                # Malformed JSON -> DROP via on_drop
                bad = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token"},
                    content=b"{broken",
                )
                self.assertEqual(bad.status_code, 200)
                self.assertEqual(bad.json(), {"status": "DROP"})

            self.assertEqual(received, ["dev:Development"])
            self.assertEqual(dropped, [DropReason.INVALID_EVENT_PAYLOAD])

            # App without token auth and without /dapr/subscribe registration
            app_no_sub = FastAPI()
            sub.mount_fastapi(app_no_sub, register_subscribe_route=False)
            with TestClient(app_no_sub) as client:
                self.assertEqual(client.get("/dapr/subscribe").status_code, 404)
                ok2 = client.post("/events/my-topic", json=ev)
                self.assertEqual(ok2.status_code, 200)
                self.assertEqual(ok2.json(), {"status": "SUCCESS"})


if __name__ == "__main__":
    unittest.main()
