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

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    DropReason,
    LedgerEntryAppendedEvent,
    LedgerSubscriber,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger._internal import utc_now_iso  # noqa: E402
from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub  # noqa: E402
from dapr_ledger.jcs import canonicalize  # noqa: E402
from dapr_ledger.models import LedgerEntryData  # noqa: E402


class _WorkTypePayload(BaseModel):
    type: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)


async def _signed_event(
    signer: LocalSigner,
    *,
    ledger_id: str = "work_types",
    stream_key: str = "dev",
) -> dict[str, Any]:
    entry = LedgerEntryData(
        app_id="time-tracker",
        ledger_id=ledger_id,
        ledger_module_version=dapr_ledger.__version__,
        stream_key=stream_key,
        version=1,
        actor="alice@example.com",
        notes="init",
        timestamp=utc_now_iso(),
        prev_hash=None,
        payload={"type": stream_key, "label": "Development"},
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


class TestFastApiIngress(unittest.IsolatedAsyncioTestCase):
    def test_route_and_mount_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)
            sub = LedgerSubscriber(key_resolver=resolver, on_entry=lambda _ev, _p: None)

            with self.assertRaises(ValueError):
                DaprPubSubRoute(handler=sub, pubsub_name="   ")
            with self.assertRaises(ValueError):
                DaprPubSubRoute(handler=sub, topic="   ")
            with self.assertRaises(ValueError):
                DaprPubSubRoute(handler=sub, route="events/no-leading-slash")
            with self.assertRaises(TypeError):
                DaprPubSubRoute(handler="not-a-handler")  # type: ignore[arg-type]

            with self.assertRaises(TypeError):
                mount_dapr_pubsub(FastAPI(), sub)  # type: ignore[call-arg]
            for bad_token in (None, "", "   ", 123):
                with self.assertRaises(ValueError):
                    mount_dapr_pubsub(FastAPI(), sub, app_api_token=bad_token)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(FastAPI(), sub, app_api_token="tok", max_event_bytes=0)
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(FastAPI(), sub, app_api_token="tok", max_event_bytes=True)
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(FastAPI(), [], app_api_token="tok")
            with self.assertRaises(TypeError):
                mount_dapr_pubsub(FastAPI(), "bad-route", app_api_token="tok")  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                mount_dapr_pubsub(FastAPI(), ["bad-item"], app_api_token="tok")  # type: ignore[list-item]
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(
                    FastAPI(),
                    [
                        DaprPubSubRoute(handler=sub, topic="t1", route="/events/same"),
                        DaprPubSubRoute(handler=sub, topic="t2", route="/events/same"),
                    ],
                    app_api_token="tok",
                )
            with self.assertRaises(ValueError):
                mount_dapr_pubsub(
                    FastAPI(),
                    [
                        DaprPubSubRoute(handler=sub, topic="same-topic", route="/events/a"),
                        DaprPubSubRoute(handler=sub, topic="same-topic", route="/events/b"),
                    ],
                    app_api_token="tok",
                )

            real_import = builtins.__import__

            def _block_fastapi(name: str, *args: Any, **kwargs: Any) -> Any:
                if name == "fastapi":
                    raise ImportError("no fastapi")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=_block_fastapi):
                with self.assertRaisesRegex(ImportError, "dapr-ledger\\[fastapi\\]"):
                    mount_dapr_pubsub(FastAPI(), sub, app_api_token="tok")

    async def test_single_multi_route_lifespan_token_and_size_limits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub)
            resolver = LocalPemKeyResolver(key_path=pub)

            received: list[str] = []
            dropped: list[DropReason] = []

            sub_wt = LedgerSubscriber(
                key_resolver=resolver,
                schema=_WorkTypePayload,
                expected_app_id="time-tracker",
                ledger_id="work_types",
                on_entry=lambda ev, wt: received.append(f"{ev.entry.stream_key}:{wt.label}"),
                on_drop=lambda d: dropped.append(d.reason),
            )
            sub_audit = LedgerSubscriber(
                key_resolver=resolver,
                expected_app_id="time-tracker",
                ledger_id="audit",
                on_entry=lambda ev, _p: received.append(f"audit:{ev.entry.stream_key}"),
            )

            # Multi-route mount with token auth and size limits
            app = FastAPI()
            configs = mount_dapr_pubsub(
                app,
                [
                    DaprPubSubRoute(
                        handler=sub_wt,
                        pubsub_name="my-pubsub",
                        topic="my-topic",
                        route="/events/my-topic",
                    ),
                    DaprPubSubRoute(
                        handler=sub_audit,
                        pubsub_name="my-pubsub",
                        topic="audit-topic",
                        route="/events/audit",
                    ),
                ],
                app_api_token="secret-token",
                max_event_bytes=2048,
            )
            self.assertEqual(
                configs,
                [
                    {
                        "pubsubname": "my-pubsub",
                        "topic": "my-topic",
                        "route": "/events/my-topic",
                    },
                    {
                        "pubsubname": "my-pubsub",
                        "topic": "audit-topic",
                        "route": "/events/audit",
                    },
                ],
            )

            ev_wt = await _signed_event(signer)
            ev_audit = await _signed_event(signer, ledger_id="audit", stream_key="log1")
            with TestClient(app) as client:
                self.assertEqual(client.get("/dapr/subscribe").status_code, 401)
                self.assertEqual(
                    client.get("/dapr/subscribe", headers={"dapr-api-token": "wrong"}).status_code,
                    401,
                )
                sub_resp = client.get("/dapr/subscribe", headers={"dapr-api-token": "secret-token"})
                self.assertEqual(sub_resp.status_code, 200)
                self.assertEqual(sub_resp.json(), configs)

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

                ok = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token"},
                    json={"data": ev_wt},
                )
                self.assertEqual(ok.status_code, 200)
                self.assertEqual(ok.json(), {"status": "SUCCESS"})

                ok_audit = client.post(
                    "/events/audit",
                    headers={"dapr-api-token": "secret-token"},
                    json=ev_audit,
                )
                self.assertEqual(ok_audit.status_code, 200)
                self.assertEqual(ok_audit.json(), {"status": "SUCCESS"})

                bad = client.post(
                    "/events/my-topic",
                    headers={"dapr-api-token": "secret-token"},
                    content=b"{broken",
                )
                self.assertEqual(bad.status_code, 200)
                self.assertEqual(bad.json(), {"status": "DROP"})

            self.assertEqual(received, ["dev:Development", "audit:log1"])
            self.assertEqual(dropped, [DropReason.INVALID_EVENT_PAYLOAD])

            # Single subscriber shorthand (and list of bare subscribers) without /dapr/subscribe
            app_no_sub = FastAPI()
            ret = mount_dapr_pubsub(
                app_no_sub,
                [sub_wt],
                app_api_token="no-sub-tok",
                register_subscribe_route=False,
            )
            self.assertEqual(
                ret,
                [
                    {
                        "pubsubname": "pubsub",
                        "topic": "ledger-entries",
                        "route": "/events/ledger-entries",
                    }
                ],
            )
            with TestClient(app_no_sub) as client:
                self.assertEqual(client.get("/dapr/subscribe").status_code, 404)
                self.assertEqual(client.post("/events/ledger-entries", json=ev_wt).status_code, 401)
                ok2 = client.post(
                    "/events/ledger-entries",
                    headers={"dapr-api-token": "no-sub-tok"},
                    json=ev_wt,
                )
                self.assertEqual(ok2.status_code, 200)
                self.assertEqual(ok2.json(), {"status": "SUCCESS"})

            # Lazy / lifespan-resolved handler + callable token
            app_lazy = FastAPI()
            app_lazy.state.sub = sub_wt
            app_lazy.state.token = "dyn-tok"

            def _get_sub(req: Request) -> LedgerSubscriber[Any]:
                return req.app.state.sub

            mount_dapr_pubsub(
                app_lazy,
                DaprPubSubRoute(handler=_get_sub),
                app_api_token=lambda req: req.app.state.token,
            )
            with TestClient(app_lazy) as client:
                self.assertEqual(client.post("/events/ledger-entries", json=ev_wt).status_code, 401)
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        headers={"dapr-api-token": "dyn-tok"},
                        json=ev_wt,
                    ).json(),
                    {"status": "SUCCESS"},
                )
                for missing in (None, ""):
                    app_lazy.state.token = missing
                    self.assertEqual(
                        client.post("/events/ledger-entries", json=ev_wt).status_code, 401
                    )
                    self.assertEqual(
                        client.post(
                            "/events/ledger-entries",
                            headers={"dapr-api-token": "dyn-tok"},
                            json=ev_wt,
                        ).status_code,
                        401,
                    )


if __name__ == "__main__":
    unittest.main()
