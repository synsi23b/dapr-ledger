from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import jwt

from dapr_ledger.mongo import MongoLedgerStorage, open_async_mongo_client
from dapr_ledger.privacy_cache import CachingSubjectStore
from dapr_ledger.privacy_stores import MongoSubjectStore

DEFAULT_ROLES: tuple[str, ...] = ("ops-read", "ops-privacy", "ops-admin")
SUBJECT_EMAILS: tuple[str, ...] = (
    "alice@example.com",
    "alice.renamed@example.com",
    "bob@example.com",
    "carol@example.com",
    "dave@example.com",
)


def mint_dev_jwt(
    *,
    actor: str,
    roles: Sequence[str] = DEFAULT_ROLES,
    secret: str,
    audience: str,
    issuer: str,
    ttl_seconds: int = 3600,
    now: datetime | None = None,
) -> str:
    """Mint an HS256 JWT compatible with AUTH_MODE=local."""
    if len(secret.encode("utf-8")) < 32:
        raise ValueError("secret must be at least 32 UTF-8 bytes")
    issued = datetime.now(UTC) if now is None else now.astimezone(UTC)
    claims: dict[str, Any] = {
        "sub": actor,
        "preferred_username": actor,
        "email": actor,
        "roles": list(roles),
        "aud": audience,
        "iss": issuer,
        "iat": int(issued.timestamp()),
        "exp": int((issued + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def build_auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def future_utc_iso(*, days: int = 30, now: datetime | None = None) -> str:
    base = datetime.now(UTC) if now is None else now.astimezone(UTC)
    return (base + timedelta(days=days)).isoformat().replace("+00:00", "Z")


def assert_no_subject_emails(payload: Any, emails: Sequence[str] = SUBJECT_EMAILS) -> None:
    serialized = json.dumps(payload).lower()
    leaked = [email for email in emails if email.lower() in serialized]
    if leaked:
        raise AssertionError(f"Plaintext subject identifier(s) leaked into audit trail: {leaked}")


def _expect_status(resp: httpx2.Response, expected: int, *, step: str) -> Any:
    if resp.status_code != expected:
        raise RuntimeError(
            f"[{step}] Expected HTTP {expected}, got {resp.status_code}: {resp.text}"
        )
    return resp.json() if resp.content else None


async def _warm_alpha_cache(mongo_uri: str) -> tuple[CachingSubjectStore, Any, str]:
    client, close_mongo = open_async_mongo_client(mongo_uri)
    storage = MongoLedgerStorage(client["app_alpha_db"])
    raw_subjects = MongoSubjectStore(storage, collection="dapr_ledger_subjects")
    cached = CachingSubjectStore(
        raw_subjects,
        ttl_seconds=300.0,
        epoch_poll_interval_seconds=2.0,
    )
    rec = await cached.get_by_external_id("alice@example.com")
    if rec is None:
        await close_mongo()
        raise RuntimeError("Expected alice@example.com to exist before rename demo")
    return cached, close_mongo, rec.subject_id


async def _simulate_beta_rollback(mongo_uri: str) -> str:
    client, close_mongo = open_async_mongo_client(mongo_uri)
    try:
        db = client["app_beta_db"]
        rec = await db["dapr_ledger_subjects"].find_one({"external_id": "dave@example.com"})
        if rec is None:
            raise RuntimeError("Expected dave@example.com in app_beta_db")
        sid = str(rec["subject_id"])
        v1_doc = await db["user_profiles"].find_one({"sk": sid, "v": 1})
        if v1_doc is None:
            raise RuntimeError("Expected v1 entry for dave@example.com")
        await db["user_profiles"].delete_one({"sk": sid, "v": 2})
        await db["dapr_ledger_stream_heads"].update_one(
            {"ledger_id": "user_profiles", "stream_key": sid},
            {"$set": {"head_version": 1, "head_hash": v1_doc["eh"]}},
        )
        return sid
    finally:
        await close_mongo()


async def _simulate_beta_fork(mongo_uri: str, dave_sid: str) -> None:
    client, close_mongo = open_async_mongo_client(mongo_uri)
    try:
        db = client["app_beta_db"]
        await db["user_profiles"].update_one(
            {"sk": dave_sid, "v": 2},
            {"$set": {"n": "tampered-fork-note", "eh": "f" * 64}},
        )
    finally:
        await close_mongo()


async def run_demo(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    base_url = env.get("OPS_BASE_URL", "http://127.0.0.1:8150").rstrip("/")
    secret = env.get("DEV_JWT_SECRET", "local-dev-ops-jwt-secret-32bytes")
    audience = env.get("DEV_JWT_AUDIENCE", "dapr-ledger-ops-local")
    issuer = env.get("DEV_JWT_ISSUER", "https://dev-local-issuer")
    alpha_uri = env.get("APP_ALPHA_MONGO_URI", "mongodb://mongo:27017")
    beta_uri = env.get("APP_BETA_MONGO_URI", "mongodb://mongo:27017")
    epoch_wait = float(env.get("CACHE_EPOCH_WAIT_SECONDS", "2.5"))

    admin1_headers = build_auth_headers(
        mint_dev_jwt(
            actor="admin-1@example.com",
            roles=DEFAULT_ROLES,
            secret=secret,
            audience=audience,
            issuer=issuer,
        )
    )
    admin2_headers = build_auth_headers(
        mint_dev_jwt(
            actor="admin-2@example.com",
            roles=DEFAULT_ROLES,
            secret=secret,
            audience=audience,
            issuer=issuer,
        )
    )

    cached_alpha, close_alpha, alice_sid = await _warm_alpha_cache(alpha_uri)
    try:
        with httpx2.Client(base_url=base_url, timeout=30.0) as client:
            # 1. Fleet overview & stream lag
            overview = _expect_status(
                client.get("/api/overview", headers=admin1_headers), 200, step="overview"
            )
            streams = _expect_status(
                client.get(
                    "/api/apps/app-alpha/ledgers/user_profiles/streams", headers=admin1_headers
                ),
                200,
                step="streams",
            )
            print(
                f"1. Fleet overview: {len(overview['apps'])} apps, "
                f"app-alpha user_profiles streams={len(streams['items'])}"
            )

            # 2. WORM browser & gated audit-logged decrypt
            browse = _expect_status(
                client.get(
                    "/api/apps/app-alpha/worm/browse",
                    params={"prefix": f"user_profiles/{alice_sid}/"},
                    headers=admin1_headers,
                ),
                200,
                step="worm-browse",
            )
            rel_path = browse["blobs"][0]["relative_path"]
            decrypted = _expect_status(
                client.get(
                    "/api/apps/app-alpha/worm/blob",
                    params={"path": rel_path, "decrypt": "true"},
                    headers=admin1_headers,
                ),
                200,
                step="worm-decrypt",
            )
            print(
                f"2. WORM decrypt OK for {rel_path}: "
                f"email={decrypted['decrypted_entry']['payload']['email']}"
            )

            # 3. Two-admin rename (self-approval returns 403; 2nd admin executes & bumps epoch)
            rename_req = _expect_status(
                client.post(
                    "/api/apps/app-alpha/subject-requests/rename",
                    headers=admin1_headers,
                    json={
                        "old_external_id": "alice@example.com",
                        "new_external_id": "alice.renamed@example.com",
                        "reason": "Demo domain migration",
                        "scheduled_for": None,
                    },
                ),
                200,
                step="rename-create",
            )
            self_resp = client.post(
                f"/api/apps/app-alpha/subject-requests/{rename_req['request_id']}/approve",
                headers=admin1_headers,
                json={"comment": "Attempting self-approval"},
            )
            _expect_status(self_resp, 403, step="rename-self-approve-blocked")
            rename_done = _expect_status(
                client.post(
                    f"/api/apps/app-alpha/subject-requests/{rename_req['request_id']}/approve",
                    headers=admin2_headers,
                    json={"comment": "Approved by second admin"},
                ),
                200,
                step="rename-approve",
            )
            if rename_done["status"] != "executed":
                raise RuntimeError(f"Expected rename executed, got {rename_done['status']}")

            await asyncio.sleep(epoch_wait)
            old_lookup = await cached_alpha.get_by_external_id("alice@example.com")
            new_lookup = await cached_alpha.get_by_external_id("alice.renamed@example.com")
            if old_lookup is not None or new_lookup is None or new_lookup.subject_id != alice_sid:
                raise RuntimeError("CachingSubjectStore did not evict stale alice entry on poll")
            print(
                "3. Two-admin rename executed (self-approval 403); "
                f"CachingSubjectStore evicted automatically -> {alice_sid}"
            )

            # 4. Scheduled GDPR erase (stays approved) + immediate dual-approval erase
            sched_req = _expect_status(
                client.post(
                    "/api/apps/app-alpha/subject-requests/erase",
                    headers=admin1_headers,
                    json={
                        "external_id": "carol@example.com",
                        "reason": "GDPR Art.17 30-day grace period",
                        "scheduled_for": future_utc_iso(days=30),
                    },
                ),
                200,
                step="erase-scheduled-create",
            )
            sched_approved = _expect_status(
                client.post(
                    f"/api/apps/app-alpha/subject-requests/{sched_req['request_id']}/approve",
                    headers=admin2_headers,
                    json={"comment": "Grace-period erase approved"},
                ),
                200,
                step="erase-scheduled-approve",
            )
            if sched_approved["status"] != "approved":
                raise RuntimeError(
                    f"Expected scheduled erase to wait in approved, got {sched_approved['status']}"
                )

            imm_req = _expect_status(
                client.post(
                    "/api/apps/app-alpha/subject-requests/erase",
                    headers=admin1_headers,
                    json={
                        "external_id": "bob@example.com",
                        "reason": "Immediate GDPR Art.17 erasure",
                        "scheduled_for": None,
                    },
                ),
                200,
                step="erase-immediate-create",
            )
            imm_done = _expect_status(
                client.post(
                    f"/api/apps/app-alpha/subject-requests/{imm_req['request_id']}/approve",
                    headers=admin2_headers,
                    json={"comment": "Immediate erase approved"},
                ),
                200,
                step="erase-immediate-approve",
            )
            if imm_done["status"] != "executed":
                raise RuntimeError(f"Expected immediate erase executed, got {imm_done['status']}")
            print(
                f"4. Erasures: carol queued ({sched_approved['status']}), "
                f"bob crypto-shredded ({imm_done['status']})"
            )

            # 5. KEK inventory & two-admin batch re-wrap (v1 -> v2)
            inv_before = _expect_status(
                client.get("/api/apps/app-alpha/kek-inventory", headers=admin1_headers),
                200,
                step="kek-inventory-before",
            )
            rw_req = _expect_status(
                client.post(
                    "/api/apps/app-alpha/subject-requests/rewrap",
                    headers=admin1_headers,
                    json={"source_key_id": "v1", "batch_size": 50, "reason": "KEK v1->v2 rotation"},
                ),
                200,
                step="rewrap-create",
            )
            rw_done = _expect_status(
                client.post(
                    f"/api/apps/app-alpha/subject-requests/{rw_req['request_id']}/approve",
                    headers=admin2_headers,
                    json={"comment": "Rotate v1 DEKs to v2"},
                ),
                200,
                step="rewrap-approve",
            )
            inv_after = _expect_status(
                client.get("/api/apps/app-alpha/kek-inventory", headers=admin1_headers),
                200,
                step="kek-inventory-after",
            )
            print(
                f"5. KEK rewrap {rw_done['status']}: "
                f"v1 before={inv_before['counts'].get('v1', 0)}, "
                f"after={inv_after['counts'].get('v1', 0)}, "
                f"safe_to_retire={inv_after['safe_to_retire_key_ids']}"
            )

            # 6. Simulated rollback -> quiescence-gated WORM restore
            dave_sid = await _simulate_beta_rollback(beta_uri)
            restore_plan = _expect_status(
                client.post(
                    "/api/apps/app-beta/restore/plan",
                    headers=admin1_headers,
                    json={"ledger_ids": ["user_profiles"], "probe_seconds": 0.0},
                ),
                200,
                step="restore-plan",
            )
            restore_done = _expect_status(
                client.post(
                    "/api/apps/app-beta/restore/execute",
                    headers=admin1_headers,
                    json={
                        "ledger_ids": ["user_profiles"],
                        "confirm_token": restore_plan["confirm_token"],
                        "reason": "Restore rolled-back v2 for dave",
                        "force_ignore_leases": False,
                    },
                ),
                200,
                step="restore-execute",
            )
            print(f"6. Rollback restore OK: restored={restore_done['result']['restored']}")

            # 7. Simulated fork -> pseudonymized .e2 epoch cutover
            await _simulate_beta_fork(beta_uri, dave_sid)
            cutover_plan = _expect_status(
                client.post(
                    "/api/apps/app-beta/cutover/plan",
                    headers=admin1_headers,
                    json={"ledger_id": "user_profiles", "stream_key": dave_sid},
                ),
                200,
                step="cutover-plan",
            )
            cutover_done = _expect_status(
                client.post(
                    "/api/apps/app-beta/cutover/execute",
                    headers=admin1_headers,
                    json={
                        "ledger_id": "user_profiles",
                        "stream_key": dave_sid,
                        "confirm_token": cutover_plan["confirm_token"],
                        "reason": "Cut over forked stream to e2",
                    },
                ),
                200,
                step="cutover-execute",
            )
            print(f"7. Fork cutover OK: new_stream_key={cutover_done['result']['new_stream_key']}")

            # 8. Ops audit trail listing & cryptographic chain verification (no plaintext emails)
            audit_page = _expect_status(
                client.get("/api/audit", params={"limit": 200}, headers=admin1_headers),
                200,
                step="audit-list",
            )
            verify = _expect_status(
                client.post("/api/audit/verify", headers=admin1_headers),
                200,
                step="audit-verify",
            )
            if not verify["ok"] or not all(s["status"] == "valid" for s in verify["streams"]):
                raise RuntimeError(f"Ops audit chain verification failed: {verify}")
            assert_no_subject_emails(audit_page["items"])
            print(
                f"8. Ops Audit Trail verified: {audit_page['total']} entries across "
                f"{len(verify['streams'])} valid stream(s), 0 subject email leaks"
            )
            return {
                "status": "ok",
                "audit_entries": audit_page["total"],
                "audit_streams": len(verify["streams"]),
                "cutover_stream_key": cutover_done["result"]["new_stream_key"],
            }
    finally:
        await close_alpha()


def main() -> None:
    started = time.monotonic()
    summary = asyncio.run(run_demo())
    print(f"Completed Command Center demo in {time.monotonic() - started:.2f}s: {summary}")


if __name__ == "__main__":
    main()
