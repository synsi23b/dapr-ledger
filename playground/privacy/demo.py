from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx2

from dapr_ledger import (
    DaprEventPublisher,
    FileWormReader,
    Ledger,
    LedgerRuntime,
    LocalAesKeyWrapper,
    LocalPemKeyResolver,
    LocalSigner,
    PrivacyManager,
    PrivacyPolicy,
    Reconciler,
    create_privacy_manager,
    verify_worm_jsonl,
)
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.signing import SignerKeyResolver

DEFAULT_APP_ID = "privacy-demo"
PROFILES_LEDGER = "user_profiles"
VAULT_LEDGER = "user_vault"
CONFIG_LEDGER = "app_config"
ALL_LEDGERS = (PROFILES_LEDGER, VAULT_LEDGER, CONFIG_LEDGER)

SENSITIVE_MARKERS = (
    "alice@example.com",
    "alice.new@example.com",
    "Alice Meyer",
    "+81-90-1234-5678",
    "DE89370400440532013000",
    "admin@corp.example",
)


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump(mode="json")
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return str(obj)


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=_json_default), flush=True)


def load_key_wrapper(kek_dir: Path, *, active_version: str = "v1") -> LocalAesKeyWrapper:
    """Load persisted AES-256 KEKs from kek_dir for LocalAesKeyWrapper."""
    keys: dict[str, bytes] = {}
    for version in ("v1", "v2"):
        kek_path = kek_dir / f"kek-{version}.bin"
        if kek_path.exists():
            keys[version] = kek_path.read_bytes()
    if not keys:
        raise FileNotFoundError(f"No KEK files found in {kek_dir}")
    if active_version not in keys:
        raise ValueError(f"Requested KEK version {active_version!r} missing from {sorted(keys)}")
    return LocalAesKeyWrapper(keys=keys, active_key_id=active_version)


def register_ledgers(
    runtime: LedgerRuntime,
) -> tuple[Ledger[dict[str, Any]], Ledger[dict[str, Any]], Ledger[dict[str, Any]]]:
    """Register all three demo privacy ledgers on runtime."""
    profiles = runtime.get_ledger(
        PROFILES_LEDGER,
        stream_key="email",
        privacy=PrivacyPolicy.user_ledger(encrypt_fields=("full_name", "contact.phone")),
    )
    vault = runtime.get_ledger(
        VAULT_LEDGER,
        stream_key="email",
        privacy=PrivacyPolicy.user_ledger(encrypt_payload=True),
    )
    config = runtime.get_ledger(
        CONFIG_LEDGER,
        stream_key="stream",
        privacy=PrivacyPolicy.config_ledger(),
    )
    return profiles, vault, config


def _checkpoints_file(checkpoint_dir: Path) -> Path:
    return checkpoint_dir / "checkpoints.jsonl"


def _find_markers(blob: str, markers: tuple[str, ...] = SENSITIVE_MARKERS) -> list[str]:
    return [m for m in markers if m in blob]


def _read_worm_text(checkpoint_dir: Path) -> str:
    path = _checkpoints_file(checkpoint_dir)
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8")


async def _wait_for_dapr(dapr_http_url: str, *, attempts: int = 30, delay: float = 0.5) -> None:
    url = f"{dapr_http_url.rstrip('/')}/v1.0/healthz/outbound"
    async with httpx2.AsyncClient(timeout=2.0) as client:
        for attempt in range(1, attempts + 1):
            try:
                resp = await client.get(url)
                if 200 <= resp.status_code < 300:
                    return
            except Exception as exc:
                if attempt == attempts:
                    raise RuntimeError(f"Dapr sidecar not ready at {url}: {exc}") from exc
            await asyncio.sleep(delay)
    raise RuntimeError(f"Dapr sidecar not ready at {url}")


async def _wait_for_worm_count(
    checkpoint_dir: Path,
    expected_count: int,
    *,
    timeout_seconds: float = 30.0,
) -> None:
    path = _checkpoints_file(checkpoint_dir)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_seconds
    while loop.time() < deadline:
        if path.exists():
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if len(lines) >= expected_count:
                return
        await asyncio.sleep(0.25)
    raise TimeoutError(f"Timed out waiting for {expected_count} WORM checkpoints in {path}")


async def _inspect_mongo_raw(
    storage: MongoLedgerStorage,
    checkpoint_dir: Path,
    *,
    subjects_collection: str = "dapr_ledger_subjects",
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for lid in ALL_LEDGERS:
        docs = await storage.database[lid].find({}, sort=[("sk", 1), ("v", 1)]).to_list(length=None)
        for doc in docs:
            entries.append(
                {
                    "ledger_id": lid,
                    "stream_key": doc.get("sk", doc.get("stream_key")),
                    "version": doc.get("v", doc.get("version")),
                    "actor": doc.get("act", doc.get("actor")),
                    "notes": doc.get("n", doc.get("notes")),
                    "payload": doc.get("p", doc.get("payload")),
                }
            )
    subject_docs = (
        await storage.database[subjects_collection]
        .find({}, sort=[("external_id", 1)])
        .to_list(length=None)
    )
    subjects = [
        {
            "subject_id": doc.get("subject_id"),
            "external_id": doc.get("external_id"),
            "stream_epochs": {
                e["ledger_id"]: e["stream_key"] for e in (doc.get("stream_epochs") or ())
            },
        }
        for doc in subject_docs
    ]
    worm_text = _read_worm_text(checkpoint_dir)
    return {
        "entries": entries,
        "subjects": subjects,
        "plaintext_leaks_in_entries": _find_markers(json.dumps(entries, default=_json_default)),
        "plaintext_leaks_in_worm": _find_markers(worm_text),
    }


async def _test_append_only_role(storage: MongoLedgerStorage) -> bool:
    from pymongo.errors import OperationFailure

    col = storage.database[PROFILES_LEDGER]
    for label, op in (
        ("delete_many", lambda: col.delete_many({"v": {"$gte": 1}})),
        ("update_many", lambda: col.update_many({"v": {"$gte": 1}}, {"$set": {"n": "tampered"}})),
    ):
        try:
            await op()
        except OperationFailure as exc:
            if exc.code == 13:
                continue
            raise
        raise RuntimeError(
            f"Least-privilege role was unexpectedly allowed to run {label} on ledger entries"
        )
    return True


def _require_check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def run_walkthrough(
    *,
    runtime: LedgerRuntime,
    privacy: PrivacyManager,
    public_key_path: Path,
    checkpoint_dir: Path,
    wait_for_worm: Callable[[int], Awaitable[None]] | None = None,
    inspect_raw: Callable[[], Awaitable[dict[str, Any]]] | None = None,
    test_append_only: Callable[[], Awaitable[bool]] | None = None,
) -> dict[str, Any]:
    """Run the 7-step end-to-end privacy & crypto-shredding walkthrough."""
    profiles, vault, config = register_ledgers(runtime)
    alice_v1 = {
        "email": "alice@example.com",
        "full_name": "Alice Meyer",
        "contact": {"phone": "+81-90-1234-5678"},
        "tier": "pro",
    }
    alice_v2 = {**alice_v1, "tier": "enterprise"}
    bob_v1 = {
        "email": "bob@example.com",
        "full_name": "Bob Sato",
        "contact": {"phone": "+81-90-0000-1111"},
        "tier": "free",
    }

    # Step 1: Write PII-bearing entries across all three ledger presets and flush.
    p_a1 = await profiles.append(
        alice_v1, actor="alice@example.com", notes="Alice signed up with phone +81-90-1234-5678"
    )
    await profiles.append(alice_v2, actor="alice@example.com", notes="Upgraded Alice to enterprise")
    await profiles.append(bob_v1, actor="bob@example.com", notes="Bob signed up")
    await vault.append(
        {"email": "alice@example.com", "iban": "DE89370400440532013000"},
        actor="alice@example.com",
        notes="Stored IBAN DE89370400440532013000",
    )
    await config.append(
        {"stream": "feature-flags", "dark_mode": True},
        actor="admin@corp.example",
        notes="Enabled dark_mode for alice@example.com",
    )
    await runtime.flush()
    if wait_for_worm is not None:
        await wait_for_worm(5)

    # Step 2: Verify decrypted reads and confirm zero plaintext leaks in raw DB / WORM.
    latest_alice = await profiles.get_latest("alice@example.com")
    _require_check(latest_alice is not None, "Expected Alice profile entry")
    if latest_alice is None:
        raise RuntimeError("unreachable")
    _require_check(latest_alice.payload["full_name"] == "Alice Meyer", "Profile decryption failed")
    raw_info: dict[str, Any] = {}
    if inspect_raw is not None:
        raw_info = await inspect_raw()
        _require_check(
            not raw_info["plaintext_leaks_in_entries"],
            f"Plaintext leaked into entries: {raw_info['plaintext_leaks_in_entries']}",
        )
        _require_check(
            not raw_info["plaintext_leaks_in_worm"],
            f"Plaintext leaked into WORM: {raw_info['plaintext_leaks_in_worm']}",
        )
    else:
        worm_leaks = _find_markers(_read_worm_text(checkpoint_dir))
        _require_check(not worm_leaks, f"Plaintext leaked into WORM: {worm_leaks}")

    # Step 3: Verify DB append-only role prevents DELETE on ledger_entries.
    append_only_enforced: bool | None = None
    if test_append_only is not None:
        append_only_enforced = await test_append_only()

    # Step 4: Store-only subject rename (no new ledger entry written).
    alice_sid = await privacy.rename_subject("alice@example.com", "alice.new@example.com")
    _require_check(alice_sid is not None, "Expected Alice subject_id on rename")
    if alice_sid is None:
        raise RuntimeError("unreachable")
    _require_check(
        await profiles.get_latest("alice@example.com") is None,
        "Old email must not resolve after rename",
    )
    renamed_history = await profiles.get_history("alice.new@example.com")
    _require_check(len(renamed_history) == 2, "Renamed subject must keep continuous v1..v2 history")

    # Step 5: Epoch Cutover on user_vault (user_profiles stays untouched).
    resolver = LocalPemKeyResolver(public_key_path)
    storage = runtime._config.storage if runtime._config is not None else None
    if storage is None:
        raise RuntimeError("Runtime must be configured before walkthrough")
    reconciler = Reconciler(
        app_id=profiles.app_id,
        producer_storage=storage,
        key_resolver=resolver,
        worm_reader=FileWormReader(_checkpoints_file(checkpoint_dir)),
        publisher=runtime._config.publisher if runtime._config is not None else None,
        topic_name=vault.topic_name,
    )
    inspection = await reconciler.inspect(VAULT_LEDGER, alice_sid)
    cutover = await inspection.cutover(
        ledger=vault,
        actor="ops@corp.example",
        notes="Planned vault epoch cutover",
        extra_payload={"email": "alice.new@example.com", "iban": "DE89370400440532013000"},
    )
    if wait_for_worm is not None:
        await wait_for_worm(6)
    _require_check(
        cutover.new_stream_key == f"{alice_sid}.e2",
        f"Unexpected epoch stream key: {cutover.new_stream_key}",
    )
    raw_e2 = await vault.get_latest_unverified(
        cutover.new_stream_key, decrypt=False, by_subject_id=True
    )
    raw_e2_payload = (
        raw_e2.get("payload", {})
        if isinstance(raw_e2, dict)
        else (raw_e2.payload if raw_e2 is not None else {})
    )
    _require_check(
        isinstance(raw_e2_payload, dict)
        and "_enc" in raw_e2_payload
        and "epoch_cutover" in raw_e2_payload,
        "Cutover entry must keep epoch_cutover unencrypted alongside _enc",
    )
    vault_streams = {s.stream_key for s in await vault.list_streams()}
    _require_check(
        "alice.new@example.com" in vault_streams and alice_sid in vault_streams,
        f"Expected active email and retired UUID in vault streams: {vault_streams}",
    )

    # Step 6: Crypto-Shred Alice (both epochs across both ledgers) and admin actor.
    _require_check(await privacy.erase("alice.new@example.com"), "Expected Alice erase=True")
    _require_check(await privacy.erase("admin@corp.example"), "Expected admin erase=True")

    _require_check(
        await profiles.get_latest("alice.new@example.com") is None,
        "Erased user must return None on user_profiles",
    )
    _require_check(
        await vault.get_latest("alice.new@example.com") is None,
        "Erased user must return None on user_vault",
    )
    shredded_profile = await profiles.get_latest(alice_sid, by_subject_id=True)
    shredded_v1 = await vault.get_latest(alice_sid, by_subject_id=True)
    shredded_v2 = await vault.get_latest(cutover.new_stream_key, by_subject_id=True)
    shredded_cfg = await config.get_latest("feature-flags")
    bob_after = await profiles.get_latest("bob@example.com")

    _require_check(
        shredded_profile is not None
        and shredded_profile.payload["full_name"] == "[REDACTED]"
        and shredded_profile.payload["tier"] == "enterprise"
        and shredded_profile.stream_key == alice_sid,
        "Shredded profile mismatch",
    )
    _require_check(
        shredded_v1 is not None
        and shredded_v1.payload == "[REDACTED]"
        and shredded_v2 is not None
        and isinstance(shredded_v2.payload, dict)
        and shredded_v2.payload.get("_enc") == "[REDACTED]"
        and "epoch_cutover" in shredded_v2.payload,
        "Shredded vault epochs mismatch",
    )
    _require_check(
        shredded_cfg is not None
        and shredded_cfg.payload == {"stream": "feature-flags", "dark_mode": True}
        and shredded_cfg.notes == "[REDACTED]"
        and shredded_cfg.actor != "admin@corp.example",
        "Shredded config ledger mismatch",
    )
    _require_check(
        bob_after is not None and bob_after.payload["full_name"] == "Bob Sato",
        "Bob must stay readable after Alice is erased",
    )

    # Step 7: Verify all ledger hash chains and the immutable WORM checkpoint file.
    chain_reports = {
        PROFILES_LEDGER: await profiles.verify_all(),
        VAULT_LEDGER: await vault.verify_all(),
        CONFIG_LEDGER: await config.verify_all(),
    }
    for lid, summaries in chain_reports.items():
        for summary in summaries:
            _require_check(
                summary.status == "valid",
                f"Post-shred verify_all failed for {lid}/{summary.stream_key}: "
                f"{summary.tamper_reasons}",
            )

    worm_report = await verify_worm_jsonl(_checkpoints_file(checkpoint_dir), key_resolver=resolver)
    _require_check(worm_report.valid, f"Post-shred WORM verification failed: {worm_report}")

    return {
        "status": "ok",
        "alice_subject_id": alice_sid,
        "alice_initial_version": p_a1.version,
        "vault_cutover_stream": cutover.new_stream_key,
        "vault_streams_before_shred": sorted(vault_streams),
        "append_only_delete_blocked": append_only_enforced,
        "raw_entries_count": len(raw_info.get("entries", ())),
        "plaintext_leaks_in_entries": raw_info.get("plaintext_leaks_in_entries", []),
        "plaintext_leaks_in_worm": _find_markers(_read_worm_text(checkpoint_dir)),
        "shredded_profile_preview": shredded_profile.payload if shredded_profile else None,
        "shredded_vault_e2_preview": shredded_v2.payload if shredded_v2 else None,
        "shredded_config_preview": {
            "actor": shredded_cfg.actor if shredded_cfg else None,
            "notes": shredded_cfg.notes if shredded_cfg else None,
            "payload": shredded_cfg.payload if shredded_cfg else None,
        },
        "bob_full_name": bob_after.payload["full_name"] if bob_after else None,
        "worm_valid": worm_report.valid,
        "worm_total_records": worm_report.total_records,
        "worm_total_streams": worm_report.total_streams,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="dapr-ledger PII / GDPR crypto-shredding demo")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("walkthrough", help="Run the full 7-step crypto-shredding walkthrough")

    p_wu = sub.add_parser("write-user", help="Append user_profiles and user_vault entries")
    p_wu.add_argument("--email", required=True)
    p_wu.add_argument("--name", required=True)
    p_wu.add_argument("--phone", required=True)
    p_wu.add_argument("--tier", default="pro")
    p_wu.add_argument("--iban", default=None)
    p_wu.add_argument("--actor", default=None)
    p_wu.add_argument("--notes", default="Updated user profile")

    p_wc = sub.add_parser("write-config", help="Append an app_config entry")
    p_wc.add_argument("--stream", default="feature-flags")
    p_wc.add_argument("--actor", default="admin@corp.example")
    p_wc.add_argument("--notes", required=True)
    p_wc.add_argument("--payload", required=True, help="JSON object")

    p_ru = sub.add_parser("read-user", help="Read latest or history for a user")
    p_ru.add_argument("--ledger", choices=(PROFILES_LEDGER, VAULT_LEDGER), default=PROFILES_LEDGER)
    p_ru.add_argument("--subject", required=True)
    p_ru.add_argument("--by-subject-id", action="store_true")
    p_ru.add_argument("--raw", action="store_true")
    p_ru.add_argument("--history", action="store_true")

    p_ls = sub.add_parser("list-streams", help="List streams in one ledger")
    p_ls.add_argument("--ledger", choices=ALL_LEDGERS, default=PROFILES_LEDGER)
    p_ls.add_argument("--raw", action="store_true")

    sub.add_parser("inspect-raw", help="Inspect raw MongoDB collections and check WORM leaks")

    p_rn = sub.add_parser("rename", help="Rename a subject external_id (store-only)")
    p_rn.add_argument("--old", required=True)
    p_rn.add_argument("--new", required=True)

    p_co = sub.add_parser("cutover", help="Run Epoch Cutover on a pseudonymized user_vault stream")
    p_co.add_argument("--subject", required=True, help="Current external_id or subject_id")
    p_co.add_argument("--email", required=True)
    p_co.add_argument("--iban", required=True)
    p_co.add_argument("--actor", default="ops@corp.example")
    p_co.add_argument("--notes", default="Manual epoch cutover")

    p_sh = sub.add_parser("shred", help="Crypto-shred a subject by external_id or subject_id")
    p_sh.add_argument("--subject", required=True)
    p_sh.add_argument("--by-subject-id", action="store_true")

    sub.add_parser("verify-worm", help="Verify WORM checkpoints.jsonl offline")
    sub.add_parser(
        "test-append-only", help="Confirm ledger_app cannot delete or update ledger entries"
    )
    return parser


async def _dispatch_command(
    args: argparse.Namespace,
    *,
    runtime: LedgerRuntime,
    storage: MongoLedgerStorage,
    privacy: PrivacyManager,
    public_key_path: Path,
    checkpoint_dir: Path,
    subjects_collection: str = "dapr_ledger_subjects",
) -> Any:
    profiles, vault, config = register_ledgers(runtime)
    ledgers = {PROFILES_LEDGER: profiles, VAULT_LEDGER: vault, CONFIG_LEDGER: config}
    cmd = args.command

    if cmd == "walkthrough":
        return await run_walkthrough(
            runtime=runtime,
            privacy=privacy,
            public_key_path=public_key_path,
            checkpoint_dir=checkpoint_dir,
            wait_for_worm=lambda n: _wait_for_worm_count(checkpoint_dir, n),
            inspect_raw=lambda: _inspect_mongo_raw(
                storage, checkpoint_dir, subjects_collection=subjects_collection
            ),
            test_append_only=lambda: _test_append_only_role(storage),
        )
    if cmd == "write-user":
        actor = args.actor or args.email
        pe = await profiles.append(
            {
                "email": args.email,
                "full_name": args.name,
                "contact": {"phone": args.phone},
                "tier": args.tier,
            },
            actor=actor,
            notes=args.notes,
        )
        ve = None
        if args.iban:
            ve = await vault.append(
                {"email": args.email, "iban": args.iban}, actor=actor, notes=args.notes
            )
        await runtime.flush()
        return {"profile_version": pe.version, "vault_version": ve.version if ve else None}
    if cmd == "write-config":
        try:
            body = json.loads(args.payload)
        except (ValueError, RecursionError) as exc:
            raise ValueError("write-config payload must be valid JSON") from exc
        if not isinstance(body, dict):
            raise ValueError("write-config payload must be a JSON object")
        body.setdefault("stream", args.stream)
        ce = await config.append(body, actor=args.actor, notes=args.notes)
        await runtime.flush()
        return ce
    if cmd == "read-user":
        ledger = ledgers[args.ledger]
        if args.history:
            return await ledger.get_history(
                args.subject, decrypt=not args.raw, by_subject_id=args.by_subject_id
            )
        return await ledger.get_latest(
            args.subject, decrypt=not args.raw, by_subject_id=args.by_subject_id
        )
    if cmd == "list-streams":
        return await ledgers[args.ledger].list_streams(decrypt=not args.raw)
    if cmd == "inspect-raw":
        return await _inspect_mongo_raw(
            storage, checkpoint_dir, subjects_collection=subjects_collection
        )
    if cmd == "rename":
        sid = await privacy.rename_subject(args.old, args.new)
        return {"old": args.old, "new": args.new, "subject_id": sid}
    if cmd == "cutover":
        rec = await privacy.lookup_subject(args.subject)
        sk = rec.active_stream_key(VAULT_LEDGER) if rec is not None else args.subject
        reconciler = Reconciler(
            app_id=vault.app_id,
            producer_storage=storage,
            key_resolver=LocalPemKeyResolver(public_key_path),
            worm_reader=FileWormReader(_checkpoints_file(checkpoint_dir)),
            publisher=runtime._config.publisher if runtime._config is not None else None,
            topic_name=vault.topic_name,
        )
        insp = await reconciler.inspect(VAULT_LEDGER, sk)
        return await insp.cutover(
            ledger=vault,
            actor=args.actor,
            notes=args.notes,
            extra_payload={"email": args.email, "iban": args.iban},
        )
    if cmd == "shred":
        ok = (
            await privacy.erase_by_subject_id(args.subject)
            if args.by_subject_id
            else await privacy.erase(args.subject)
        )
        return {"subject": args.subject, "erased": ok}
    if cmd == "verify-worm":
        return await verify_worm_jsonl(
            _checkpoints_file(checkpoint_dir), key_resolver=LocalPemKeyResolver(public_key_path)
        )
    if cmd == "test-append-only":
        return {"append_only_delete_blocked": await _test_append_only_role(storage)}
    raise ValueError(f"Unknown command: {cmd}")


async def _async_main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    from pymongo import AsyncMongoClient

    mongo_uri = os.getenv("MONGO_URI", "").strip()
    if not mongo_uri:
        raise ValueError("MONGO_URI is required")
    mongo_db = os.getenv("MONGO_DB", "dapr_ledger").strip()
    subjects_collection = os.getenv("MONGO_SUBJECTS_COLLECTION", "dapr_ledger_subjects").strip()
    dapr_http_url = os.getenv("DAPR_HTTP_URL", "http://producer-dapr:3500").rstrip("/")
    app_id = os.getenv("DAPR_APP_ID", DEFAULT_APP_ID)
    pubsub = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
    topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
    key_path = Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/producer.pem"))
    public_key_path = Path(
        os.getenv("PUBLIC_KEY_EXPORT_PATH", "/data/public-keys/producer.pub.pem")
    )
    kek_dir = Path(os.getenv("KEK_DIR", "/data/keys/keks"))
    checkpoint_dir = Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store"))
    active_kek = os.getenv("ACTIVE_KEK_VERSION", "v1")

    if args.command in ("walkthrough", "write-user", "write-config", "cutover"):
        await _wait_for_dapr(dapr_http_url)

    client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(mongo_uri)
    storage = MongoLedgerStorage(client[mongo_db], auto_create_indexes=False)
    wrapper = load_key_wrapper(kek_dir, active_version=active_kek)
    privacy = create_privacy_manager(
        storage,
        key_wrapper=wrapper,
        collection=subjects_collection,
        auto_create_indexes=False,
    )
    signer = LocalSigner(key_path)
    publisher = DaprEventPublisher(dapr_http_url=dapr_http_url, pubsub_name=pubsub)
    runtime = LedgerRuntime.create(
        app_id=app_id,
        storage=storage,
        signer=signer,
        key_resolver=SignerKeyResolver(signer),
        publisher=publisher,
        pubsub=pubsub,
        topic=topic,
        privacy=privacy,
        background_worker=False,
    )
    try:
        output = await _dispatch_command(
            args,
            runtime=runtime,
            storage=storage,
            privacy=privacy,
            public_key_path=public_key_path,
            checkpoint_dir=checkpoint_dir,
            subjects_collection=subjects_collection,
        )
        _print_json(output)
        if args.command == "verify-worm" and not output.valid:
            return 2
        return 0
    finally:
        with contextlib.suppress(Exception):
            await runtime.close()
        with contextlib.suppress(Exception):
            await privacy.close()
        with contextlib.suppress(Exception):
            await publisher.close()
        with contextlib.suppress(Exception):
            await client.close()


def main(argv: list[str] | None = None) -> None:
    raise SystemExit(asyncio.run(_async_main(argv)))


if __name__ == "__main__":
    sys.exit(main())
