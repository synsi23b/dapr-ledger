from __future__ import annotations

import asyncio
import json
import os
import secrets
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dapr_ledger import LocalSigner, MongoSubjectStore
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.mongo import MongoLedgerStorage

DEFAULT_APP_ID = "privacy-demo"
DEFAULT_LEDGERS = ("user_profiles", "user_vault", "app_config")


def _write_private_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def init_keys_and_allowlist(
    *,
    key_path: Path,
    public_key_path: Path,
    allowlist_path: Path,
    checkpoint_dir: Path,
    kek_dir: Path,
    app_id: str = DEFAULT_APP_ID,
    ledger_ids: Sequence[str] = DEFAULT_LEDGERS,
) -> dict[str, Any]:
    """Idempotently create ES256 keys, allowlist.json, checkpoint dir, and AES-256 KEKs."""
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    kek_dir.mkdir(parents=True, exist_ok=True)

    signer = LocalSigner(key_path, public_key_export_path=public_key_path)

    kek_files: dict[str, str] = {}
    for version in ("v1", "v2"):
        kek_path = kek_dir / f"kek-{version}.bin"
        if not kek_path.exists():
            _write_private_bytes(kek_path, secrets.token_bytes(32))
        kek_files[version] = str(kek_path)

    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    existing = cfg.apps.get(app_id)
    if existing is None:
        entry = AppAllowlistEntry(ledgers=list(ledger_ids), key_ids=[signer.key_id])
    else:
        ledgers = list(existing.ledgers)
        for lid in ledger_ids:
            if lid not in ledgers:
                ledgers.append(lid)
        key_ids = list(existing.key_ids)
        if signer.key_id not in key_ids:
            key_ids.append(signer.key_id)
        entry = existing.model_copy(update={"ledgers": ledgers, "key_ids": key_ids})

    cfg.apps[app_id] = entry
    cfg.allow_all_local = False

    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = allowlist_path.parent / f".{allowlist_path.name}.{uuid.uuid4().hex}.tmp"
    payload = json.dumps(cfg.model_dump(mode="json"), indent=2) + "\n"
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.replace(tmp_path, allowlist_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "app_id": app_id,
        "ledger_ids": list(ledger_ids),
        "key_id": signer.key_id,
        "key_path": str(key_path),
        "public_key_path": str(public_key_path),
        "allowlist_path": str(allowlist_path),
        "checkpoint_dir": str(checkpoint_dir),
        "kek_files": kek_files,
    }


def _parse_role_doc(role_js: str) -> dict[str, Any]:
    """Extract the JSON role definition from a library grant_*_role_js() snippet."""
    payload = role_js.split(".createRole(", 1)[1].rsplit(");", 1)[0]
    role_doc: dict[str, Any] = json.loads(payload)
    return role_doc


async def init_mongo_roles(
    *,
    admin_uri: str,
    database: str,
    app_user: str,
    app_credential: str,
    ledger_ids: Sequence[str] = DEFAULT_LEDGERS,
    subjects_collection: str = "dapr_ledger_subjects",
) -> None:
    """Create ledger + subject indexes and upsert least-privilege roles/user in MongoDB."""
    from pymongo import AsyncMongoClient

    client: AsyncMongoClient[dict[str, Any]] = AsyncMongoClient(admin_uri)
    try:
        db = client[database]
        storage = MongoLedgerStorage(db, auto_create_indexes=False)
        for lid in ledger_ids:
            await storage.ensure_indexes(lid)
        subject_store = MongoSubjectStore(
            storage, collection=subjects_collection, auto_create_indexes=False
        )
        await subject_store.ensure_indexes()

        append_role = _parse_role_doc(
            MongoLedgerStorage.grant_append_only_role_js(
                f"{app_user}_ledger", database=database, ledger_ids=ledger_ids
            )
        )
        subject_role = _parse_role_doc(
            MongoSubjectStore.grant_role_js(
                f"{app_user}_subjects", database=database, collection=subjects_collection
            )
        )
        for role_doc in (append_role, subject_role):
            role_name = role_doc["role"]
            info = await db.command({"rolesInfo": role_name})
            if info.get("roles"):
                await db.command(
                    {
                        "updateRole": role_name,
                        "privileges": role_doc["privileges"],
                        "roles": role_doc["roles"],
                    }
                )
            else:
                await db.command(
                    {
                        "createRole": role_name,
                        "privileges": role_doc["privileges"],
                        "roles": role_doc["roles"],
                    }
                )

        assigned_roles = [
            {"role": append_role["role"], "db": database},
            {"role": subject_role["role"], "db": database},
        ]
        uinfo = await db.command({"usersInfo": app_user})
        if uinfo.get("users"):
            await db.command(
                {
                    "updateUser": app_user,
                    "pwd": app_credential,
                    "roles": assigned_roles,
                }
            )
        else:
            await db.command(
                {
                    "createUser": app_user,
                    "pwd": app_credential,
                    "roles": assigned_roles,
                }
            )
    finally:
        await client.close()


async def _run_main() -> None:
    result = init_keys_and_allowlist(
        key_path=Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/producer.pem")),
        public_key_path=Path(
            os.getenv("PUBLIC_KEY_EXPORT_PATH", "/data/public-keys/producer.pub.pem")
        ),
        allowlist_path=Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json")),
        checkpoint_dir=Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store")),
        kek_dir=Path(os.getenv("KEK_DIR", "/data/keys/keks")),
        app_id=os.getenv("PRODUCER_APP_ID", DEFAULT_APP_ID),
        ledger_ids=DEFAULT_LEDGERS,
    )
    admin_uri = os.getenv("ADMIN_MONGO_URI", "").strip()
    if admin_uri:
        mongo_db = os.getenv("MONGO_DB", "dapr_ledger").strip()
        app_user = os.getenv("APP_MONGO_USER", "ledger_app").strip()
        app_credential = os.getenv("APP_MONGO_PASSWORD", "").strip()
        if not app_credential:
            raise ValueError("APP_MONGO_PASSWORD is required when ADMIN_MONGO_URI is set")
        await init_mongo_roles(
            admin_uri=admin_uri,
            database=mongo_db,
            app_user=app_user,
            app_credential=app_credential,
            ledger_ids=DEFAULT_LEDGERS,
            subjects_collection=os.getenv("MONGO_SUBJECTS_COLLECTION", "dapr_ledger_subjects"),
        )
        result["mongo_user"] = app_user
        result["mongo_db"] = mongo_db
    print(json.dumps(result, indent=2), flush=True)


def main() -> None:
    asyncio.run(_run_main())


if __name__ == "__main__":
    main()
