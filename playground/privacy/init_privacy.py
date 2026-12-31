from __future__ import annotations

import asyncio
import json
import os
import secrets
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dapr_ledger import LocalSigner, PostgresSubjectStore
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.postgres import PostgresLedgerStorage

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


async def init_postgres_roles(
    *,
    admin_conninfo: str,
    app_role: str,
    app_credential: str,
    schema: str = "public",
    table_prefix: str = "dapr_ledger",
) -> None:
    """Create ledger + subject tables and grant least-privilege privileges to app_role."""
    import psycopg
    from psycopg import sql

    ledger_ddl = PostgresLedgerStorage.schema_ddl(schema=schema, table_prefix=table_prefix)
    subject_ddl = PostgresSubjectStore.schema_ddl(schema=schema, table_prefix=table_prefix)
    append_only_grants = PostgresLedgerStorage.grant_append_only_role_sql(
        app_role, schema=schema, table_prefix=table_prefix
    )
    subject_grants = PostgresSubjectStore.grant_role_sql(
        app_role, schema=schema, table_prefix=table_prefix
    )

    async with await psycopg.AsyncConnection.connect(admin_conninfo, autocommit=True) as conn:
        await conn.execute(ledger_ddl)
        await conn.execute(subject_ddl)
        cur = await conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (app_role,))
        role_exists = await cur.fetchone() is not None
        ident = sql.Identifier(app_role)
        cred_lit = sql.Literal(app_credential)
        if role_exists:
            stmt = sql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(ident, cred_lit)
        else:
            stmt = sql.SQL("CREATE ROLE {} WITH LOGIN PASSWORD {}").format(ident, cred_lit)
        await conn.execute(stmt)
        await conn.execute(append_only_grants)
        await conn.execute(subject_grants)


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
    admin_conninfo = os.getenv("ADMIN_PG_CONNINFO", "").strip()
    if admin_conninfo:
        app_role = os.getenv("APP_PG_ROLE", "ledger_app").strip()
        app_credential = os.getenv("APP_PG_PASSWORD", "").strip()
        if not app_credential:
            raise ValueError("APP_PG_PASSWORD is required when ADMIN_PG_CONNINFO is set")
        await init_postgres_roles(
            admin_conninfo=admin_conninfo,
            app_role=app_role,
            app_credential=app_credential,
            schema=os.getenv("PG_SCHEMA", "public"),
            table_prefix=os.getenv("PG_TABLE_PREFIX", "dapr_ledger"),
        )
        result["postgres_role"] = app_role
    print(json.dumps(result, indent=2), flush=True)


def main() -> None:
    asyncio.run(_run_main())


if __name__ == "__main__":
    main()
