"""Provision the ES256 signing key in Lowkey Vault and write allowlist.json."""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from pathlib import Path

from azure.core.exceptions import ResourceNotFoundError
from azure.identity import DefaultAzureCredential
from azure.keyvault.keys import KeyClient, KeyOperation

from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("playground.loadtest.init_vault")


def init_vault(
    *,
    vault_url: str,
    key_name: str,
    allowlist_path: Path,
    app_id: str,
    ledger_id: str,
    wait_seconds: float,
) -> dict[str, object]:
    credential = DefaultAzureCredential()
    client = KeyClient(vault_url=vault_url, credential=credential)
    deadline = time.monotonic() + wait_seconds
    last_exc: Exception | None = None
    kv_key = None
    try:
        while True:
            try:
                try:
                    kv_key = client.get_key(key_name)
                except ResourceNotFoundError:
                    kv_key = client.create_ec_key(
                        key_name,
                        curve="P-256",
                        key_operations=[KeyOperation.sign, KeyOperation.verify],
                    )
                break
            except Exception as exc:
                last_exc = exc
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"Lowkey Vault not ready at {vault_url} after {wait_seconds}s: {last_exc}"
                    ) from last_exc
                logger.info("Waiting for Lowkey Vault at %s (%s)...", vault_url, type(exc).__name__)
                time.sleep(2.0)
    finally:
        client.close()
        credential.close()

    if kv_key is None:
        raise RuntimeError(f"Lowkey Vault returned no key for {key_name}")
    key_id = str(kv_key.id)

    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    entry = cfg.apps.get(app_id)
    if entry is None:
        entry = AppAllowlistEntry(ledgers=[ledger_id], key_ids=[key_id])
    else:
        ledgers = list(entry.ledgers)
        if ledger_id not in ledgers:
            ledgers.append(ledger_id)
        key_ids = list(entry.key_ids)
        if key_id not in key_ids:
            key_ids.append(key_id)
        entry = AppAllowlistEntry(
            ledgers=ledgers,
            chain_reset_ledgers=list(entry.chain_reset_ledgers),
            key_ids=key_ids,
        )

    cfg.apps[app_id] = entry
    cfg.allow_all_local = False

    allowlist_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = allowlist_path.parent / f".{allowlist_path.name}.{uuid.uuid4().hex}.tmp"
    payload = json.dumps(cfg.model_dump(mode="json"), indent=2) + "\n"
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, allowlist_path)
    finally:
        tmp_path.unlink(missing_ok=True)

    return {
        "app_id": app_id,
        "ledger_id": ledger_id,
        "vault_url": vault_url,
        "key_name": key_name,
        "key_id": key_id,
        "allowlist_path": str(allowlist_path),
    }


def main() -> None:
    result = init_vault(
        vault_url=os.getenv("KEY_VAULT_URL", "https://loadtest.vault.azure.net"),
        key_name=os.getenv("KEY_VAULT_KEY_NAME", "loadtest-es256"),
        allowlist_path=Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json")),
        app_id=os.getenv("PRODUCER_APP_ID", "loadtest-producer"),
        ledger_id=os.getenv("PRODUCER_LEDGER_ID", "load_ledger"),
        wait_seconds=float(os.getenv("VAULT_WAIT_SECONDS", "60")),
    )
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
