from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from dapr_ledger import LocalSigner
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry


def init_playground(
    *,
    key_path: Path,
    public_key_path: Path,
    allowlist_path: Path,
    checkpoint_dir: Path,
    app_id: str,
    ledger_id: str,
) -> dict[str, object]:
    """Ensure the playground ES256 keypair, public key export, and allowlist exist."""
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    signer = LocalSigner(key_path, public_key_export_path=public_key_path)

    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    entry = cfg.apps.get(app_id)
    if entry is None:
        entry = AppAllowlistEntry(ledgers=[ledger_id], key_ids=[signer.key_id])
    else:
        ledgers = list(entry.ledgers)
        if ledger_id not in ledgers:
            ledgers.append(ledger_id)
        key_ids = list(entry.key_ids)
        if signer.key_id not in key_ids:
            key_ids.append(signer.key_id)
        entry = entry.model_copy(update={"ledgers": ledgers, "key_ids": key_ids})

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
        "ledger_id": ledger_id,
        "key_id": signer.key_id,
        "key_path": str(key_path),
        "public_key_path": str(public_key_path),
        "allowlist_path": str(allowlist_path),
        "checkpoint_dir": str(checkpoint_dir),
    }


def main() -> None:
    result = init_playground(
        key_path=Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/producer.pem")),
        public_key_path=Path(
            os.getenv("PUBLIC_KEY_EXPORT_PATH", "/data/public-keys/producer.pub.pem")
        ),
        allowlist_path=Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json")),
        checkpoint_dir=Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store")),
        app_id=os.getenv("PRODUCER_APP_ID", "playground-producer"),
        ledger_id=os.getenv("PRODUCER_LEDGER_ID", "demo_ledger"),
    )
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
