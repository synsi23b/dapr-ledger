from __future__ import annotations

from typing import Any


class LedgerError(Exception):
    """Base exception for all dapr-ledger errors."""


class LedgerNotConfiguredError(LedgerError):
    """Raised when get_ledger() is called before configure()."""


class LedgerPolicyError(LedgerError, ValueError):
    """Raised when a ledger policy configuration violates new-ledger or one-way seal rules."""


class ConcurrentWriteError(LedgerError):
    """Raised when a parallel write races on the same stream version."""


class LedgerTamperedError(LedgerError):
    """Raised by safe reads when chain verification detects tampering."""

    def __init__(self, stream_key: str, reasons: list[str]) -> None:
        self.stream_key = stream_key
        self.reasons = reasons
        super().__init__(f"Ledger stream {stream_key!r} failed verification: {', '.join(reasons)}")


class LedgerRollbackError(LedgerTamperedError):
    """Raised when storage shows an older or forked stream head than this process already saw."""


class BlobAlreadyExistsError(LedgerError):
    """Raised when conditional checkpoint creation finds an existing blob."""


class PreconditionFailedError(LedgerError):
    """Raised when a conditional ETag update fails due to concurrent modification."""


class StorageUnavailableError(LedgerError):
    """Raised when checkpoint storage is temporarily unreachable."""


class KeyNotFoundError(LedgerError):
    """Raised when a signing key version cannot be resolved."""


class KeyResolutionTransientError(LedgerError):
    """Raised when a key backend is temporarily unreachable."""


class PrivacyError(LedgerError):
    """Base exception for privacy and crypto-shredding errors."""


class SubjectShreddedError(PrivacyError):
    """Raised when a typed Ledger cannot validate a verified shredded entry."""

    def __init__(
        self,
        stream_key: str,
        version: int | None,
        shredded_subject_ids: tuple[str, ...],
        entry: dict[str, Any],
    ) -> None:
        self.stream_key = stream_key
        self.version = version
        self.shredded_subject_ids = shredded_subject_ids
        self.entry = entry
        super().__init__(
            f"Ledger stream {stream_key!r} (version={version}) contains shredded subjects "
            f"{list(self.shredded_subject_ids)} incompatible with payload schema"
        )
