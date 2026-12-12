from __future__ import annotations


class LedgerError(Exception):
    """Base exception for all dapr-ledger errors."""


class LedgerNotConfiguredError(LedgerError):
    """Raised when get_ledger() is called before configure() or configure_unsafe()."""


class UnsafeStorageError(LedgerError):
    """Raised when safe configure() or append() is used with a non-transactional backend."""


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
