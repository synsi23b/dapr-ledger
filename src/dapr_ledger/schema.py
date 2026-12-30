from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

MAX_SCHEMA_VERSION = 65535
SchemaSpec = type[BaseModel] | Sequence[tuple[int, type[BaseModel]]]

_BAD_SCHEMA_MSG = (
    "schema must be a Pydantic BaseModel subclass, "
    "a sequence of (min_schema_v, Model) tuples, or None"
)


class UnregisteredSchemaVersionError(ValueError):
    """Raised when a typed LedgerSchema has no model registered for a Schema Version."""

    def __init__(self, schema_version: int) -> None:
        self.schema_version = schema_version
        super().__init__(f"No schema registered for schema_version {schema_version}")


def _require_version(value: Any, name: str = "schema_version") -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an int")
    if not 0 <= value <= MAX_SCHEMA_VERSION:
        raise ValueError(f"{name} must be between 0 and {MAX_SCHEMA_VERSION}")
    return value


def extract_schema_version(source: Any) -> int | None:
    """Safely extract and validate a Schema Version (0..65535, non-bool int)."""
    if isinstance(source, Mapping):
        raw = source["schema_version"] if "schema_version" in source else 0
    else:
        raw = source if isinstance(source, int) else getattr(source, "schema_version", None)
    ok = isinstance(raw, int) and not isinstance(raw, bool) and 0 <= raw <= MAX_SCHEMA_VERSION
    return raw if ok else None


def _is_model(cls: Any) -> bool:
    return isinstance(cls, type) and issubclass(cls, BaseModel)


def _normalize_pairs(schema: SchemaSpec) -> list[tuple[int, type[BaseModel]]]:
    if isinstance(schema, type):
        if not issubclass(schema, BaseModel):
            raise TypeError(_BAD_SCHEMA_MSG)
        return [(0, schema)]
    if not isinstance(schema, Sequence) or isinstance(schema, (str, bytes, bytearray)):
        raise TypeError(_BAD_SCHEMA_MSG)
    if not schema:
        raise ValueError("schema sequence cannot be empty")
    seen: set[int] = set()
    pairs: list[tuple[int, type[BaseModel]]] = []
    for item in schema:
        if not isinstance(item, tuple) or len(item) != 2:
            raise TypeError("schema sequence entries must be (min_schema_v, Model) 2-tuples")
        min_v = _require_version(item[0], "min_schema_v")
        if not _is_model(item[1]):
            raise TypeError("schema sequence model must be a Pydantic BaseModel subclass")
        if min_v in seen:
            raise ValueError(f"Duplicate min_schema_v {min_v} in schema sequence")
        seen.add(min_v)
        pairs.append((min_v, item[1]))
    pairs.sort(key=lambda pair: pair[0])
    return pairs


@dataclass(frozen=True, slots=True)
class LedgerSchema:
    """Immutable O(1) Schema Version lookup table and payload validator."""

    version: int
    active: type[BaseModel] | None
    _table: tuple[type[BaseModel] | None, ...] | None

    @property
    def is_typed(self) -> bool:
        """True when at least one Pydantic payload model is registered."""
        return self._table is not None

    @classmethod
    def compile(
        cls,
        schema: SchemaSpec | LedgerSchema | None = None,
        *,
        schema_version: int | None = None,
    ) -> LedgerSchema:
        """Compile a model, versioned sequence, None, or existing LedgerSchema."""
        if schema is None and schema_version is None:
            return _UNTYPED_V0
        if isinstance(schema, LedgerSchema):
            if schema_version is not None and _require_version(schema_version) != schema.version:
                raise ValueError(
                    f"schema_version ({schema_version}) does not match "
                    f"compiled LedgerSchema ({schema.version})"
                )
            return schema
        explicit_sv = None if schema_version is None else _require_version(schema_version)
        if schema is None:
            return cls(0 if explicit_sv is None else explicit_sv, None, None)
        pairs = _normalize_pairs(schema)
        max_min_v = pairs[-1][0]
        if explicit_sv is not None and explicit_sv < max_min_v:
            raise ValueError(
                f"schema_version ({explicit_sv}) cannot be less than "
                f"highest min_schema_v ({max_min_v})"
            )
        flat: list[type[BaseModel] | None] = [None] * (max_min_v + 1)
        for idx, (start_v, model_cls) in enumerate(pairs):
            end_v = pairs[idx + 1][0] if idx + 1 < len(pairs) else max_min_v + 1
            flat[start_v:end_v] = [model_cls] * (end_v - start_v)
        while len(flat) > 1 and flat[-1] is flat[-2]:
            flat.pop()
        return cls(max_min_v if explicit_sv is None else explicit_sv, pairs[-1][1], tuple(flat))

    def resolve(self, schema_version: int) -> type[BaseModel] | None:
        """Return the registered Pydantic model class for schema_version in O(1)."""
        sv = _require_version(schema_version)
        if self._table is None:
            return None
        return self._table[sv] if sv < len(self._table) else self._table[-1]

    def validate_write(self, payload: Any) -> tuple[Any, dict[str, Any]]:
        """Validate a write payload and return (validated_or_copied, json_dict)."""
        if self.active is not None:
            validated = self.active.model_validate(payload)
            return validated, validated.model_dump(mode="json")
        if isinstance(payload, BaseModel):
            dumped = payload.model_dump(mode="json")
            return dumped, dumped
        if not isinstance(payload, dict):
            raise TypeError(
                f"Untyped ledger payload must be a dict or BaseModel, got {type(payload).__name__}"
            )
        return dict(payload), dict(payload)

    def parse_payload(self, schema_version: int, payload: Any) -> Any:
        """Validate a historical payload against the model registered for schema_version."""
        model_cls = self.resolve(schema_version)
        if self._table is None:
            return payload
        if model_cls is None:
            raise UnregisteredSchemaVersionError(schema_version)
        return payload if isinstance(payload, model_cls) else model_cls.model_validate(payload)

    def reconcile(
        self,
        schema: SchemaSpec | LedgerSchema | None = None,
        *,
        schema_version: int | None = None,
        label: str = "Ledger",
    ) -> LedgerSchema:
        """Check repeated registration compatibility and support untyped-to-typed late binding."""
        if schema is None and schema_version is None:
            return self
        inc = LedgerSchema.compile(schema, schema_version=schema_version)
        if inc.is_typed:
            if self.is_typed:
                if inc._table != self._table or (
                    schema_version is not None and inc.version != self.version
                ):
                    raise ValueError(f"{label} schema conflict")
                return self
            if self.version != 0 and inc.version != self.version:
                raise ValueError(f"{label} schema_version conflict")
            return inc
        if inc.version != self.version:
            raise ValueError(f"{label} schema_version conflict")
        return self


_UNTYPED_V0 = LedgerSchema(0, None, None)
