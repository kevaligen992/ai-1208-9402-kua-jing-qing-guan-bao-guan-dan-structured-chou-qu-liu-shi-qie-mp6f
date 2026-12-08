"""Contracts for SQLite WAL tariff versioning, checkpoints, and declaration commits."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from typing import Dict, Tuple


class SessionStatus(str, Enum):
    OPEN = "open"
    HALTED_EMBARGO = "halted_embargo"
    CANCELLED = "cancelled"
    COMPLETED = "completed"


class JournalErrorCode(str, Enum):
    OPTIMISTIC_LOCK_CONFLICT = "OPTIMISTIC_LOCK_CONFLICT"
    DUPLICATE_TARIFF_VERSION = "DUPLICATE_TARIFF_VERSION"
    SESSION_NOT_FOUND = "SESSION_NOT_FOUND"
    SESSION_ALREADY_EXISTS = "SESSION_ALREADY_EXISTS"


class OptimisticLockError(RuntimeError):
    """Raised when a CAS/revision check fails during tariff or checkpoint updates."""

    def __init__(self, code: JournalErrorCode, expected: int, actual: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.expected_revision = expected
        self.actual_revision = actual


@dataclass(frozen=True)
class TariffRuleSet:
    version: str
    revision: int
    embargo_hs_prefixes: Tuple[str, ...]
    sanctioned_origins: Tuple[str, ...]
    dual_use_hs_prefixes: Tuple[str, ...]
    dual_use_value_threshold_usd: Decimal
    created_at_ms: int = 0
    is_active: bool = True

    def to_dict(self) -> Dict[str, object]:
        return {
            "version": self.version,
            "revision": self.revision,
            "embargo_hs_prefixes": list(self.embargo_hs_prefixes),
            "sanctioned_origins": list(self.sanctioned_origins),
            "dual_use_hs_prefixes": list(self.dual_use_hs_prefixes),
            "dual_use_value_threshold_usd": str(self.dual_use_value_threshold_usd),
            "created_at_ms": self.created_at_ms,
            "is_active": self.is_active,
        }


@dataclass(frozen=True)
class SessionCheckpoint:
    session_id: str
    port_code: str
    tariff_version: str
    screening_mode: str
    status: SessionStatus
    committed_bytes: int
    committed_codepoints: int
    last_frame_index: int
    revision: int
    strict_version_match: bool = True

    def to_dict(self) -> Dict[str, object]:
        return {
            "session_id": self.session_id,
            "port_code": self.port_code,
            "tariff_version": self.tariff_version,
            "screening_mode": self.screening_mode,
            "status": self.status.value,
            "committed_bytes": self.committed_bytes,
            "committed_codepoints": self.committed_codepoints,
            "last_frame_index": self.last_frame_index,
            "revision": self.revision,
            "strict_version_match": self.strict_version_match,
        }


@dataclass(frozen=True)
class CommittedDeclaration:
    session_id: str
    decl_id: str
    port_code: str
    tariff_version: str
    frame_index: int
    item_count: int
    total_value_usd: Decimal
    verdict: str
    byte_start: int
    byte_end: int
    payload_digest: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "session_id": self.session_id,
            "decl_id": self.decl_id,
            "port_code": self.port_code,
            "tariff_version": self.tariff_version,
            "frame_index": self.frame_index,
            "item_count": self.item_count,
            "total_value_usd": str(self.total_value_usd),
            "verdict": self.verdict,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "payload_digest": self.payload_digest,
        }


@dataclass(frozen=True)
class CommitOutcome:
    inserted: bool
    idempotent_replay: bool
    declaration: CommittedDeclaration


@dataclass(frozen=True)
class PersistedReceipt:
    receipt_id: str
    session_id: str
    decl_id: str
    line_no: int
    hs_code: str
    origin: str
    reason: str
    tariff_version: str
    hs_byte_start: int
    hs_byte_end: int
    origin_byte_start: int
    origin_byte_end: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "receipt_id": self.receipt_id,
            "session_id": self.session_id,
            "decl_id": self.decl_id,
            "line_no": self.line_no,
            "hs_code": self.hs_code,
            "origin": self.origin,
            "reason": self.reason,
            "tariff_version": self.tariff_version,
            "hs_byte_start": self.hs_byte_start,
            "hs_byte_end": self.hs_byte_end,
            "origin_byte_start": self.origin_byte_start,
            "origin_byte_end": self.origin_byte_end,
        }
