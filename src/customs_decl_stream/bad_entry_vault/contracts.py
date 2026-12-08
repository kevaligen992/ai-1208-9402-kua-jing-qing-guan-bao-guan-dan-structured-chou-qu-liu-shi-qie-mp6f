"""Contracts for isolating malformed declaration frames and resynchronizing streams."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Tuple


class QuarantineReason(str, Enum):
    UTF8_CORRUPT = "UTF8_CORRUPT"
    JSON_ESCAPE_ERROR = "JSON_ESCAPE_ERROR"
    JSON_SYNTAX_ERROR = "JSON_SYNTAX_ERROR"
    DECL_DEPTH_EXCEEDED = "DECL_DEPTH_EXCEEDED"
    DECL_DUPLICATE_KEY = "DECL_DUPLICATE_KEY"
    DECL_DUPLICATE_LINE = "DECL_DUPLICATE_LINE"
    DECL_TRUNCATED_FRAME = "DECL_TRUNCATED_FRAME"
    STALE_TARIFF_VERSION = "STALE_TARIFF_VERSION"
    EMBARGO_HALT_TRUNCATED = "EMBARGO_HALT_TRUNCATED"
    SESSION_CANCELLED_PARTIAL = "SESSION_CANCELLED_PARTIAL"


@dataclass(frozen=True)
class VaultConfig:
    max_quarantine_entries: int = 2048
    excerpt_max_bytes: int = 160

    def validate(self) -> None:
        if self.max_quarantine_entries <= 0:
            raise ValueError("max_quarantine_entries must be positive")
        if self.excerpt_max_bytes < 16:
            raise ValueError("excerpt_max_bytes must be >= 16")


@dataclass(frozen=True)
class QuarantineEntry:
    entry_id: str
    session_id: str
    frame_index: int
    reason: QuarantineReason
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int
    decl_id: str | None
    detail: str
    excerpt: str
    tariff_version: str = ""
    recoverable: bool = True

    def to_dict(self) -> Dict[str, object]:
        return {
            "entry_id": self.entry_id,
            "session_id": self.session_id,
            "frame_index": self.frame_index,
            "reason": self.reason.value,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "cp_start": self.cp_start,
            "cp_end": self.cp_end,
            "decl_id": self.decl_id,
            "detail": self.detail,
            "excerpt": self.excerpt,
            "tariff_version": self.tariff_version,
            "recoverable": self.recoverable,
        }


@dataclass(frozen=True)
class ResyncOutcome:
    synced: bool
    skipped_bytes: int
    skipped_codepoints: int
    next_byte_offset: int
    delimiter_found: str


@dataclass(frozen=True)
class VaultSummary:
    total_recorded: int
    retained_entries: int
    evicted_entries: int
    counts_by_reason: Dict[str, int] = field(default_factory=dict)
    recent_entry_ids: Tuple[str, ...] = field(default_factory=tuple)
