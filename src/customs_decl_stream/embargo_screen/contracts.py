"""Contracts for customs embargo policy screening and early-halt receipts."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from typing import Dict, Tuple

from customs_decl_stream.decl_automaton.contracts import FieldSpan


class ScreeningMode(str, Enum):
    EARLY_HALT = "early_halt"
    FULL_BUFFER = "full_buffer"


class ScreenVerdict(str, Enum):
    ALLOW = "allow"
    EMBARGO_HALT = "embargo_halt"
    EMBARGO_HOLD = "embargo_hold"
    STALE_VERSION = "stale_version"


class EmbargoReason(str, Enum):
    NONE = "NONE"
    EMBARGO_HS_PREFIX = "EMBARGO_HS_PREFIX"
    SANCTIONED_ORIGIN = "SANCTIONED_ORIGIN"
    DUAL_USE_THRESHOLD = "DUAL_USE_THRESHOLD"
    STALE_TARIFF_VERSION = "STALE_TARIFF_VERSION"


@dataclass(frozen=True)
class ScreenConfig:
    mode: ScreeningMode = ScreeningMode.EARLY_HALT
    strict_version_match: bool = True


@dataclass(frozen=True)
class EmbargoReceipt:
    receipt_id: str
    session_id: str
    decl_id: str
    frame_index: int
    line_no: int
    hs_code: str
    origin: str
    line_total: Decimal
    reason: EmbargoReason
    matched_rule: str
    tariff_version: str
    hs_span: FieldSpan
    origin_span: FieldSpan
    early_halted: bool

    def to_dict(self) -> Dict[str, object]:
        return {
            "receipt_id": self.receipt_id,
            "session_id": self.session_id,
            "decl_id": self.decl_id,
            "frame_index": self.frame_index,
            "line_no": self.line_no,
            "hs_code": self.hs_code,
            "origin": self.origin,
            "line_total": str(self.line_total),
            "reason": self.reason.value,
            "matched_rule": self.matched_rule,
            "tariff_version": self.tariff_version,
            "hs_span": self.hs_span.to_dict(),
            "origin_span": self.origin_span.to_dict(),
            "early_halted": self.early_halted,
        }


@dataclass(frozen=True)
class ItemScreenDecision:
    verdict: ScreenVerdict
    should_halt_stream: bool
    reason: EmbargoReason
    detail: str
    receipt: EmbargoReceipt | None = None
    expected_tariff_version: str = ""
    item_tariff_version: str = ""


@dataclass(frozen=True)
class DeclarationScreenSummary:
    decl_id: str
    frame_index: int
    verdict: ScreenVerdict
    tariff_version: str
    item_count: int
    matched_receipts: Tuple[EmbargoReceipt, ...] = field(default_factory=tuple)
    total_value_usd: Decimal = Decimal("0.00")

    def to_dict(self) -> Dict[str, object]:
        return {
            "decl_id": self.decl_id,
            "frame_index": self.frame_index,
            "verdict": self.verdict.value,
            "tariff_version": self.tariff_version,
            "item_count": self.item_count,
            "matched_receipts": [r.to_dict() for r in self.matched_receipts],
            "total_value_usd": str(self.total_value_usd),
        }
