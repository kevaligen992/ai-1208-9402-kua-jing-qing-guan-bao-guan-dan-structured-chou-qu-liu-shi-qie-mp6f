"""Contracts for customs declaration automaton outputs, spans, and protocol errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from typing import Dict, Tuple


class AutomatonErrorCode(str, Enum):
    DECL_DEPTH_EXCEEDED = "DECL_DEPTH_EXCEEDED"
    DECL_DUPLICATE_KEY = "DECL_DUPLICATE_KEY"
    DECL_SYNTAX_ERROR = "DECL_SYNTAX_ERROR"
    DECL_TRUNCATED_FRAME = "DECL_TRUNCATED_FRAME"
    DECL_INVALID_ITEM = "DECL_INVALID_ITEM"
    DECL_TRAILING_TOKENS = "DECL_TRAILING_TOKENS"


@dataclass(frozen=True)
class AutomatonConfig:
    max_nesting_depth: int = 16
    reject_duplicate_keys: bool = True
    default_tariff_version: str = ""
    default_port: str = ""

    def validate(self) -> None:
        if self.max_nesting_depth < 3:
            raise ValueError("max_nesting_depth must be >= 3 to parse declaration items")


@dataclass(frozen=True)
class FieldSpan:
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int
    content_byte_start: int
    content_byte_end: int
    content_cp_start: int
    content_cp_end: int

    def to_dict(self) -> Dict[str, int]:
        return {
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "cp_start": self.cp_start,
            "cp_end": self.cp_end,
            "content_byte_start": self.content_byte_start,
            "content_byte_end": self.content_byte_end,
            "content_cp_start": self.content_cp_start,
            "content_cp_end": self.content_cp_end,
        }


@dataclass(frozen=True)
class CustomsLineItem:
    frame_index: int
    decl_id: str
    port: str
    tariff_version: str
    line_no: int
    hs_code: str
    origin: str
    description: str
    qty: int
    unit_value: Decimal
    line_total: Decimal
    dual_use: bool
    hs_span: FieldSpan
    origin_span: FieldSpan
    item_byte_start: int
    item_byte_end: int
    item_cp_start: int
    item_cp_end: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "frame_index": self.frame_index,
            "decl_id": self.decl_id,
            "port": self.port,
            "tariff_version": self.tariff_version,
            "line_no": self.line_no,
            "hs_code": self.hs_code,
            "origin": self.origin,
            "description": self.description,
            "qty": self.qty,
            "unit_value": str(self.unit_value),
            "line_total": str(self.line_total),
            "dual_use": self.dual_use,
            "hs_span": self.hs_span.to_dict(),
            "origin_span": self.origin_span.to_dict(),
            "item_byte_start": self.item_byte_start,
            "item_byte_end": self.item_byte_end,
            "item_cp_start": self.item_cp_start,
            "item_cp_end": self.item_cp_end,
        }


@dataclass(frozen=True)
class DeclarationRecord:
    frame_index: int
    decl_id: str
    port: str
    currency: str
    consignee: str
    tariff_version: str
    items: Tuple[CustomsLineItem, ...]
    total_value: Decimal
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "frame_index": self.frame_index,
            "decl_id": self.decl_id,
            "port": self.port,
            "currency": self.currency,
            "consignee": self.consignee,
            "tariff_version": self.tariff_version,
            "items": [item.to_dict() for item in self.items],
            "total_value": str(self.total_value),
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "cp_start": self.cp_start,
            "cp_end": self.cp_end,
        }


@dataclass(frozen=True)
class AutomatonFault:
    code: AutomatonErrorCode
    frame_index: int
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int
    decl_id: str | None
    message: str


@dataclass(frozen=True)
class AutomatonOutput:
    emitted_items: Tuple[CustomsLineItem, ...] = field(default_factory=tuple)
    completed_declarations: Tuple[DeclarationRecord, ...] = field(default_factory=tuple)
    faults: Tuple[AutomatonFault, ...] = field(default_factory=tuple)
    active_depth: int = 0
    current_frame_index: int = 0
