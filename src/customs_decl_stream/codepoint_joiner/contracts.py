"""Contracts for incremental UTF-8/BOM decoding and offset accounting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Tuple


class DecodeErrorCode(str, Enum):
    UTF8_INVALID_SEQUENCE = "UTF8_INVALID_SEQUENCE"
    UTF8_OVERLONG_ENCODING = "UTF8_OVERLONG_ENCODING"
    UTF8_SURROGATE_CODEPOINT = "UTF8_SURROGATE_CODEPOINT"
    UTF8_TRUNCATED_EOF = "UTF8_TRUNCATED_EOF"


@dataclass(frozen=True)
class JoinerConfig:
    strip_bom: bool = True
    emit_replacement_on_error: bool = False
    replacement_char: str = "\ufffd"


@dataclass(frozen=True)
class CodepointSpan:
    char: str
    byte_start: int
    byte_end: int
    cp_offset: int

    @property
    def byte_length(self) -> int:
        return self.byte_end - self.byte_start


@dataclass(frozen=True)
class DecodeFault:
    code: DecodeErrorCode
    byte_start: int
    byte_end: int
    cp_offset: int
    raw_hex: str
    message: str


@dataclass(frozen=True)
class JoinedChunk:
    spans: Tuple[CodepointSpan, ...] = field(default_factory=tuple)
    faults: Tuple[DecodeFault, ...] = field(default_factory=tuple)
    bom_stripped: bool = False
    pending_bytes: int = 0
    total_bytes_consumed: int = 0
    total_codepoints_emitted: int = 0

    @property
    def text(self) -> str:
        return "".join(span.char for span in self.spans)


@dataclass(frozen=True)
class JoinerSnapshot:
    total_bytes_seen: int
    total_codepoints_emitted: int
    pending_bytes: int
    bom_checked: bool
    bom_stripped: bool
    fault_count: int
