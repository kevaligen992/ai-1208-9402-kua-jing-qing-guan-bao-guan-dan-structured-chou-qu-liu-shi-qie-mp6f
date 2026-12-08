"""Contracts for incremental JSON/JSONL tokenizing across arbitrary chunk splits."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Tuple


class TokenKind(str, Enum):
    LBRACE = "LBRACE"
    RBRACE = "RBRACE"
    LBRACKET = "LBRACKET"
    RBRACKET = "RBRACKET"
    COLON = "COLON"
    COMMA = "COMMA"
    STRING = "STRING"
    NUMBER = "NUMBER"
    TRUE = "TRUE"
    FALSE = "FALSE"
    NULL = "NULL"
    NEWLINE = "NEWLINE"


class TokenizerErrorCode(str, Enum):
    JSON_INVALID_ESCAPE = "JSON_INVALID_ESCAPE"
    JSON_LONE_SURROGATE = "JSON_LONE_SURROGATE"
    JSON_UNTERMINATED_STRING = "JSON_UNTERMINATED_STRING"
    JSON_STRING_TOO_LONG = "JSON_STRING_TOO_LONG"
    JSON_INVALID_NUMBER = "JSON_INVALID_NUMBER"
    JSON_INVALID_LITERAL = "JSON_INVALID_LITERAL"
    JSON_UNEXPECTED_CHAR = "JSON_UNEXPECTED_CHAR"


@dataclass(frozen=True)
class TokenizerConfig:
    max_string_bytes: int = 16384

    def validate(self) -> None:
        if self.max_string_bytes < 16:
            raise ValueError("max_string_bytes must be >= 16")


@dataclass(frozen=True)
class JsonToken:
    kind: TokenKind
    value: object
    raw_text: str
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int
    content_byte_start: int = 0
    content_byte_end: int = 0
    content_cp_start: int = 0
    content_cp_end: int = 0


@dataclass(frozen=True)
class TokenizerFault:
    code: TokenizerErrorCode
    byte_start: int
    byte_end: int
    cp_start: int
    cp_end: int
    message: str
    snippet: str = ""


@dataclass(frozen=True)
class TokenBatch:
    tokens: Tuple[JsonToken, ...] = field(default_factory=tuple)
    faults: Tuple[TokenizerFault, ...] = field(default_factory=tuple)
    in_progress: bool = False
