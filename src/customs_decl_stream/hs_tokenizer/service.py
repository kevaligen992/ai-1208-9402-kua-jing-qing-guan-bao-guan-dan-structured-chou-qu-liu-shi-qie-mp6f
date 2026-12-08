"""Resumable JSON/JSONL character-stream tokenizer supporting split \\uXXXX escapes."""

from __future__ import annotations

from enum import Enum
import re
from typing import Iterable, List

from customs_decl_stream.codepoint_joiner.contracts import CodepointSpan, JoinedChunk

from .contracts import (
    JsonToken,
    TokenBatch,
    TokenKind,
    TokenizerConfig,
    TokenizerErrorCode,
    TokenizerFault,
)

_NUMBER_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_PUNCT_MAP = {
    "{": TokenKind.LBRACE,
    "}": TokenKind.RBRACE,
    "[": TokenKind.LBRACKET,
    "]": TokenKind.RBRACKET,
    ":": TokenKind.COLON,
    ",": TokenKind.COMMA,
}
_NUMBER_CHARS = frozenset("0123456789+-.eE")


class _LexState(str, Enum):
    IDLE = "idle"
    STRING = "string"
    STRING_ESCAPE = "string_escape"
    STRING_UNICODE = "string_unicode"
    STRING_SURROGATE_BACKSLASH = "string_surrogate_backslash"
    STRING_SURROGATE_U = "string_surrogate_u"
    STRING_SURROGATE_HEX = "string_surrogate_hex"
    NUMBER = "number"
    LITERAL = "literal"


class HsJsonTokenizer:
    """Streaming JSON/JSONL lexer immune to arbitrary chunk boundaries."""

    def __init__(self, config: TokenizerConfig | None = None) -> None:
        self.config = config or TokenizerConfig()
        self.config.validate()
        self._state: _LexState = _LexState.IDLE
        self._buf: List[str] = []
        self._raw_buf: List[str] = []
        self._hex_buf: List[str] = []
        self._high_surrogate: int = 0
        self._tok_byte_start: int = 0
        self._tok_cp_start: int = 0
        self._tok_last_byte_end: int = 0
        self._tok_last_cp_end: int = 0
        self._string_content_byte_start: int = 0
        self._string_content_cp_start: int = 0
        self._string_byte_len: int = 0
        self._literal_target: str = ""

    @property
    def in_progress(self) -> bool:
        return self._state != _LexState.IDLE

    def reset(self) -> None:
        self._state = _LexState.IDLE
        self._buf.clear()
        self._raw_buf.clear()
        self._hex_buf.clear()
        self._high_surrogate = 0
        self._tok_byte_start = 0
        self._tok_cp_start = 0
        self._tok_last_byte_end = 0
        self._tok_last_cp_end = 0
        self._string_content_byte_start = 0
        self._string_content_cp_start = 0
        self._string_byte_len = 0
        self._literal_target = ""

    def feed_chunk(self, joined: JoinedChunk, *, eof: bool = False) -> TokenBatch:
        return self.feed_spans(joined.spans, eof=eof)

    def feed_spans(self, spans: Iterable[CodepointSpan], *, eof: bool = False) -> TokenBatch:
        tokens: List[JsonToken] = []
        faults: List[TokenizerFault] = []

        for span in spans:
            self._consume_span(span, tokens, faults)

        if eof and self._state != _LexState.IDLE:
            self._flush_eof(tokens, faults)

        return TokenBatch(
            tokens=tuple(tokens),
            faults=tuple(faults),
            in_progress=(self._state != _LexState.IDLE),
        )

    def _consume_span(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        state = self._state

        if state == _LexState.IDLE:
            self._handle_idle(span, tokens, faults)
            return

        if state == _LexState.STRING:
            self._handle_string(span, tokens, faults)
            return

        if state == _LexState.STRING_ESCAPE:
            self._handle_string_escape(span, tokens, faults)
            return

        if state == _LexState.STRING_UNICODE:
            self._handle_string_unicode(span, tokens, faults)
            return

        if state == _LexState.STRING_SURROGATE_BACKSLASH:
            if ch == "\\":
                self._raw_buf.append(ch)
                self._tok_last_byte_end = span.byte_end
                self._tok_last_cp_end = span.cp_offset + 1
                self._state = _LexState.STRING_SURROGATE_U
                return
            self._emit_fault(
                TokenizerErrorCode.JSON_LONE_SURROGATE,
                span,
                "high UTF-16 surrogate not followed by low surrogate escape",
                faults,
            )
            self.reset()
            self._handle_idle(span, tokens, faults)
            return

        if state == _LexState.STRING_SURROGATE_U:
            if ch == "u":
                self._raw_buf.append(ch)
                self._hex_buf.clear()
                self._tok_last_byte_end = span.byte_end
                self._tok_last_cp_end = span.cp_offset + 1
                self._state = _LexState.STRING_SURROGATE_HEX
                return
            self._emit_fault(
                TokenizerErrorCode.JSON_LONE_SURROGATE,
                span,
                "high UTF-16 surrogate followed by non-\\u escape",
                faults,
            )
            self.reset()
            return

        if state == _LexState.STRING_SURROGATE_HEX:
            self._handle_surrogate_hex(span, tokens, faults)
            return

        if state == _LexState.NUMBER:
            if ch in _NUMBER_CHARS:
                self._raw_buf.append(ch)
                self._tok_last_byte_end = span.byte_end
                self._tok_last_cp_end = span.cp_offset + 1
                return
            self._finalize_number(tokens, faults)
            self._handle_idle(span, tokens, faults)
            return

        if state == _LexState.LITERAL:
            expected_idx = len(self._raw_buf)
            if expected_idx < len(self._literal_target) and ch == self._literal_target[expected_idx]:
                self._raw_buf.append(ch)
                self._tok_last_byte_end = span.byte_end
                self._tok_last_cp_end = span.cp_offset + 1
                if len(self._raw_buf) == len(self._literal_target):
                    self._finalize_literal(tokens)
                return
            self._emit_fault(
                TokenizerErrorCode.JSON_INVALID_LITERAL,
                span,
                f"invalid JSON literal starting with '{''.join(self._raw_buf)}'",
                faults,
            )
            self.reset()
            self._handle_idle(span, tokens, faults)

    def _handle_idle(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        if ch == "\n":
            tokens.append(
                JsonToken(
                    kind=TokenKind.NEWLINE,
                    value="\n",
                    raw_text="\n",
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    cp_start=span.cp_offset,
                    cp_end=span.cp_offset + 1,
                )
            )
            return
        if ch in (" ", "\t", "\r"):
            return

        punct = _PUNCT_MAP.get(ch)
        if punct is not None:
            tokens.append(
                JsonToken(
                    kind=punct,
                    value=ch,
                    raw_text=ch,
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    cp_start=span.cp_offset,
                    cp_end=span.cp_offset + 1,
                )
            )
            return

        if ch == '"':
            self._state = _LexState.STRING
            self._buf.clear()
            self._raw_buf = ['"']
            self._tok_byte_start = span.byte_start
            self._tok_cp_start = span.cp_offset
            self._tok_last_byte_end = span.byte_end
            self._tok_last_cp_end = span.cp_offset + 1
            self._string_content_byte_start = span.byte_end
            self._string_content_cp_start = span.cp_offset + 1
            self._string_byte_len = 0
            return

        if ch == "-" or ("0" <= ch <= "9"):
            self._state = _LexState.NUMBER
            self._raw_buf = [ch]
            self._tok_byte_start = span.byte_start
            self._tok_cp_start = span.cp_offset
            self._tok_last_byte_end = span.byte_end
            self._tok_last_cp_end = span.cp_offset + 1
            return

        if ch in ("t", "f", "n"):
            self._state = _LexState.LITERAL
            self._literal_target = {"t": "true", "f": "false", "n": "null"}[ch]
            self._raw_buf = [ch]
            self._tok_byte_start = span.byte_start
            self._tok_cp_start = span.cp_offset
            self._tok_last_byte_end = span.byte_end
            self._tok_last_cp_end = span.cp_offset + 1
            return

        self._emit_fault(
            TokenizerErrorCode.JSON_UNEXPECTED_CHAR,
            span,
            f"unexpected character {ch!r} in JSON stream",
            faults,
        )

    def _handle_string(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        self._tok_last_byte_end = span.byte_end
        self._tok_last_cp_end = span.cp_offset + 1

        if ch == '"':
            self._raw_buf.append('"')
            tokens.append(
                JsonToken(
                    kind=TokenKind.STRING,
                    value="".join(self._buf),
                    raw_text="".join(self._raw_buf),
                    byte_start=self._tok_byte_start,
                    byte_end=span.byte_end,
                    cp_start=self._tok_cp_start,
                    cp_end=span.cp_offset + 1,
                    content_byte_start=self._string_content_byte_start,
                    content_byte_end=span.byte_start,
                    content_cp_start=self._string_content_cp_start,
                    content_cp_end=span.cp_offset,
                )
            )
            self.reset()
            return

        if ch == "\n":
            self._emit_fault(
                TokenizerErrorCode.JSON_UNTERMINATED_STRING,
                span,
                "unterminated JSON string before newline",
                faults,
            )
            self.reset()
            tokens.append(
                JsonToken(
                    kind=TokenKind.NEWLINE,
                    value="\n",
                    raw_text="\n",
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    cp_start=span.cp_offset,
                    cp_end=span.cp_offset + 1,
                )
            )
            return

        if ord(ch) < 0x20:
            self._emit_fault(
                TokenizerErrorCode.JSON_INVALID_ESCAPE,
                span,
                f"unescaped control character 0x{ord(ch):02x} inside JSON string",
                faults,
            )
            self.reset()
            return

        self._string_byte_len += span.byte_length
        if self._string_byte_len > self.config.max_string_bytes:
            self._emit_fault(
                TokenizerErrorCode.JSON_STRING_TOO_LONG,
                span,
                f"JSON string exceeded max_string_bytes ({self.config.max_string_bytes})",
                faults,
            )
            self.reset()
            return

        if ch == "\\":
            self._raw_buf.append(ch)
            self._state = _LexState.STRING_ESCAPE
            return

        self._buf.append(ch)
        self._raw_buf.append(ch)

    def _handle_string_escape(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        self._tok_last_byte_end = span.byte_end
        self._tok_last_cp_end = span.cp_offset + 1
        if ch in _SIMPLE_ESCAPES:
            self._buf.append(_SIMPLE_ESCAPES[ch])
            self._raw_buf.append(ch)
            self._state = _LexState.STRING
            return
        if ch == "u":
            self._raw_buf.append(ch)
            self._hex_buf.clear()
            self._state = _LexState.STRING_UNICODE
            return
        self._emit_fault(
            TokenizerErrorCode.JSON_INVALID_ESCAPE,
            span,
            f"invalid JSON escape sequence \\{ch}",
            faults,
        )
        self.reset()
        if ch == "\n":
            tokens.append(
                JsonToken(
                    kind=TokenKind.NEWLINE,
                    value="\n",
                    raw_text="\n",
                    byte_start=span.byte_start,
                    byte_end=span.byte_end,
                    cp_start=span.cp_offset,
                    cp_end=span.cp_offset + 1,
                )
            )

    def _handle_string_unicode(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        self._tok_last_byte_end = span.byte_end
        self._tok_last_cp_end = span.cp_offset + 1
        if ch not in _HEX_CHARS:
            self._emit_fault(
                TokenizerErrorCode.JSON_INVALID_ESCAPE,
                span,
                f"invalid hex character {ch!r} in \\uXXXX escape",
                faults,
            )
            self.reset()
            if ch == "\n":
                tokens.append(
                    JsonToken(
                        kind=TokenKind.NEWLINE,
                        value="\n",
                        raw_text="\n",
                        byte_start=span.byte_start,
                        byte_end=span.byte_end,
                        cp_start=span.cp_offset,
                        cp_end=span.cp_offset + 1,
                    )
                )
            return

        self._hex_buf.append(ch)
        self._raw_buf.append(ch)
        if len(self._hex_buf) < 4:
            return

        code_unit = int("".join(self._hex_buf), 16)
        self._hex_buf.clear()
        if 0xD800 <= code_unit <= 0xDBFF:
            self._high_surrogate = code_unit
            self._state = _LexState.STRING_SURROGATE_BACKSLASH
            return
        if 0xDC00 <= code_unit <= 0xDFFF:
            self._emit_fault(
                TokenizerErrorCode.JSON_LONE_SURROGATE,
                span,
                f"unexpected lone low surrogate \\u{code_unit:04x}",
                faults,
            )
            self.reset()
            return
        self._buf.append(chr(code_unit))
        self._state = _LexState.STRING

    def _handle_surrogate_hex(
        self,
        span: CodepointSpan,
        tokens: List[JsonToken],
        faults: List[TokenizerFault],
    ) -> None:
        ch = span.char
        self._tok_last_byte_end = span.byte_end
        self._tok_last_cp_end = span.cp_offset + 1
        if ch not in _HEX_CHARS:
            self._emit_fault(
                TokenizerErrorCode.JSON_INVALID_ESCAPE,
                span,
                f"invalid hex digit {ch!r} in low surrogate \\uXXXX",
                faults,
            )
            self.reset()
            if ch == "\n":
                tokens.append(
                    JsonToken(
                        kind=TokenKind.NEWLINE,
                        value="\n",
                        raw_text="\n",
                        byte_start=span.byte_start,
                        byte_end=span.byte_end,
                        cp_start=span.cp_offset,
                        cp_end=span.cp_offset + 1,
                    )
                )
            return

        self._hex_buf.append(ch)
        self._raw_buf.append(ch)
        if len(self._hex_buf) < 4:
            return

        low_unit = int("".join(self._hex_buf), 16)
        self._hex_buf.clear()
        if not (0xDC00 <= low_unit <= 0xDFFF):
            self._emit_fault(
                TokenizerErrorCode.JSON_LONE_SURROGATE,
                span,
                f"expected low surrogate in 0xDC00..0xDFFF, got 0x{low_unit:04x}",
                faults,
            )
            self.reset()
            return
        combined = 0x10000 + ((self._high_surrogate - 0xD800) << 10) + (low_unit - 0xDC00)
        self._high_surrogate = 0
        self._buf.append(chr(combined))
        self._state = _LexState.STRING

    def _finalize_number(self, tokens: List[JsonToken], faults: List[TokenizerFault]) -> None:
        raw = "".join(self._raw_buf)
        if not _NUMBER_RE.match(raw):
            faults.append(
                TokenizerFault(
                    code=TokenizerErrorCode.JSON_INVALID_NUMBER,
                    byte_start=self._tok_byte_start,
                    byte_end=self._tok_last_byte_end,
                    cp_start=self._tok_cp_start,
                    cp_end=self._tok_last_cp_end,
                    message=f"malformed JSON number '{raw}'",
                    snippet=raw[:40],
                )
            )
            self.reset()
            return
        value: object = int(raw) if ("." not in raw and "e" not in raw and "E" not in raw) else float(raw)
        tokens.append(
            JsonToken(
                kind=TokenKind.NUMBER,
                value=value,
                raw_text=raw,
                byte_start=self._tok_byte_start,
                byte_end=self._tok_last_byte_end,
                cp_start=self._tok_cp_start,
                cp_end=self._tok_last_cp_end,
            )
        )
        self.reset()

    def _finalize_literal(self, tokens: List[JsonToken]) -> None:
        raw = "".join(self._raw_buf)
        if raw == "true":
            kind, val = TokenKind.TRUE, True
        elif raw == "false":
            kind, val = TokenKind.FALSE, False
        else:
            kind, val = TokenKind.NULL, None
        tokens.append(
            JsonToken(
                kind=kind,
                value=val,
                raw_text=raw,
                byte_start=self._tok_byte_start,
                byte_end=self._tok_last_byte_end,
                cp_start=self._tok_cp_start,
                cp_end=self._tok_last_cp_end,
            )
        )
        self.reset()

    def _flush_eof(self, tokens: List[JsonToken], faults: List[TokenizerFault]) -> None:
        if self._state == _LexState.NUMBER:
            self._finalize_number(tokens, faults)
            return
        if self._state == _LexState.LITERAL:
            if "".join(self._raw_buf) == self._literal_target:
                self._finalize_literal(tokens)
                return
            faults.append(
                TokenizerFault(
                    code=TokenizerErrorCode.JSON_INVALID_LITERAL,
                    byte_start=self._tok_byte_start,
                    byte_end=self._tok_last_byte_end,
                    cp_start=self._tok_cp_start,
                    cp_end=self._tok_last_cp_end,
                    message="truncated JSON literal at EOF",
                    snippet="".join(self._raw_buf)[:40],
                )
            )
            self.reset()
            return

        code = (
            TokenizerErrorCode.JSON_LONE_SURROGATE
            if self._state
            in (
                _LexState.STRING_SURROGATE_BACKSLASH,
                _LexState.STRING_SURROGATE_U,
                _LexState.STRING_SURROGATE_HEX,
            )
            else TokenizerErrorCode.JSON_UNTERMINATED_STRING
        )
        faults.append(
            TokenizerFault(
                code=code,
                byte_start=self._tok_byte_start,
                byte_end=self._tok_last_byte_end,
                cp_start=self._tok_cp_start,
                cp_end=self._tok_last_cp_end,
                message=f"unterminated JSON string at EOF (state={self._state.value})",
                snippet="".join(self._raw_buf)[:40],
            )
        )
        self.reset()

    def _emit_fault(
        self,
        code: TokenizerErrorCode,
        span: CodepointSpan,
        message: str,
        faults: List[TokenizerFault],
    ) -> None:
        start_b = self._tok_byte_start if self._state != _LexState.IDLE else span.byte_start
        start_cp = self._tok_cp_start if self._state != _LexState.IDLE else span.cp_offset
        faults.append(
            TokenizerFault(
                code=code,
                byte_start=start_b,
                byte_end=span.byte_end,
                cp_start=start_cp,
                cp_end=span.cp_offset + 1,
                message=message,
                snippet=("".join(self._raw_buf) + span.char)[:40],
            )
        )
