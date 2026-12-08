"""RFC 3629 incremental UTF-8 decoder with BOM handling and byte/codepoint tracking."""

from __future__ import annotations

from typing import List

from .contracts import (
    CodepointSpan,
    DecodeErrorCode,
    DecodeFault,
    JoinedChunk,
    JoinerConfig,
    JoinerSnapshot,
)

_UTF8_BOM = b"\xef\xbb\xbf"


class CodepointJoiner:
    """Stateful UTF-8/BOM byte stitcher preserving exact source byte and codepoint spans."""

    def __init__(self, config: JoinerConfig | None = None) -> None:
        self.config = config or JoinerConfig()
        self._pending = bytearray()
        self._pending_start_byte: int = 0
        self._expected_len: int = 0
        self._byte_cursor: int = 0
        self._cp_cursor: int = 0
        self._bom_checked: bool = not self.config.strip_bom
        self._bom_stripped: bool = False
        self._bom_buffer = bytearray()
        self._fault_count: int = 0

    def reset(self) -> None:
        self._pending.clear()
        self._pending_start_byte = 0
        self._expected_len = 0
        self._byte_cursor = 0
        self._cp_cursor = 0
        self._bom_checked = not self.config.strip_bom
        self._bom_stripped = False
        self._bom_buffer.clear()
        self._fault_count = 0

    def snapshot(self) -> JoinerSnapshot:
        return JoinerSnapshot(
            total_bytes_seen=self._byte_cursor,
            total_codepoints_emitted=self._cp_cursor,
            pending_bytes=len(self._pending) + len(self._bom_buffer),
            bom_checked=self._bom_checked,
            bom_stripped=self._bom_stripped,
            fault_count=self._fault_count,
        )

    def feed(self, chunk: bytes, *, eof: bool = False) -> JoinedChunk:
        if not isinstance(chunk, (bytes, bytearray)):
            raise TypeError("chunk must be bytes or bytearray")

        spans: List[CodepointSpan] = []
        faults: List[DecodeFault] = []
        bom_stripped_here = False
        data = memoryview(chunk)
        idx = 0
        n = len(data)

        if not self._bom_checked:
            while idx < n and len(self._bom_buffer) < 3:
                b = data[idx]
                expected_bom_byte = _UTF8_BOM[len(self._bom_buffer)]
                if b == expected_bom_byte:
                    self._bom_buffer.append(b)
                    idx += 1
                    self._byte_cursor += 1
                    if len(self._bom_buffer) == 3:
                        self._bom_checked = True
                        self._bom_stripped = True
                        bom_stripped_here = True
                        self._bom_buffer.clear()
                        break
                else:
                    self._bom_checked = True
                    buffered = bytes(self._bom_buffer)
                    self._bom_buffer.clear()
                    # Replay buffered prefix bytes with their original byte offsets.
                    replay_start = self._byte_cursor - len(buffered)
                    self._byte_cursor = replay_start
                    for rb in buffered:
                        self._consume_byte(rb, spans, faults)
                    break

            if not self._bom_checked and eof and self._bom_buffer:
                self._bom_checked = True
                buffered = bytes(self._bom_buffer)
                self._bom_buffer.clear()
                replay_start = self._byte_cursor - len(buffered)
                self._byte_cursor = replay_start
                for rb in buffered:
                    self._consume_byte(rb, spans, faults)

        # Fast-path loop when BOM check is complete
        while idx < n:
            b = data[idx]
            if self._expected_len == 0 and b < 0x80:
                byte_pos = self._byte_cursor
                self._byte_cursor = byte_pos + 1
                cp_pos = self._cp_cursor
                self._cp_cursor = cp_pos + 1
                spans.append(CodepointSpan(chr(b), byte_pos, byte_pos + 1, cp_pos))
                idx += 1
                continue
            self._consume_byte(b, spans, faults)
            idx += 1

        if eof and self._pending:
            bad = bytes(self._pending)
            start = self._pending_start_byte
            end = start + len(bad)
            self._pending.clear()
            self._expected_len = 0
            self._record_fault(
                DecodeErrorCode.UTF8_TRUNCATED_EOF,
                start,
                end,
                bad,
                f"truncated UTF-8 sequence at EOF ({len(bad)} byte(s))",
                spans,
                faults,
            )

        return JoinedChunk(
            spans=tuple(spans),
            faults=tuple(faults),
            bom_stripped=bom_stripped_here,
            pending_bytes=len(self._pending) + len(self._bom_buffer),
            total_bytes_consumed=self._byte_cursor,
            total_codepoints_emitted=self._cp_cursor,
        )

    def _consume_byte(self, b: int, spans: List[CodepointSpan], faults: List[DecodeFault]) -> None:
        byte_pos = self._byte_cursor
        self._byte_cursor += 1

        if self._expected_len == 0:
            self._start_sequence(b, byte_pos, spans, faults)
            return

        # Continuation byte check (0x80..0xBF)
        if not (0x80 <= b <= 0xBF):
            bad = bytes(self._pending)
            start = self._pending_start_byte
            self._pending.clear()
            self._expected_len = 0
            self._record_fault(
                DecodeErrorCode.UTF8_INVALID_SEQUENCE,
                start,
                start + len(bad),
                bad,
                "interrupted UTF-8 multi-byte sequence before completion",
                spans,
                faults,
            )
            self._start_sequence(b, byte_pos, spans, faults)
            return

        # Validate second-byte RFC 3629 bounds eagerly to catch overlongs/surrogates immediately.
        if len(self._pending) == 1:
            lead = self._pending[0]
            if lead == 0xE0 and b < 0xA0:
                self._fail_pending_and_byte(
                    DecodeErrorCode.UTF8_OVERLONG_ENCODING,
                    b,
                    "overlong 3-byte UTF-8 sequence (0xE0 lead)",
                    spans,
                    faults,
                )
                return
            if lead == 0xED and b >= 0xA0:
                self._fail_pending_and_byte(
                    DecodeErrorCode.UTF8_SURROGATE_CODEPOINT,
                    b,
                    "UTF-8 encoded UTF-16 surrogate codepoint is invalid",
                    spans,
                    faults,
                )
                return
            if lead == 0xF0 and b < 0x90:
                self._fail_pending_and_byte(
                    DecodeErrorCode.UTF8_OVERLONG_ENCODING,
                    b,
                    "overlong 4-byte UTF-8 sequence (0xF0 lead)",
                    spans,
                    faults,
                )
                return
            if lead == 0xF4 and b > 0x8F:
                self._fail_pending_and_byte(
                    DecodeErrorCode.UTF8_INVALID_SEQUENCE,
                    b,
                    "4-byte UTF-8 sequence exceeds U+10FFFF",
                    spans,
                    faults,
                )
                return

        self._pending.append(b)
        if len(self._pending) == self._expected_len:
            raw_seq = bytes(self._pending)
            start = self._pending_start_byte
            end = start + len(raw_seq)
            self._pending.clear()
            self._expected_len = 0
            char = raw_seq.decode("utf-8")
            cp_pos = self._cp_cursor
            self._cp_cursor += 1
            spans.append(CodepointSpan(char, start, end, cp_pos))

    def _start_sequence(
        self,
        b: int,
        byte_pos: int,
        spans: List[CodepointSpan],
        faults: List[DecodeFault],
    ) -> None:
        if b < 0x80:
            cp_pos = self._cp_cursor
            self._cp_cursor += 1
            spans.append(CodepointSpan(chr(b), byte_pos, byte_pos + 1, cp_pos))
            return
        if 0xC2 <= b <= 0xDF:
            self._pending.append(b)
            self._pending_start_byte = byte_pos
            self._expected_len = 2
            return
        if 0xE0 <= b <= 0xEF:
            self._pending.append(b)
            self._pending_start_byte = byte_pos
            self._expected_len = 3
            return
        if 0xF0 <= b <= 0xF4:
            self._pending.append(b)
            self._pending_start_byte = byte_pos
            self._expected_len = 4
            return

        code = (
            DecodeErrorCode.UTF8_OVERLONG_ENCODING
            if b in (0xC0, 0xC1)
            else DecodeErrorCode.UTF8_INVALID_SEQUENCE
        )
        self._record_fault(
            code,
            byte_pos,
            byte_pos + 1,
            bytes([b]),
            f"invalid UTF-8 starter byte 0x{b:02x}",
            spans,
            faults,
        )

    def _fail_pending_and_byte(
        self,
        code: DecodeErrorCode,
        b: int,
        message: str,
        spans: List[CodepointSpan],
        faults: List[DecodeFault],
    ) -> None:
        self._pending.append(b)
        bad = bytes(self._pending)
        start = self._pending_start_byte
        self._pending.clear()
        self._expected_len = 0
        self._record_fault(code, start, start + len(bad), bad, message, spans, faults)

    def _record_fault(
        self,
        code: DecodeErrorCode,
        byte_start: int,
        byte_end: int,
        raw: bytes,
        message: str,
        spans: List[CodepointSpan],
        faults: List[DecodeFault],
    ) -> None:
        self._fault_count += 1
        faults.append(
            DecodeFault(
                code=code,
                byte_start=byte_start,
                byte_end=byte_end,
                cp_offset=self._cp_cursor,
                raw_hex=raw.hex(),
                message=message,
            )
        )
        if self.config.emit_replacement_on_error:
            cp_pos = self._cp_cursor
            self._cp_cursor += 1
            spans.append(CodepointSpan(self.config.replacement_char, byte_start, byte_end, cp_pos))
