"""Unit tests for codepoint_joiner incremental UTF-8/BOM decoding and offset tracking."""

from __future__ import annotations

import unittest

from customs_decl_stream.codepoint_joiner import (
    CodepointJoiner,
    DecodeErrorCode,
    JoinerConfig,
)


class TestCodepointJoiner(unittest.TestCase):
    def test_split_bom_stripped_with_exact_byte_and_codepoint_offsets(self) -> None:
        payload = b"\xef\xbb\xbf" + "清关A".encode("utf-8")
        joiner = CodepointJoiner(JoinerConfig(strip_bom=True))

        spans = []
        bom_hits = 0
        for idx in range(len(payload)):
            res = joiner.feed(payload[idx : idx + 1], eof=(idx == len(payload) - 1))
            self.assertEqual(len(res.faults), 0)
            if res.bom_stripped:
                bom_hits += 1
            spans.extend(res.spans)

        self.assertEqual(bom_hits, 1)
        self.assertEqual("".join(s.char for s in spans), "清关A")
        # '清' occupies bytes [3, 6), codepoint 0
        self.assertEqual((spans[0].byte_start, spans[0].byte_end, spans[0].cp_offset), (3, 6, 0))
        # '关' occupies bytes [6, 9), codepoint 1
        self.assertEqual((spans[1].byte_start, spans[1].byte_end, spans[1].cp_offset), (6, 9, 1))
        # 'A' occupies bytes [9, 10), codepoint 2
        self.assertEqual((spans[2].byte_start, spans[2].byte_end, spans[2].cp_offset), (9, 10, 2))

    def test_four_byte_emoji_and_multilingual_one_byte_equivalence(self) -> None:
        text = "HS8504-München-稳压器-📦-OK"
        raw = text.encode("utf-8")

        whole_j = CodepointJoiner(JoinerConfig(strip_bom=True))
        whole_res = whole_j.feed(raw, eof=True)

        byte_j = CodepointJoiner(JoinerConfig(strip_bom=True))
        one_byte_spans = []
        for i in range(len(raw)):
            chunk_res = byte_j.feed(raw[i : i + 1], eof=(i == len(raw) - 1))
            self.assertEqual(len(chunk_res.faults), 0)
            one_byte_spans.extend(chunk_res.spans)

        self.assertEqual(tuple(one_byte_spans), whole_res.spans)
        # Verify slicing raw bytes by each span reproduces the exact character
        for sp in one_byte_spans:
            self.assertEqual(raw[sp.byte_start : sp.byte_end].decode("utf-8"), sp.char)

    def test_false_bom_prefix_replays_original_offsets(self) -> None:
        # 0xEF 0xBB 0x80 is valid UTF-8 for U+FEC0 (not BOM 0xEF 0xBB 0xBF)
        raw = b"\xef\xbb\x80Z"
        joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
        spans = []
        for i in range(len(raw)):
            out = joiner.feed(raw[i : i + 1], eof=(i == len(raw) - 1))
            self.assertFalse(out.bom_stripped)
            self.assertEqual(len(out.faults), 0)
            spans.extend(out.spans)

        self.assertEqual(len(spans), 2)
        self.assertEqual(spans[0].char, "\ufec0")
        self.assertEqual((spans[0].byte_start, spans[0].byte_end, spans[0].cp_offset), (0, 3, 0))
        self.assertEqual((spans[1].char, spans[1].byte_start, spans[1].byte_end, spans[1].cp_offset), ("Z", 3, 4, 1))

    def test_overlong_and_surrogate_utf8_rejected_with_recovery(self) -> None:
        # Overlong NUL (0xC0 0x80), surrogate U+D800 (0xED 0xA0 0x80), then valid "OK"
        raw = b"\xc0\x80\xed\xa0\x80OK"
        joiner = CodepointJoiner(JoinerConfig(strip_bom=False))
        out = joiner.feed(raw, eof=True)

        codes = [f.code for f in out.faults]
        self.assertIn(DecodeErrorCode.UTF8_OVERLONG_ENCODING, codes)
        self.assertIn(DecodeErrorCode.UTF8_SURROGATE_CODEPOINT, codes)
        self.assertEqual(out.text, "OK")
        self.assertEqual(out.spans[0].byte_start, 5)
        self.assertEqual(out.spans[1].byte_start, 6)

    def test_truncated_multibyte_at_eof_records_fault(self) -> None:
        # First 2 bytes of 3-byte '清' (0xE6 0xB8 0x85)
        raw = b"A\xe6\xb8"
        joiner = CodepointJoiner(JoinerConfig(strip_bom=False))
        r1 = joiner.feed(raw[:2], eof=False)
        self.assertEqual(r1.text, "A")
        self.assertEqual(r1.pending_bytes, 1)

        r2 = joiner.feed(raw[2:], eof=True)
        self.assertEqual(len(r2.faults), 1)
        self.assertEqual(r2.faults[0].code, DecodeErrorCode.UTF8_TRUNCATED_EOF)
        self.assertEqual((r2.faults[0].byte_start, r2.faults[0].byte_end), (1, 3))

    def test_interrupted_sequence_preserves_following_ascii_char(self) -> None:
        # Start of 3-byte char (0xE6 0xB8) abruptly followed by '{'
        raw = b"\xe6\xb8{\"ok\":1}"
        joiner = CodepointJoiner(JoinerConfig(strip_bom=False, emit_replacement_on_error=True))
        out = joiner.feed(raw, eof=True)

        self.assertEqual(len(out.faults), 1)
        self.assertEqual(out.faults[0].code, DecodeErrorCode.UTF8_INVALID_SEQUENCE)
        self.assertEqual(out.text, "\ufffd{\"ok\":1}")
        self.assertEqual(out.spans[1].char, "{")
        self.assertEqual(out.spans[1].byte_start, 2)


if __name__ == "__main__":
    unittest.main()
