"""Unit tests for hs_tokenizer incremental JSON/JSONL streaming lexer."""

from __future__ import annotations

import unittest

from customs_decl_stream.codepoint_joiner import CodepointJoiner, JoinerConfig
from customs_decl_stream.hs_tokenizer import (
    HsJsonTokenizer,
    TokenKind,
    TokenizerConfig,
    TokenizerErrorCode,
)


def _tokenize_in_slices(raw: bytes, step: int) -> tuple[list, list]:
    joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
    tok = HsJsonTokenizer(TokenizerConfig())
    tokens = []
    faults = []
    for i in range(0, len(raw), step):
        part = raw[i : i + step]
        eof = (i + step) >= len(raw)
        joined = joiner.feed(part, eof=eof)
        batch = tok.feed_chunk(joined, eof=eof)
        tokens.extend(batch.tokens)
        faults.extend(batch.faults)
    return tokens, faults


class TestHsTokenizer(unittest.TestCase):
    def test_split_unicode_escape_and_surrogate_pair_one_byte(self) -> None:
        raw = '{"hs":"8504","desc":"\\u7a33\\u538b\\u5668 \\ud83d\\udce6"}\n'.encode("utf-8")
        tokens_whole, faults_whole = _tokenize_in_slices(raw, len(raw))
        tokens_1b, faults_1b = _tokenize_in_slices(raw, 1)

        self.assertEqual(faults_whole, [])
        self.assertEqual(faults_1b, [])
        self.assertEqual(tokens_1b, tokens_whole)

        str_vals = [t.value for t in tokens_1b if t.kind == TokenKind.STRING]
        self.assertEqual(str_vals, ["hs", "8504", "desc", "稳压器 📦"])

        hs_tok = [t for t in tokens_1b if t.kind == TokenKind.STRING and t.value == "8504"][0]
        self.assertEqual(raw[hs_tok.byte_start : hs_tok.byte_end], b'"8504"')
        self.assertEqual(raw[hs_tok.content_byte_start : hs_tok.content_byte_end], b"8504")

    def test_split_numbers_exponents_and_keywords(self) -> None:
        raw = b'{"qty":120,"rate":-3.5e+2,"ok":true,"flag":false,"note":null}\n'
        tokens_1b, faults_1b = _tokenize_in_slices(raw, 1)
        self.assertEqual(faults_1b, [])

        kinds_vals = [(t.kind, t.value) for t in tokens_1b if t.kind in (
            TokenKind.NUMBER, TokenKind.TRUE, TokenKind.FALSE, TokenKind.NULL, TokenKind.NEWLINE
        )]
        self.assertEqual(
            kinds_vals,
            [
                (TokenKind.NUMBER, 120),
                (TokenKind.NUMBER, -350.0),
                (TokenKind.TRUE, True),
                (TokenKind.FALSE, False),
                (TokenKind.NULL, None),
                (TokenKind.NEWLINE, "\n"),
            ],
        )

    def test_invalid_unicode_escape_and_lone_surrogate_detected(self) -> None:
        raw_bad_hex = b'{"x":"\\u12GZ"}\n'
        _, faults_hex = _tokenize_in_slices(raw_bad_hex, 2)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_INVALID_ESCAPE for f in faults_hex))

        raw_lone_hi = b'{"x":"\\ud83dabc"}\n'
        _, faults_hi = _tokenize_in_slices(raw_lone_hi, 3)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_LONE_SURROGATE for f in faults_hi))

        raw_lone_lo = b'{"x":"\\udce6"}\n'
        _, faults_lo = _tokenize_in_slices(raw_lone_lo, 2)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_LONE_SURROGATE for f in faults_lo))

    def test_unterminated_string_at_newline_and_eof(self) -> None:
        raw_nl = b'{"a":"unterminated\n{"b":1}\n'
        tokens, faults = _tokenize_in_slices(raw_nl, 4)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_UNTERMINATED_STRING for f in faults))
        self.assertTrue(any(t.kind == TokenKind.NEWLINE for t in tokens))

        raw_eof = b'{"a":"truncated_at_eof'
        _, faults_eof = _tokenize_in_slices(raw_eof, 5)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_UNTERMINATED_STRING for f in faults_eof))

    def test_malformed_numbers_and_string_length_limit(self) -> None:
        raw_bad_num = b'{"n":0123}\n'
        _, faults_num = _tokenize_in_slices(raw_bad_num, 3)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_INVALID_NUMBER for f in faults_num))

        joiner = CodepointJoiner(JoinerConfig(strip_bom=False))
        tok = HsJsonTokenizer(TokenizerConfig(max_string_bytes=16))
        raw_long = b'{"s":"0123456789abcdefghijklmnopqrstuvwxyz"}\n'
        batch = tok.feed_chunk(joiner.feed(raw_long, eof=True), eof=True)
        self.assertTrue(any(f.code == TokenizerErrorCode.JSON_STRING_TOO_LONG for f in batch.faults))

    def test_escaped_quotes_and_backslashes_preserve_exact_spans(self) -> None:
        raw = b'\xef\xbb\xbf{"origin":"JP","note":"A\\"B\\\\C"}\n'
        tokens, faults = _tokenize_in_slices(raw, 1)
        self.assertEqual(faults, [])
        origin_tok = [t for t in tokens if t.kind == TokenKind.STRING and t.value == "JP"][0]
        self.assertEqual(raw[origin_tok.byte_start : origin_tok.byte_end], b'"JP"')
        # BOM took 3 raw bytes, so byte_start is 3 bytes ahead of cp_start
        self.assertEqual(origin_tok.byte_start - origin_tok.cp_start, 3)
        note_tok = [t for t in tokens if t.kind == TokenKind.STRING and t.value == 'A"B\\C'][0]
        self.assertEqual(raw[note_tok.content_byte_start : note_tok.content_byte_end], b'A\\"B\\\\C')


if __name__ == "__main__":
    unittest.main()
