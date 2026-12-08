"""Unit tests for decl_automaton protocol state machine and span alignment."""

from __future__ import annotations

from decimal import Decimal
import unittest

from customs_decl_stream.codepoint_joiner import CodepointJoiner, JoinerConfig
from customs_decl_stream.decl_automaton import (
    AutomatonConfig,
    AutomatonErrorCode,
    DeclarationAutomaton,
)
from customs_decl_stream.hs_tokenizer import HsJsonTokenizer, TokenizerConfig


def _run_pipeline(raw: bytes, step: int, config: AutomatonConfig | None = None):
    joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
    tokenizer = HsJsonTokenizer(TokenizerConfig())
    automaton = DeclarationAutomaton(config or AutomatonConfig(max_nesting_depth=8, reject_duplicate_keys=True))
    items, decls, faults = [], [], []
    for i in range(0, len(raw), step):
        part = raw[i : i + step]
        eof = (i + step) >= len(raw)
        j = joiner.feed(part, eof=eof)
        tb = tokenizer.feed_chunk(j, eof=eof)
        out = automaton.feed_tokens(tb.tokens, eof=eof)
        items.extend(out.emitted_items)
        decls.extend(out.completed_declarations)
        faults.extend(out.faults)
    return items, decls, faults


class TestDeclAutomaton(unittest.TestCase):
    def test_incremental_item_emission_before_envelope_closes(self) -> None:
        # Feed only the first item without closing the items array or declaration
        partial = (
            '{"decl_id":"DECL-EARLY","port":"CNSHA","currency":"USD","tariff_version":"V1","items":['
            '{"line_no":1,"hs_code":"93019000","origin":"US","description":"item1","qty":2,"unit_value":"500.00","dual_use":true},'
        ).encode("utf-8")

        joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
        tokenizer = HsJsonTokenizer(TokenizerConfig())
        automaton = DeclarationAutomaton(AutomatonConfig(max_nesting_depth=8))

        j = joiner.feed(partial, eof=False)
        tb = tokenizer.feed_chunk(j, eof=False)
        out = automaton.feed_tokens(tb.tokens, eof=False)

        self.assertEqual(len(out.emitted_items), 1)
        self.assertEqual(len(out.completed_declarations), 0)
        self.assertTrue(automaton.in_partial_frame)
        self.assertEqual(out.emitted_items[0].hs_code, "93019000")
        self.assertEqual(out.emitted_items[0].line_total, Decimal("1000.00"))

    def test_hs_and_origin_byte_and_codepoint_spans_exact_alignment(self) -> None:
        raw = (
            b"\xef\xbb\xbf"
            + (
                '{"decl_id":"D-SPAN","port":"CNSHA","consignee":"东海电子","items":['
                '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"稳压器","qty":10,"unit_value":"12.35"}]}\n'
            ).encode("utf-8")
        )
        items, decls, faults = _run_pipeline(raw, step=1)
        self.assertEqual(faults, [])
        self.assertEqual(len(items), 1)
        self.assertEqual(len(decls), 1)

        item = items[0]
        self.assertEqual(raw[item.hs_span.byte_start : item.hs_span.byte_end], b'"85044019"')
        self.assertEqual(raw[item.hs_span.content_byte_start : item.hs_span.content_byte_end], b"85044019")
        self.assertEqual(raw[item.origin_span.byte_start : item.origin_span.byte_end], b'"JP"')
        self.assertEqual(raw[item.origin_span.content_byte_start : item.origin_span.content_byte_end], b"JP")

        decoded_no_bom = raw[3:].decode("utf-8")
        self.assertEqual(decoded_no_bom[item.hs_span.content_cp_start : item.hs_span.content_cp_end], "85044019")
        self.assertEqual(decoded_no_bom[item.origin_span.content_cp_start : item.origin_span.content_cp_end], "JP")

    def test_nesting_depth_cap_triggers_fault_and_recovers_next_line(self) -> None:
        raw = (
            b'{"decl_id":"DEEP","meta":[[[[[[[[1]]]]]]]]}\n'
            b'{"decl_id":"OK-NEXT","items":[{"line_no":1,"hs_code":"85044019","origin":"DE","qty":2,"unit_value":"10.00"}]}\n'
        )
        items, decls, faults = _run_pipeline(raw, step=5, config=AutomatonConfig(max_nesting_depth=5))
        self.assertTrue(any(f.code == AutomatonErrorCode.DECL_DEPTH_EXCEEDED for f in faults))
        self.assertEqual(len(decls), 1)
        self.assertEqual(decls[0].decl_id, "OK-NEXT")
        self.assertEqual(len(items), 1)

    def test_duplicate_object_key_rejected(self) -> None:
        raw = b'{"decl_id":"DUP-KEY","decl_id":"SECOND","items":[]}\n'
        _, decls, faults = _run_pipeline(raw, step=3, config=AutomatonConfig(reject_duplicate_keys=True))
        self.assertEqual(len(decls), 0)
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0].code, AutomatonErrorCode.DECL_DUPLICATE_KEY)

    def test_truncated_frame_at_newline_and_eof_reported(self) -> None:
        raw = (
            b'{"decl_id":"TRUNC-1","items":[{"line_no":1,"hs_code":"85044019"\n'
            b'{"decl_id":"VALID-2","items":[{"line_no":1,"hs_code":"85044019","origin":"KR","qty":1,"unit_value":"25.00"}]}\n'
            b'{"decl_id":"TRUNC-EOF","items":[{"line_no":1'
        )
        _, decls, faults = _run_pipeline(raw, step=7)
        trunc_faults = [f for f in faults if f.code == AutomatonErrorCode.DECL_TRUNCATED_FRAME]
        self.assertEqual(len(trunc_faults), 2)
        self.assertEqual(len(decls), 1)
        self.assertEqual(decls[0].decl_id, "VALID-2")

    def test_trailing_tokens_and_invalid_item_fields_flagged(self) -> None:
        raw = (
            b'{"decl_id":"TRAIL","items":[]} {"extra":1}\n'
            b'{"decl_id":"BAD-ITEM","items":[{"line_no":1,"hs_code":"85044019","origin":"JP","qty":-5,"unit_value":"10.00"}]}\n'
        )
        _, decls, faults = _run_pipeline(raw, step=6)
        codes = [f.code for f in faults]
        self.assertIn(AutomatonErrorCode.DECL_TRAILING_TOKENS, codes)
        self.assertIn(AutomatonErrorCode.DECL_INVALID_ITEM, codes)
        self.assertEqual(len(decls), 2)


if __name__ == "__main__":
    unittest.main()
