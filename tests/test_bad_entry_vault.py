"""Unit tests for bad_entry_vault quarantine store and frame resynchronizer."""

from __future__ import annotations

import unittest

from customs_decl_stream.bad_entry_vault import (
    BadEntryVault,
    FrameResynchronizer,
    QuarantineReason,
    VaultConfig,
)


class TestBadEntryVault(unittest.TestCase):
    def test_quarantine_records_bounded_entries_with_eviction(self) -> None:
        vault = BadEntryVault(VaultConfig(max_quarantine_entries=3, excerpt_max_bytes=32))
        for i in range(5):
            vault.quarantine(
                session_id="S1",
                frame_index=i,
                reason=QuarantineReason.JSON_SYNTAX_ERROR,
                byte_start=i * 10,
                byte_end=i * 10 + 8,
                cp_start=i * 10,
                cp_end=i * 10 + 8,
                detail=f"syntax fault {i}",
                excerpt=f"bad-line-{i}",
            )
        summary = vault.summary()
        self.assertEqual(summary.total_recorded, 5)
        self.assertEqual(summary.retained_entries, 3)
        self.assertEqual(summary.evicted_entries, 2)
        self.assertEqual(summary.counts_by_reason[QuarantineReason.JSON_SYNTAX_ERROR.value], 5)

    def test_resynchronizer_skips_corrupt_tail_until_newline(self) -> None:
        resync = FrameResynchronizer()
        resync.enter_discard(
            QuarantineReason.JSON_ESCAPE_ERROR,
            "broken \\u escape",
            byte_start=12,
            cp_start=10,
            decl_id="D-BAD",
            seed_excerpt="\\u12Z",
        )
        self.assertTrue(resync.is_discarding)

        tail = 'Z"}]}\n'
        outcome = None
        for idx, ch in enumerate(tail):
            outcome = resync.consume_until_newline(ch, 17 + idx, 18 + idx, 15 + idx)
            if idx < len(tail) - 1:
                self.assertIsNone(outcome)

        self.assertIsNotNone(outcome)
        self.assertTrue(outcome.synced)
        self.assertEqual(outcome.delimiter_found, "\\n")
        self.assertEqual(outcome.skipped_bytes, len(tail))
        self.assertFalse(resync.is_discarding)
        self.assertEqual(resync.current_metadata()["decl_id"], "D-BAD")

    def test_resynchronizer_flush_eof_marks_unsynced(self) -> None:
        resync = FrameResynchronizer()
        resync.enter_discard(QuarantineReason.DECL_TRUNCATED_FRAME, "truncated", byte_start=4, cp_start=4)
        resync.consume_until_newline("a", 4, 5, 4)
        resync.consume_until_newline("b", 5, 6, 5)

        eof_out = resync.flush_eof(final_byte_offset=6, final_cp_offset=6)
        self.assertIsNotNone(eof_out)
        self.assertFalse(eof_out.synced)
        self.assertEqual(eof_out.delimiter_found, "EOF")
        self.assertEqual(eof_out.skipped_bytes, 2)
        self.assertFalse(resync.is_discarding)

    def test_excerpt_sanitization_truncates_utf8_safely(self) -> None:
        vault = BadEntryVault(VaultConfig(max_quarantine_entries=16, excerpt_max_bytes=20))
        entry = vault.quarantine(
            session_id="S2",
            frame_index=0,
            reason=QuarantineReason.UTF8_CORRUPT,
            byte_start=0,
            byte_end=30,
            cp_start=0,
            cp_end=10,
            detail="corrupt bytes",
            excerpt="跨境报关单异常文本\n含换行符",
        )
        self.assertNotIn("\n", entry.excerpt)
        self.assertTrue(entry.excerpt.endswith("..."))
        self.assertLessEqual(len(entry.excerpt.encode("utf-8")), 23)

    def test_session_filtering_and_reason_filtering(self) -> None:
        vault = BadEntryVault()
        vault.quarantine(
            session_id="SA",
            frame_index=0,
            reason=QuarantineReason.STALE_TARIFF_VERSION,
            byte_start=0,
            byte_end=10,
            cp_start=0,
            cp_end=10,
            detail="stale v1",
        )
        vault.quarantine(
            session_id="SB",
            frame_index=0,
            reason=QuarantineReason.DECL_DUPLICATE_LINE,
            byte_start=0,
            byte_end=10,
            cp_start=0,
            cp_end=10,
            detail="dup line 1",
        )
        self.assertEqual(len(vault.entries_for_session("SA")), 1)
        self.assertEqual(len(vault.all_entries(reason=QuarantineReason.STALE_TARIFF_VERSION)), 1)
        self.assertEqual(vault.summary("SB").total_recorded, 1)

    def test_find_next_frame_offset_and_duplicate_line_detection(self) -> None:
        buf = b'{"bad":1}\n{"good":2}\n'
        next_pos = BadEntryVault.find_next_frame_offset(buf, 0)
        self.assertEqual(buf[next_pos:], b'{"good":2}\n')
        self.assertEqual(BadEntryVault.find_next_frame_offset(b"no-newline", 0), 10)
        self.assertEqual(BadEntryVault.detect_duplicate_line_numbers([1, 2, 1, 3, 2, 1]), [1, 2])


if __name__ == "__main__":
    unittest.main()
