"""Unit tests for customs_journal SQLite WAL persistence, CAS locks, and idempotent commits."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import tempfile
import unittest

from customs_decl_stream.customs_journal import (
    CommittedDeclaration,
    CustomsJournalService,
    JournalErrorCode,
    OptimisticLockError,
    PersistedReceipt,
    SessionStatus,
)


class TestCustomsJournal(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test_journal_")
        self.db_path = Path(self._tmp.name) / "journal.sqlite3"
        self.journal = CustomsJournalService(self.db_path)

    def tearDown(self) -> None:
        self.journal.close()
        self._tmp.cleanup()

    def test_sqlite_wal_mode_enabled_and_initial_ruleset_persisted(self) -> None:
        self.assertEqual(self.journal.journal_mode(), "wal")
        rs = self.journal.ensure_initial_ruleset(
            version="TARIFF-V1",
            embargo_hs_prefixes=["9301", "2844"],
            sanctioned_origins=["kp", "IR"],
            dual_use_hs_prefixes=["854231"],
            dual_use_value_threshold_usd="25000.00",
        )
        self.assertEqual(rs.revision, 1)
        self.assertEqual(rs.sanctioned_origins, ("IR", "KP"))
        fetched = self.journal.get_active_ruleset()
        self.assertEqual(fetched.version, "TARIFF-V1")

    def test_tariff_version_optimistic_lock_prevents_stale_overwrite(self) -> None:
        r1 = self.journal.publish_tariff_version(
            version="TARIFF-V1",
            expected_revision=0,
            embargo_hs_prefixes=["9301"],
            sanctioned_origins=["KP"],
            dual_use_hs_prefixes=[],
            dual_use_value_threshold_usd="20000.00",
        )
        self.assertEqual(r1.revision, 1)

        with self.assertRaises(OptimisticLockError) as ctx:
            self.journal.publish_tariff_version(
                version="TARIFF-V2-STALE",
                expected_revision=0,
                embargo_hs_prefixes=["9301"],
                sanctioned_origins=["KP"],
                dual_use_hs_prefixes=[],
                dual_use_value_threshold_usd="20000.00",
            )
        self.assertEqual(ctx.exception.code, JournalErrorCode.OPTIMISTIC_LOCK_CONFLICT)
        self.assertEqual(ctx.exception.actual_revision, 1)

        r2 = self.journal.publish_tariff_version(
            version="TARIFF-V2",
            expected_revision=1,
            embargo_hs_prefixes=["9301", "8710"],
            sanctioned_origins=["KP", "SY"],
            dual_use_hs_prefixes=["854231"],
            dual_use_value_threshold_usd="15000.00",
        )
        self.assertEqual(r2.revision, 2)
        self.assertEqual(self.journal.get_active_ruleset().version, "TARIFF-V2")
        self.assertFalse(self.journal.get_ruleset("TARIFF-V1").is_active)

    def test_session_checkpoint_optimistic_concurrency_and_reopen_durability(self) -> None:
        cp1 = self.journal.open_session(
            session_id="S-PERSIST",
            port_code="CNSHA",
            tariff_version="TARIFF-V1",
        )
        self.assertEqual(cp1.revision, 1)

        cp2 = self.journal.update_checkpoint(
            session_id="S-PERSIST",
            expected_revision=1,
            committed_bytes=512,
            committed_codepoints=480,
            last_frame_index=3,
            status=SessionStatus.OPEN,
        )
        self.assertEqual(cp2.revision, 2)
        self.assertEqual(cp2.committed_bytes, 512)

        with self.assertRaises(OptimisticLockError):
            self.journal.update_checkpoint(
                session_id="S-PERSIST",
                expected_revision=1,
                committed_bytes=600,
                committed_codepoints=550,
                last_frame_index=4,
            )

        # Reopen fresh connection against same WAL file to prove durability
        self.journal.close()
        self.journal = CustomsJournalService(self.db_path)
        reloaded = self.journal.get_session("S-PERSIST")
        self.assertIsNotNone(reloaded)
        self.assertEqual(reloaded.committed_bytes, 512)
        self.assertEqual(reloaded.committed_codepoints, 480)
        self.assertEqual(reloaded.revision, 2)

    def test_idempotent_declaration_commit_suppresses_replay_duplicates(self) -> None:
        decl = CommittedDeclaration(
            session_id="S-IDEM",
            decl_id="DECL-9001",
            port_code="CNSHA",
            tariff_version="TARIFF-V1",
            frame_index=0,
            item_count=2,
            total_value_usd=Decimal("1250.50"),
            verdict="allow",
            byte_start=0,
            byte_end=210,
            payload_digest="abc123digest",
        )
        first = self.journal.commit_declaration(decl)
        second = self.journal.commit_declaration(decl)

        self.assertTrue(first.inserted)
        self.assertFalse(first.idempotent_replay)
        self.assertFalse(second.inserted)
        self.assertTrue(second.idempotent_replay)
        self.assertEqual(len(self.journal.list_declarations("S-IDEM")), 1)

    def test_embargo_receipt_and_quarantine_log_persistence(self) -> None:
        receipt = PersistedReceipt(
            receipt_id="EMB-001",
            session_id="S-REC",
            decl_id="DECL-X",
            line_no=2,
            hs_code="93019000",
            origin="US",
            reason="EMBARGO_HS_PREFIX",
            tariff_version="TARIFF-V1",
            hs_byte_start=40,
            hs_byte_end=50,
            origin_byte_start=60,
            origin_byte_end=64,
        )
        self.assertTrue(self.journal.record_receipt(receipt))
        self.assertFalse(self.journal.record_receipt(receipt))

        self.journal.record_quarantine_log(
            entry_id="Q-001",
            session_id="S-REC",
            frame_index=1,
            reason="STALE_TARIFF_VERSION",
            byte_start=100,
            byte_end=180,
            decl_id="DECL-OLD",
            tariff_version="TARIFF-V0",
            detail="stale version",
        )
        self.assertEqual(len(self.journal.list_receipts("S-REC")), 1)
        self.assertEqual(len(self.journal.list_quarantine_logs("S-REC")), 1)

    def test_duplicate_session_id_and_open_session_counter(self) -> None:
        self.journal.open_session(session_id="S-CNT-1", port_code="CNSHA", tariff_version="V1")
        self.journal.open_session(session_id="S-CNT-2", port_code="CNSZX", tariff_version="V1")
        self.assertEqual(self.journal.count_open_sessions(), 2)

        with self.assertRaises(OptimisticLockError) as ctx:
            self.journal.open_session(session_id="S-CNT-1", port_code="CNSHA", tariff_version="V1")
        self.assertEqual(ctx.exception.code, JournalErrorCode.SESSION_ALREADY_EXISTS)

        self.journal.update_checkpoint(
            session_id="S-CNT-1",
            expected_revision=1,
            committed_bytes=10,
            committed_codepoints=10,
            last_frame_index=1,
            status=SessionStatus.COMPLETED,
        )
        self.assertEqual(self.journal.count_open_sessions(), 1)


if __name__ == "__main__":
    unittest.main()
