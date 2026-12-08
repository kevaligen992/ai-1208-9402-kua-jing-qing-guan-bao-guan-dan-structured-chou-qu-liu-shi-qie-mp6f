"""SQLite WAL persistence engine for tariff versions, checkpoints, and commits."""

from __future__ import annotations

from decimal import Decimal
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Dict, List, Sequence

from .contracts import (
    CommitOutcome,
    CommittedDeclaration,
    JournalErrorCode,
    OptimisticLockError,
    PersistedReceipt,
    SessionCheckpoint,
    SessionStatus,
    TariffRuleSet,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tariff_versions (
    version TEXT PRIMARY KEY,
    revision INTEGER NOT NULL UNIQUE,
    embargo_hs_prefixes_json TEXT NOT NULL,
    sanctioned_origins_json TEXT NOT NULL,
    dual_use_hs_prefixes_json TEXT NOT NULL,
    dual_use_value_threshold_usd TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    is_active INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS port_sessions (
    session_id TEXT PRIMARY KEY,
    port_code TEXT NOT NULL,
    tariff_version TEXT NOT NULL,
    screening_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    committed_bytes INTEGER NOT NULL,
    committed_codepoints INTEGER NOT NULL,
    last_frame_index INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    strict_version_match INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS committed_declarations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    decl_id TEXT NOT NULL,
    port_code TEXT NOT NULL,
    tariff_version TEXT NOT NULL,
    frame_index INTEGER NOT NULL,
    item_count INTEGER NOT NULL,
    total_value_usd TEXT NOT NULL,
    verdict TEXT NOT NULL,
    byte_start INTEGER NOT NULL,
    byte_end INTEGER NOT NULL,
    payload_digest TEXT NOT NULL,
    committed_at_ms INTEGER NOT NULL,
    UNIQUE(session_id, decl_id, payload_digest)
);

CREATE TABLE IF NOT EXISTS embargo_receipts (
    receipt_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    decl_id TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    hs_code TEXT NOT NULL,
    origin TEXT NOT NULL,
    reason TEXT NOT NULL,
    tariff_version TEXT NOT NULL,
    hs_byte_start INTEGER NOT NULL,
    hs_byte_end INTEGER NOT NULL,
    origin_byte_start INTEGER NOT NULL,
    origin_byte_end INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine_log (
    entry_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    frame_index INTEGER NOT NULL,
    reason TEXT NOT NULL,
    byte_start INTEGER NOT NULL,
    byte_end INTEGER NOT NULL,
    decl_id TEXT,
    tariff_version TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
"""


class CustomsJournalService:
    """Durable SQLite WAL store with optimistic concurrency and idempotent commits."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row else ""

    def ensure_initial_ruleset(
        self,
        *,
        version: str,
        embargo_hs_prefixes: Sequence[str],
        sanctioned_origins: Sequence[str],
        dual_use_hs_prefixes: Sequence[str],
        dual_use_value_threshold_usd: Decimal | str,
    ) -> TariffRuleSet:
        with self._lock:
            active = self.get_active_ruleset()
            if active is not None:
                return active
            return self.publish_tariff_version(
                version=version,
                expected_revision=0,
                embargo_hs_prefixes=embargo_hs_prefixes,
                sanctioned_origins=sanctioned_origins,
                dual_use_hs_prefixes=dual_use_hs_prefixes,
                dual_use_value_threshold_usd=dual_use_value_threshold_usd,
            )

    def publish_tariff_version(
        self,
        *,
        version: str,
        expected_revision: int,
        embargo_hs_prefixes: Sequence[str],
        sanctioned_origins: Sequence[str],
        dual_use_hs_prefixes: Sequence[str],
        dual_use_value_threshold_usd: Decimal | str,
    ) -> TariffRuleSet:
        threshold = Decimal(str(dual_use_value_threshold_usd))
        now_ms = int(time.time() * 1000)
        norm_embargo = tuple(sorted({p.strip() for p in embargo_hs_prefixes if p.strip()}))
        norm_origins = tuple(sorted({o.strip().upper() for o in sanctioned_origins if o.strip()}))
        norm_dual = tuple(sorted({p.strip() for p in dual_use_hs_prefixes if p.strip()}))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT COALESCE(MAX(revision), 0) AS rev FROM tariff_versions"
                ).fetchone()
                current_rev = int(row["rev"]) if row else 0
                if current_rev != expected_revision:
                    raise OptimisticLockError(
                        JournalErrorCode.OPTIMISTIC_LOCK_CONFLICT,
                        expected_revision,
                        current_rev,
                        f"tariff version CAS conflict: expected revision {expected_revision}, actual {current_rev}",
                    )
                dup = self._conn.execute(
                    "SELECT 1 FROM tariff_versions WHERE version = ?", (version,)
                ).fetchone()
                if dup is not None:
                    raise OptimisticLockError(
                        JournalErrorCode.DUPLICATE_TARIFF_VERSION,
                        expected_revision,
                        current_rev,
                        f"tariff version '{version}' already exists",
                    )

                new_rev = current_rev + 1
                self._conn.execute("UPDATE tariff_versions SET is_active = 0 WHERE is_active = 1")
                self._conn.execute(
                    """
                    INSERT INTO tariff_versions (
                        version, revision, embargo_hs_prefixes_json, sanctioned_origins_json,
                        dual_use_hs_prefixes_json, dual_use_value_threshold_usd, created_at_ms, is_active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        version,
                        new_rev,
                        json.dumps(list(norm_embargo)),
                        json.dumps(list(norm_origins)),
                        json.dumps(list(norm_dual)),
                        str(threshold),
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return TariffRuleSet(
            version=version,
            revision=new_rev,
            embargo_hs_prefixes=norm_embargo,
            sanctioned_origins=norm_origins,
            dual_use_hs_prefixes=norm_dual,
            dual_use_value_threshold_usd=threshold,
            created_at_ms=now_ms,
            is_active=True,
        )

    def get_active_ruleset(self) -> TariffRuleSet | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tariff_versions WHERE is_active = 1 ORDER BY revision DESC LIMIT 1"
            ).fetchone()
            return self._row_to_ruleset(row) if row else None

    def get_ruleset(self, version: str) -> TariffRuleSet | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tariff_versions WHERE version = ?", (version,)
            ).fetchone()
            return self._row_to_ruleset(row) if row else None

    def open_session(
        self,
        *,
        session_id: str,
        port_code: str,
        tariff_version: str,
        screening_mode: str = "early_halt",
        strict_version_match: bool = True,
    ) -> SessionCheckpoint:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT 1 FROM port_sessions WHERE session_id = ?", (session_id,)
                ).fetchone()
                if existing is not None:
                    raise OptimisticLockError(
                        JournalErrorCode.SESSION_ALREADY_EXISTS,
                        0,
                        1,
                        f"session '{session_id}' already exists",
                    )
                self._conn.execute(
                    """
                    INSERT INTO port_sessions (
                        session_id, port_code, tariff_version, screening_mode, status,
                        committed_bytes, committed_codepoints, last_frame_index, revision,
                        strict_version_match, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, 0, 0, 0, 1, ?, ?)
                    """,
                    (
                        session_id,
                        port_code,
                        tariff_version,
                        screening_mode,
                        SessionStatus.OPEN.value,
                        1 if strict_version_match else 0,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return SessionCheckpoint(
            session_id=session_id,
            port_code=port_code,
            tariff_version=tariff_version,
            screening_mode=screening_mode,
            status=SessionStatus.OPEN,
            committed_bytes=0,
            committed_codepoints=0,
            last_frame_index=0,
            revision=1,
            strict_version_match=strict_version_match,
        )

    def get_session(self, session_id: str) -> SessionCheckpoint | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM port_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            return self._row_to_session(row) if row else None

    def update_checkpoint(
        self,
        *,
        session_id: str,
        expected_revision: int,
        committed_bytes: int,
        committed_codepoints: int,
        last_frame_index: int,
        status: SessionStatus | None = None,
    ) -> SessionCheckpoint:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM port_sessions WHERE session_id = ?", (session_id,)
                ).fetchone()
                if row is None:
                    raise KeyError(f"session '{session_id}' not found")
                actual_rev = int(row["revision"])
                if actual_rev != expected_revision:
                    raise OptimisticLockError(
                        JournalErrorCode.OPTIMISTIC_LOCK_CONFLICT,
                        expected_revision,
                        actual_rev,
                        f"session '{session_id}' revision conflict: expected {expected_revision}, actual {actual_rev}",
                    )
                next_status = status.value if status is not None else str(row["status"])
                next_rev = actual_rev + 1
                self._conn.execute(
                    """
                    UPDATE port_sessions
                    SET status = ?, committed_bytes = ?, committed_codepoints = ?,
                        last_frame_index = ?, revision = ?, updated_at_ms = ?
                    WHERE session_id = ? AND revision = ?
                    """,
                    (
                        next_status,
                        committed_bytes,
                        committed_codepoints,
                        last_frame_index,
                        next_rev,
                        now_ms,
                        session_id,
                        expected_revision,
                    ),
                )
                updated = self._conn.execute(
                    "SELECT * FROM port_sessions WHERE session_id = ?", (session_id,)
                ).fetchone()
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return self._row_to_session(updated)

    def commit_declaration(self, declaration: CommittedDeclaration) -> CommitOutcome:
        """Persist a declaration idempotently keyed by (session_id, decl_id, payload_digest)."""
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO committed_declarations (
                        session_id, decl_id, port_code, tariff_version, frame_index,
                        item_count, total_value_usd, verdict, byte_start, byte_end,
                        payload_digest, committed_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        declaration.session_id,
                        declaration.decl_id,
                        declaration.port_code,
                        declaration.tariff_version,
                        declaration.frame_index,
                        declaration.item_count,
                        str(declaration.total_value_usd),
                        declaration.verdict,
                        declaration.byte_start,
                        declaration.byte_end,
                        declaration.payload_digest,
                        now_ms,
                    ),
                )
                inserted = cursor.rowcount == 1
                row = self._conn.execute(
                    """
                    SELECT * FROM committed_declarations
                    WHERE session_id = ? AND decl_id = ? AND payload_digest = ?
                    """,
                    (declaration.session_id, declaration.decl_id, declaration.payload_digest),
                ).fetchone()
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        persisted = self._row_to_decl(row)
        return CommitOutcome(inserted=inserted, idempotent_replay=not inserted, declaration=persisted)

    def record_receipt(self, receipt: PersistedReceipt) -> bool:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO embargo_receipts (
                        receipt_id, session_id, decl_id, line_no, hs_code, origin,
                        reason, tariff_version, hs_byte_start, hs_byte_end,
                        origin_byte_start, origin_byte_end, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        receipt.receipt_id,
                        receipt.session_id,
                        receipt.decl_id,
                        receipt.line_no,
                        receipt.hs_code,
                        receipt.origin,
                        receipt.reason,
                        receipt.tariff_version,
                        receipt.hs_byte_start,
                        receipt.hs_byte_end,
                        receipt.origin_byte_start,
                        receipt.origin_byte_end,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
                return cursor.rowcount == 1
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def record_quarantine_log(
        self,
        *,
        entry_id: str,
        session_id: str,
        frame_index: int,
        reason: str,
        byte_start: int,
        byte_end: int,
        decl_id: str | None,
        tariff_version: str,
        detail: str,
    ) -> None:
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO quarantine_log (
                        entry_id, session_id, frame_index, reason, byte_start, byte_end,
                        decl_id, tariff_version, detail, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry_id,
                        session_id,
                        frame_index,
                        reason,
                        byte_start,
                        byte_end,
                        decl_id,
                        tariff_version,
                        detail,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def list_declarations(self, session_id: str) -> List[CommittedDeclaration]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM committed_declarations WHERE session_id = ? ORDER BY frame_index, id",
                (session_id,),
            ).fetchall()
            return [self._row_to_decl(r) for r in rows]

    def list_receipts(self, session_id: str) -> List[PersistedReceipt]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM embargo_receipts WHERE session_id = ? ORDER BY created_at_ms, receipt_id",
                (session_id,),
            ).fetchall()
            return [
                PersistedReceipt(
                    receipt_id=str(r["receipt_id"]),
                    session_id=str(r["session_id"]),
                    decl_id=str(r["decl_id"]),
                    line_no=int(r["line_no"]),
                    hs_code=str(r["hs_code"]),
                    origin=str(r["origin"]),
                    reason=str(r["reason"]),
                    tariff_version=str(r["tariff_version"]),
                    hs_byte_start=int(r["hs_byte_start"]),
                    hs_byte_end=int(r["hs_byte_end"]),
                    origin_byte_start=int(r["origin_byte_start"]),
                    origin_byte_end=int(r["origin_byte_end"]),
                )
                for r in rows
            ]

    def list_quarantine_logs(self, session_id: str) -> List[Dict[str, object]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM quarantine_log WHERE session_id = ? ORDER BY created_at_ms, entry_id",
                (session_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def count_open_sessions(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM port_sessions WHERE status = ?",
                (SessionStatus.OPEN.value,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    @staticmethod
    def _row_to_ruleset(row: sqlite3.Row) -> TariffRuleSet:
        return TariffRuleSet(
            version=str(row["version"]),
            revision=int(row["revision"]),
            embargo_hs_prefixes=tuple(json.loads(row["embargo_hs_prefixes_json"])),
            sanctioned_origins=tuple(json.loads(row["sanctioned_origins_json"])),
            dual_use_hs_prefixes=tuple(json.loads(row["dual_use_hs_prefixes_json"])),
            dual_use_value_threshold_usd=Decimal(str(row["dual_use_value_threshold_usd"])),
            created_at_ms=int(row["created_at_ms"]),
            is_active=bool(row["is_active"]),
        )

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> SessionCheckpoint:
        return SessionCheckpoint(
            session_id=str(row["session_id"]),
            port_code=str(row["port_code"]),
            tariff_version=str(row["tariff_version"]),
            screening_mode=str(row["screening_mode"]),
            status=SessionStatus(str(row["status"])),
            committed_bytes=int(row["committed_bytes"]),
            committed_codepoints=int(row["committed_codepoints"]),
            last_frame_index=int(row["last_frame_index"]),
            revision=int(row["revision"]),
            strict_version_match=bool(row["strict_version_match"]),
        )

    @staticmethod
    def _row_to_decl(row: sqlite3.Row) -> CommittedDeclaration:
        return CommittedDeclaration(
            session_id=str(row["session_id"]),
            decl_id=str(row["decl_id"]),
            port_code=str(row["port_code"]),
            tariff_version=str(row["tariff_version"]),
            frame_index=int(row["frame_index"]),
            item_count=int(row["item_count"]),
            total_value_usd=Decimal(str(row["total_value_usd"])),
            verdict=str(row["verdict"]),
            byte_start=int(row["byte_start"]),
            byte_end=int(row["byte_end"]),
            payload_digest=str(row["payload_digest"]),
        )
