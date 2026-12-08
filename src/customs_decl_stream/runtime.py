"""Top-level runtime coordinator wiring all eight customs streaming sub-packages."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import uuid
from typing import Dict, List, Sequence

from customs_decl_stream.bad_entry_vault import (
    BadEntryVault,
    FrameResynchronizer,
    QuarantineEntry,
    QuarantineReason,
    VaultConfig,
)
from customs_decl_stream.codepoint_joiner import CodepointJoiner, JoinerConfig
from customs_decl_stream.customs_journal import (
    CommittedDeclaration,
    CustomsJournalService,
    PersistedReceipt,
    SessionCheckpoint,
    SessionStatus,
    TariffRuleSet,
)
from customs_decl_stream.decl_automaton import (
    AutomatonConfig,
    AutomatonErrorCode,
    CustomsLineItem,
    DeclarationAutomaton,
)
from customs_decl_stream.embargo_screen import (
    EmbargoReceipt,
    EmbargoScreenService,
    ScreenConfig,
    ScreenVerdict,
    ScreeningMode,
)
from customs_decl_stream.hs_tokenizer import HsJsonTokenizer, TokenizerConfig
from customs_decl_stream.manifest_spool import ManifestSpoolService, SpoolConfig
from customs_decl_stream.split_harness import (
    BenchConfig,
    BenchmarkResult,
    FuzzConfig,
    FuzzReport,
    MalformedStreamFuzzer,
    StreamBenchmarkRunner,
)


def default_data_dir() -> Path:
    env_dir = os.environ.get("APP_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(tempfile.gettempdir()) / "customs_decl_stream_data"


def load_runtime_profile(profile_path: str | Path | None = None) -> Dict[str, object]:
    candidates: List[Path] = []
    if profile_path is not None:
        candidates.append(Path(profile_path))
    env_profile = os.environ.get("CUSTOMS_PROFILE_PATH")
    if env_profile:
        candidates.append(Path(env_profile))
    repo_candidate = Path(__file__).resolve().parents[2] / "configs" / "profile.json"
    candidates.append(repo_candidate)

    for candidate in candidates:
        if candidate.is_file():
            return json.loads(candidate.read_text(encoding="utf-8"))

    return {
        "spool": {
            "max_buffered_bytes": 65536,
            "high_watermark_bytes": 49152,
            "low_watermark_bytes": 16384,
            "max_chunk_bytes": 8192,
        },
        "parser": {
            "max_nesting_depth": 16,
            "max_string_bytes": 16384,
            "reject_duplicate_keys": True,
            "allow_utf8_bom": True,
        },
        "embargo": {
            "default_mode": "early_halt",
            "strict_version_match": True,
        },
        "initial_tariff_ruleset": {
            "version": "TARIFF-2026.11-R1",
            "embargo_hs_prefixes": ["9301", "9302", "2844", "3602", "8710"],
            "sanctioned_origins": ["KP", "IR", "SY"],
            "dual_use_hs_prefixes": ["854231", "848620", "901380"],
            "dual_use_value_threshold_usd": "25000.00",
        },
        "vault": {
            "max_quarantine_entries": 2048,
            "excerpt_max_bytes": 160,
        },
    }


@dataclass
class _LiveSession:
    session_id: str
    port_code: str
    tariff_version: str
    screening_mode: ScreeningMode
    strict_version_match: bool
    joiner: CodepointJoiner
    tokenizer: HsJsonTokenizer
    automaton: DeclarationAutomaton
    resync: FrameResynchronizer
    lock: threading.RLock = field(default_factory=threading.RLock)
    seen_line_keys: Dict[int, set[int]] = field(default_factory=dict)
    halted: bool = False
    cancelled: bool = False
    emitted_items: List[CustomsLineItem] = field(default_factory=list)


class CustomsStreamRuntime:
    """Coordinates spooling, UTF-8 stitching, parsing, embargo screening, quarantine, and WAL journal."""

    def __init__(
        self,
        *,
        data_dir: str | Path | None = None,
        profile_path: str | Path | None = None,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else default_data_dir()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.profile = load_runtime_profile(profile_path)

        spool_cfg = self.profile.get("spool", {})
        parser_cfg = self.profile.get("parser", {})
        embargo_cfg = self.profile.get("embargo", {})
        vault_cfg = self.profile.get("vault", {})
        init_tariff = self.profile.get("initial_tariff_ruleset", {})

        self.spool_config = SpoolConfig(
            max_buffered_bytes=int(spool_cfg.get("max_buffered_bytes", 65536)),
            high_watermark_bytes=int(spool_cfg.get("high_watermark_bytes", 49152)),
            low_watermark_bytes=int(spool_cfg.get("low_watermark_bytes", 16384)),
            max_chunk_bytes=int(spool_cfg.get("max_chunk_bytes", 8192)),
        )
        self.parser_cfg = dict(parser_cfg)
        self.default_mode = ScreeningMode(str(embargo_cfg.get("default_mode", "early_halt")))
        self.default_strict_version = bool(embargo_cfg.get("strict_version_match", True))

        self.spool = ManifestSpoolService(self.spool_config)
        self.vault = BadEntryVault(
            VaultConfig(
                max_quarantine_entries=int(vault_cfg.get("max_quarantine_entries", 2048)),
                excerpt_max_bytes=int(vault_cfg.get("excerpt_max_bytes", 160)),
            )
        )
        self.journal = CustomsJournalService(self.data_dir / "customs_journal.sqlite3")
        self.screener = EmbargoScreenService(
            ScreenConfig(
                mode=self.default_mode,
                strict_version_match=self.default_strict_version,
            )
        )
        self.journal.ensure_initial_ruleset(
            version=str(init_tariff.get("version", "TARIFF-2026.11-R1")),
            embargo_hs_prefixes=list(init_tariff.get("embargo_hs_prefixes", ["9301", "2844"])),
            sanctioned_origins=list(init_tariff.get("sanctioned_origins", ["KP", "IR", "SY"])),
            dual_use_hs_prefixes=list(init_tariff.get("dual_use_hs_prefixes", ["854231"])),
            dual_use_value_threshold_usd=str(init_tariff.get("dual_use_value_threshold_usd", "25000.00")),
        )
        self._sessions: Dict[str, _LiveSession] = {}
        self._sessions_lock = threading.RLock()

    def close(self) -> None:
        self.journal.close()

    def active_tariff_ruleset(self) -> TariffRuleSet:
        ruleset = self.journal.get_active_ruleset()
        if ruleset is None:
            raise RuntimeError("no active tariff ruleset configured")
        return ruleset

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
        return self.journal.publish_tariff_version(
            version=version,
            expected_revision=expected_revision,
            embargo_hs_prefixes=embargo_hs_prefixes,
            sanctioned_origins=sanctioned_origins,
            dual_use_hs_prefixes=dual_use_hs_prefixes,
            dual_use_value_threshold_usd=dual_use_value_threshold_usd,
        )

    def open_session(
        self,
        *,
        port_code: str,
        session_id: str | None = None,
        screening_mode: str | ScreeningMode | None = None,
        tariff_version: str | None = None,
        strict_version_match: bool | None = None,
    ) -> SessionCheckpoint:
        active = self.active_tariff_ruleset()
        sid = session_id or f"SESS-{uuid.uuid4().hex[:10].upper()}"
        mode = (
            screening_mode
            if isinstance(screening_mode, ScreeningMode)
            else ScreeningMode(screening_mode)
            if screening_mode
            else self.default_mode
        )
        bound_version = tariff_version or active.version
        strict = self.default_strict_version if strict_version_match is None else strict_version_match

        checkpoint = self.journal.open_session(
            session_id=sid,
            port_code=port_code,
            tariff_version=bound_version,
            screening_mode=mode.value,
            strict_version_match=strict,
        )
        self.spool.register_port(sid, self.spool_config)
        live = _LiveSession(
            session_id=sid,
            port_code=port_code,
            tariff_version=bound_version,
            screening_mode=mode,
            strict_version_match=strict,
            joiner=CodepointJoiner(JoinerConfig(strip_bom=bool(self.parser_cfg.get("allow_utf8_bom", True)))),
            tokenizer=HsJsonTokenizer(
                TokenizerConfig(max_string_bytes=int(self.parser_cfg.get("max_string_bytes", 16384)))
            ),
            automaton=DeclarationAutomaton(
                AutomatonConfig(
                    max_nesting_depth=int(self.parser_cfg.get("max_nesting_depth", 16)),
                    reject_duplicate_keys=bool(self.parser_cfg.get("reject_duplicate_keys", True)),
                    default_tariff_version=bound_version,
                    default_port=port_code,
                )
            ),
            resync=FrameResynchronizer(),
        )
        with self._sessions_lock:
            self._sessions[sid] = live
        return checkpoint

    def feed_chunk(self, session_id: str, payload: bytes, *, eof: bool = False) -> Dict[str, object]:
        live = self._get_live_session(session_id)
        with live.lock:
            checkpoint = self.journal.get_session(session_id)
            if checkpoint is None:
                raise KeyError(f"session '{session_id}' not found")
            if live.halted or live.cancelled or checkpoint.status != SessionStatus.OPEN:
                q_entry = self.vault.quarantine(
                    session_id=session_id,
                    frame_index=live.automaton.frame_index,
                    reason=(
                        QuarantineReason.EMBARGO_HALT_TRUNCATED
                        if checkpoint.status == SessionStatus.HALTED_EMBARGO
                        else QuarantineReason.SESSION_CANCELLED_PARTIAL
                    ),
                    byte_start=checkpoint.committed_bytes,
                    byte_end=checkpoint.committed_bytes + len(payload),
                    cp_start=checkpoint.committed_codepoints,
                    cp_end=checkpoint.committed_codepoints,
                    detail=f"ignored chunk on non-open session (status={checkpoint.status.value})",
                    excerpt=payload,
                    tariff_version=live.tariff_version,
                    recoverable=False,
                )
                self._persist_quarantine(q_entry)
                return {
                    "session_id": session_id,
                    "status": checkpoint.status.value,
                    "accepted": False,
                    "emitted_items": [],
                    "completed_declarations": [],
                    "embargo_receipts": [],
                    "quarantined": [q_entry.to_dict()],
                    "checkpoint": checkpoint.to_dict(),
                }

            intake_results = self.spool.ingest(session_id, payload, eof=eof, auto_slice=True)
            rejected = [r for r in intake_results if not r.accepted]
            if rejected:
                return {
                    "session_id": session_id,
                    "status": checkpoint.status.value,
                    "accepted": False,
                    "error_code": rejected[0].error_code.value if rejected[0].error_code else "SPOOL_ERROR",
                    "reason": rejected[0].reason,
                    "emitted_items": [],
                    "completed_declarations": [],
                    "embargo_receipts": [],
                    "quarantined": [],
                    "checkpoint": checkpoint.to_dict(),
                }

            emitted_items: List[Dict[str, object]] = []
            completed_decls: List[Dict[str, object]] = []
            new_receipts: List[Dict[str, object]] = []
            new_quarantines: List[Dict[str, object]] = []
            active_ruleset = self.active_tariff_ruleset()

            for sp_chunk in self.spool.drain(session_id):
                if live.halted:
                    q_trail = self.vault.quarantine(
                        session_id=session_id,
                        frame_index=live.automaton.frame_index,
                        reason=QuarantineReason.EMBARGO_HALT_TRUNCATED,
                        byte_start=sp_chunk.byte_offset,
                        byte_end=sp_chunk.byte_offset + sp_chunk.byte_length,
                        cp_start=live.joiner.snapshot().total_codepoints_emitted,
                        cp_end=live.joiner.snapshot().total_codepoints_emitted,
                        detail="trailing bytes isolated after early-halt embargo interception",
                        excerpt=sp_chunk.payload,
                        decl_id=live.automaton.current_decl_id(),
                        tariff_version=live.tariff_version,
                        recoverable=False,
                    )
                    self._persist_quarantine(q_trail)
                    new_quarantines.append(q_trail.to_dict())
                    continue

                joined = live.joiner.feed(sp_chunk.payload, eof=sp_chunk.eof)
                if joined.faults:
                    first_df = joined.faults[0]
                    if not live.resync.is_discarding:
                        live.resync.enter_discard(
                            QuarantineReason.UTF8_CORRUPT,
                            first_df.message,
                            first_df.byte_start,
                            first_df.cp_offset,
                            decl_id=live.automaton.current_decl_id(),
                        )
                    live.tokenizer.reset()
                    live.automaton.reset_frame(advance_frame=False)

                # Feed spans incrementally through resync -> tokenizer -> automaton -> embargo screen
                self._process_spans(
                    live=live,
                    spans=joined.spans,
                    is_eof=sp_chunk.eof,
                    active_ruleset=active_ruleset,
                    emitted_items=emitted_items,
                    completed_decls=completed_decls,
                    new_receipts=new_receipts,
                    new_quarantines=new_quarantines,
                )

            snap = live.joiner.snapshot()
            next_status = (
                SessionStatus.HALTED_EMBARGO
                if live.halted
                else SessionStatus.COMPLETED
                if eof
                else SessionStatus.OPEN
            )
            if live.halted:
                self.spool.close_port(session_id, drop_buffered=True)

            updated_cp = self.journal.update_checkpoint(
                session_id=session_id,
                expected_revision=checkpoint.revision,
                committed_bytes=snap.total_bytes_seen,
                committed_codepoints=snap.total_codepoints_emitted,
                last_frame_index=live.automaton.frame_index,
                status=next_status,
            )
            return {
                "session_id": session_id,
                "status": updated_cp.status.value,
                "accepted": True,
                "active_tariff_version": active_ruleset.version,
                "emitted_items": emitted_items,
                "completed_declarations": completed_decls,
                "embargo_receipts": new_receipts,
                "quarantined": new_quarantines,
                "checkpoint": updated_cp.to_dict(),
            }

    def cancel_session(self, session_id: str, reason: str = "operator_cancelled") -> Dict[str, object]:
        live = self._get_live_session(session_id)
        with live.lock:
            checkpoint = self.journal.get_session(session_id)
            if checkpoint is None:
                raise KeyError(f"session '{session_id}' not found")
            dropped = self.spool.close_port(session_id, drop_buffered=True)
            live.cancelled = True
            snap = live.joiner.snapshot()
            quarantined: List[Dict[str, object]] = []

            if live.automaton.in_partial_frame or live.tokenizer.in_progress or dropped > 0:
                q_entry = self.vault.quarantine(
                    session_id=session_id,
                    frame_index=live.automaton.frame_index,
                    reason=QuarantineReason.SESSION_CANCELLED_PARTIAL,
                    byte_start=checkpoint.committed_bytes,
                    byte_end=snap.total_bytes_seen + dropped,
                    cp_start=checkpoint.committed_codepoints,
                    cp_end=snap.total_codepoints_emitted,
                    detail=f"session cancelled ({reason}); isolated partial declaration state (dropped={dropped}B)",
                    decl_id=live.automaton.current_decl_id(),
                    tariff_version=live.tariff_version,
                    recoverable=False,
                )
                self._persist_quarantine(q_entry)
                quarantined.append(q_entry.to_dict())
                self.screener.discard_frame_buffer(session_id, live.automaton.frame_index)
                live.tokenizer.reset()
                live.automaton.reset_frame(advance_frame=True)

            updated = self.journal.update_checkpoint(
                session_id=session_id,
                expected_revision=checkpoint.revision,
                committed_bytes=snap.total_bytes_seen,
                committed_codepoints=snap.total_codepoints_emitted,
                last_frame_index=live.automaton.frame_index,
                status=SessionStatus.CANCELLED,
            )
            return {
                "session_id": session_id,
                "status": updated.status.value,
                "dropped_buffered_bytes": dropped,
                "quarantined": quarantined,
                "checkpoint": updated.to_dict(),
            }

    def get_session_summary(self, session_id: str) -> Dict[str, object]:
        checkpoint = self.journal.get_session(session_id)
        if checkpoint is None:
            raise KeyError(f"session '{session_id}' not found")
        declarations = [d.to_dict() for d in self.journal.list_declarations(session_id)]
        receipts = [r.to_dict() for r in self.journal.list_receipts(session_id)]
        quarantine_logs = self.journal.list_quarantine_logs(session_id)
        live_items: List[Dict[str, object]] = []
        with self._sessions_lock:
            live = self._sessions.get(session_id)
            if live is not None:
                with live.lock:
                    live_items = [item.to_dict() for item in live.emitted_items]

        return {
            "session": checkpoint.to_dict(),
            "active_tariff_version": self.active_tariff_ruleset().version,
            "emitted_items": live_items,
            "committed_declarations": declarations,
            "embargo_receipts": receipts,
            "quarantine_entries": quarantine_logs,
            "counts": {
                "emitted_items": len(live_items),
                "committed_declarations": len(declarations),
                "embargo_receipts": len(receipts),
                "quarantine_entries": len(quarantine_logs),
            },
        }

    def health_status(self) -> Dict[str, object]:
        active = self.active_tariff_ruleset()
        return {
            "status": "ok",
            "active_tariff_version": active.version,
            "active_tariff_revision": active.revision,
            "journal_mode": self.journal.journal_mode(),
            "open_sessions": self.journal.count_open_sessions(),
            "vault_quarantined_total": self.vault.summary().total_recorded,
        }

    def run_benchmark(self, config: BenchConfig | None = None) -> BenchmarkResult:
        runner = StreamBenchmarkRunner(self.active_tariff_ruleset())
        return runner.run(config)

    def run_fuzz(self, config: FuzzConfig | None = None) -> FuzzReport:
        fuzzer = MalformedStreamFuzzer(self.active_tariff_ruleset())
        return fuzzer.run(config)

    def _get_live_session(self, session_id: str) -> _LiveSession:
        with self._sessions_lock:
            live = self._sessions.get(session_id)
            if live is None:
                raise KeyError(f"session '{session_id}' is not active in runtime")
            return live

    def _process_spans(
        self,
        *,
        live: _LiveSession,
        spans: Sequence[object],
        is_eof: bool,
        active_ruleset: TariffRuleSet,
        emitted_items: List[Dict[str, object]],
        completed_decls: List[Dict[str, object]],
        new_receipts: List[Dict[str, object]],
        new_quarantines: List[Dict[str, object]],
    ) -> None:
        idx = 0
        total = len(spans)
        while idx < total:
            span = spans[idx]
            idx += 1
            if live.halted:
                q_entry = self.vault.quarantine(
                    session_id=live.session_id,
                    frame_index=live.automaton.frame_index,
                    reason=QuarantineReason.EMBARGO_HALT_TRUNCATED,
                    byte_start=span.byte_start,
                    byte_end=spans[-1].byte_end,
                    cp_start=span.cp_offset,
                    cp_end=spans[-1].cp_offset + 1,
                    detail="remaining bytes in chunk isolated after early-halt embargo interception",
                    excerpt="".join(s.char for s in spans[idx - 1 : min(total, idx + 80)]),
                    decl_id=live.automaton.current_decl_id(),
                    tariff_version=live.tariff_version,
                    recoverable=False,
                )
                self._persist_quarantine(q_entry)
                new_quarantines.append(q_entry.to_dict())
                return

            if live.resync.is_discarding:
                outcome = live.resync.consume_until_newline(span.char, span.byte_start, span.byte_end, span.cp_offset)
                if outcome is not None:
                    meta = live.resync.current_metadata()
                    q_entry = self.vault.quarantine(
                        session_id=live.session_id,
                        frame_index=live.automaton.frame_index,
                        reason=meta["reason"] or QuarantineReason.JSON_SYNTAX_ERROR,
                        byte_start=int(meta["byte_start"]),
                        byte_end=outcome.next_byte_offset,
                        cp_start=int(meta["cp_start"]),
                        cp_end=span.cp_offset + 1,
                        detail=str(meta["detail"]),
                        excerpt=str(meta["excerpt"]),
                        decl_id=meta["decl_id"] if isinstance(meta["decl_id"], str) else None,
                        tariff_version=live.tariff_version,
                    )
                    self._persist_quarantine(q_entry)
                    new_quarantines.append(q_entry.to_dict())
                    live.tokenizer.reset()
                    live.automaton.reset_frame(advance_frame=True)
                continue

            tok_batch = live.tokenizer.feed_spans((span,), eof=False)
            if tok_batch.faults:
                tf = tok_batch.faults[0]
                reason = (
                    QuarantineReason.JSON_ESCAPE_ERROR
                    if "ESCAPE" in tf.code.value or "SURROGATE" in tf.code.value
                    else QuarantineReason.JSON_SYNTAX_ERROR
                )
                if span.char == "\n":
                    q_entry = self.vault.quarantine(
                        session_id=live.session_id,
                        frame_index=live.automaton.frame_index,
                        reason=reason,
                        byte_start=tf.byte_start,
                        byte_end=tf.byte_end,
                        cp_start=tf.cp_start,
                        cp_end=tf.cp_end,
                        detail=tf.message,
                        excerpt=tf.snippet,
                        decl_id=live.automaton.current_decl_id(),
                        tariff_version=live.tariff_version,
                    )
                    self._persist_quarantine(q_entry)
                    new_quarantines.append(q_entry.to_dict())
                    live.tokenizer.reset()
                    live.automaton.reset_frame(advance_frame=True)
                else:
                    live.resync.enter_discard(
                        reason,
                        tf.message,
                        tf.byte_start,
                        tf.cp_start,
                        decl_id=live.automaton.current_decl_id(),
                        seed_excerpt=tf.snippet,
                    )
                    live.tokenizer.reset()
                    live.automaton.reset_frame(advance_frame=False)
                continue

            if tok_batch.tokens:
                self._consume_automaton(
                    live=live,
                    tokens=tok_batch.tokens,
                    is_eof=False,
                    active_ruleset=active_ruleset,
                    emitted_items=emitted_items,
                    completed_decls=completed_decls,
                    new_receipts=new_receipts,
                    new_quarantines=new_quarantines,
                )

        if is_eof and not live.halted:
            snap = live.joiner.snapshot()
            if live.resync.is_discarding:
                outcome = live.resync.flush_eof(snap.total_bytes_seen, snap.total_codepoints_emitted)
                if outcome is not None:
                    meta = live.resync.current_metadata()
                    q_entry = self.vault.quarantine(
                        session_id=live.session_id,
                        frame_index=live.automaton.frame_index,
                        reason=meta["reason"] or QuarantineReason.DECL_TRUNCATED_FRAME,
                        byte_start=int(meta["byte_start"]),
                        byte_end=outcome.next_byte_offset,
                        cp_start=int(meta["cp_start"]),
                        cp_end=snap.total_codepoints_emitted,
                        detail=str(meta["detail"]),
                        excerpt=str(meta["excerpt"]),
                        decl_id=meta["decl_id"] if isinstance(meta["decl_id"], str) else None,
                        tariff_version=live.tariff_version,
                    )
                    self._persist_quarantine(q_entry)
                    new_quarantines.append(q_entry.to_dict())
                    live.tokenizer.reset()
                    live.automaton.reset_frame(advance_frame=True)
            else:
                eof_tok = live.tokenizer.feed_spans((), eof=True)
                for tf in eof_tok.faults:
                    q_entry = self.vault.quarantine(
                        session_id=live.session_id,
                        frame_index=live.automaton.frame_index,
                        reason=QuarantineReason.JSON_ESCAPE_ERROR
                        if "ESCAPE" in tf.code.value or "SURROGATE" in tf.code.value
                        else QuarantineReason.DECL_TRUNCATED_FRAME,
                        byte_start=tf.byte_start,
                        byte_end=tf.byte_end,
                        cp_start=tf.cp_start,
                        cp_end=tf.cp_end,
                        detail=tf.message,
                        excerpt=tf.snippet,
                        decl_id=live.automaton.current_decl_id(),
                        tariff_version=live.tariff_version,
                    )
                    self._persist_quarantine(q_entry)
                    new_quarantines.append(q_entry.to_dict())
                self._consume_automaton(
                    live=live,
                    tokens=eof_tok.tokens,
                    is_eof=True,
                    active_ruleset=active_ruleset,
                    emitted_items=emitted_items,
                    completed_decls=completed_decls,
                    new_receipts=new_receipts,
                    new_quarantines=new_quarantines,
                )

    def _consume_automaton(
        self,
        *,
        live: _LiveSession,
        tokens: Sequence[object],
        is_eof: bool,
        active_ruleset: TariffRuleSet,
        emitted_items: List[Dict[str, object]],
        completed_decls: List[Dict[str, object]],
        new_receipts: List[Dict[str, object]],
        new_quarantines: List[Dict[str, object]],
    ) -> None:
        auto_out = live.automaton.feed_tokens(tokens, eof=is_eof)
        for af in auto_out.faults:
            reason_map = {
                AutomatonErrorCode.DECL_DEPTH_EXCEEDED: QuarantineReason.DECL_DEPTH_EXCEEDED,
                AutomatonErrorCode.DECL_DUPLICATE_KEY: QuarantineReason.DECL_DUPLICATE_KEY,
                AutomatonErrorCode.DECL_TRUNCATED_FRAME: QuarantineReason.DECL_TRUNCATED_FRAME,
            }
            q_entry = self.vault.quarantine(
                session_id=live.session_id,
                frame_index=af.frame_index,
                reason=reason_map.get(af.code, QuarantineReason.JSON_SYNTAX_ERROR),
                byte_start=af.byte_start,
                byte_end=af.byte_end,
                cp_start=af.cp_start,
                cp_end=af.cp_end,
                detail=af.message,
                decl_id=af.decl_id,
                tariff_version=live.tariff_version,
            )
            self._persist_quarantine(q_entry)
            new_quarantines.append(q_entry.to_dict())

        for item in auto_out.emitted_items:
            seen_for_frame = live.seen_line_keys.setdefault(item.frame_index, set())
            if item.line_no in seen_for_frame:
                q_dup = self.vault.quarantine(
                    session_id=live.session_id,
                    frame_index=item.frame_index,
                    reason=QuarantineReason.DECL_DUPLICATE_LINE,
                    byte_start=item.item_byte_start,
                    byte_end=item.item_byte_end,
                    cp_start=item.item_cp_start,
                    cp_end=item.item_cp_end,
                    detail=f"duplicate line_no={item.line_no} suppressed inside declaration {item.decl_id}",
                    decl_id=item.decl_id,
                    tariff_version=item.tariff_version or live.tariff_version,
                )
                self._persist_quarantine(q_dup)
                new_quarantines.append(q_dup.to_dict())
                continue
            seen_for_frame.add(item.line_no)

            decision = self.screener.screen_item(
                item,
                session_id=live.session_id,
                active_ruleset=active_ruleset,
                session_tariff_version=live.tariff_version,
                mode=live.screening_mode,
                strict_version_match=live.strict_version_match,
            )
            if decision.verdict == ScreenVerdict.STALE_VERSION:
                q_stale = self.vault.quarantine(
                    session_id=live.session_id,
                    frame_index=item.frame_index,
                    reason=QuarantineReason.STALE_TARIFF_VERSION,
                    byte_start=item.item_byte_start,
                    byte_end=item.item_byte_end,
                    cp_start=item.item_cp_start,
                    cp_end=item.item_cp_end,
                    detail=decision.detail,
                    decl_id=item.decl_id,
                    tariff_version=decision.item_tariff_version,
                )
                self._persist_quarantine(q_stale)
                new_quarantines.append(q_stale.to_dict())
                continue

            live.emitted_items.append(item)
            emitted_items.append(item.to_dict())

            if decision.receipt is not None:
                self._persist_receipt(decision.receipt)
                new_receipts.append(decision.receipt.to_dict())
            if decision.should_halt_stream:
                live.halted = True
                return

        for decl in auto_out.completed_declarations:
            live.seen_line_keys.pop(decl.frame_index, None)
            summary = self.screener.finalize_declaration(
                decl,
                session_id=live.session_id,
                active_ruleset=active_ruleset,
            )
            if summary.verdict == ScreenVerdict.STALE_VERSION:
                continue
            dedup_items = []
            seen_nos = set()
            for item in decl.items:
                if item.line_no not in seen_nos:
                    seen_nos.add(item.line_no)
                    dedup_items.append(item)
            dedup_total = sum((it.line_total for it in dedup_items), Decimal("0.00"))
            digest = hashlib.sha256(
                json.dumps(
                    {
                        "decl_id": decl.decl_id,
                        "port": decl.port,
                        "tariff_version": summary.tariff_version,
                        "items": [
                            (it.line_no, it.hs_code, it.origin, str(it.line_total))
                            for it in dedup_items
                        ],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()[:24]
            committed = CommittedDeclaration(
                session_id=live.session_id,
                decl_id=decl.decl_id,
                port_code=decl.port,
                tariff_version=summary.tariff_version,
                frame_index=decl.frame_index,
                item_count=len(dedup_items),
                total_value_usd=dedup_total,
                verdict=summary.verdict.value,
                byte_start=decl.byte_start,
                byte_end=decl.byte_end,
                payload_digest=digest,
            )
            outcome = self.journal.commit_declaration(committed)
            completed_decls.append(
                {
                    "declaration": outcome.declaration.to_dict(),
                    "idempotent_replay": outcome.idempotent_replay,
                    "verdict": summary.verdict.value,
                }
            )

    def _persist_receipt(self, receipt: EmbargoReceipt) -> None:
        self.journal.record_receipt(
            PersistedReceipt(
                receipt_id=receipt.receipt_id,
                session_id=receipt.session_id,
                decl_id=receipt.decl_id,
                line_no=receipt.line_no,
                hs_code=receipt.hs_code,
                origin=receipt.origin,
                reason=receipt.reason.value,
                tariff_version=receipt.tariff_version,
                hs_byte_start=receipt.hs_span.byte_start,
                hs_byte_end=receipt.hs_span.byte_end,
                origin_byte_start=receipt.origin_span.byte_start,
                origin_byte_end=receipt.origin_span.byte_end,
            )
        )

    def _persist_quarantine(self, entry: QuarantineEntry) -> None:
        self.journal.record_quarantine_log(
            entry_id=entry.entry_id,
            session_id=entry.session_id,
            frame_index=entry.frame_index,
            reason=entry.reason.value,
            byte_start=entry.byte_start,
            byte_end=entry.byte_end,
            decl_id=entry.decl_id,
            tariff_version=entry.tariff_version,
            detail=entry.detail,
        )
