"""Bounded quarantine vault and JSONL boundary resynchronization engine."""

from __future__ import annotations

from collections import Counter, deque
import hashlib
import threading
from typing import Dict, List, Sequence

from .contracts import (
    QuarantineEntry,
    QuarantineReason,
    ResyncOutcome,
    VaultConfig,
    VaultSummary,
)


class FrameResynchronizer:
    """Tracks corrupted frame state and locates the next valid JSONL newline boundary."""

    def __init__(self) -> None:
        self._discarding: bool = False
        self._discard_byte_start: int = 0
        self._discard_cp_start: int = 0
        self._discard_bytes: int = 0
        self._discard_cps: int = 0
        self._excerpt_chars: List[str] = []
        self._pending_reason: QuarantineReason | None = None
        self._pending_detail: str = ""
        self._pending_decl_id: str | None = None

    @property
    def is_discarding(self) -> bool:
        return self._discarding

    def enter_discard(
        self,
        reason: QuarantineReason,
        detail: str,
        byte_start: int,
        cp_start: int,
        *,
        decl_id: str | None = None,
        seed_excerpt: str = "",
    ) -> None:
        if self._discarding:
            return
        self._discarding = True
        self._discard_byte_start = byte_start
        self._discard_cp_start = cp_start
        self._discard_bytes = 0
        self._discard_cps = 0
        self._excerpt_chars = list(seed_excerpt[:160])
        self._pending_reason = reason
        self._pending_detail = detail
        self._pending_decl_id = decl_id

    def consume_until_newline(
        self,
        char: str,
        byte_start: int,
        byte_end: int,
        cp_offset: int,
    ) -> ResyncOutcome | None:
        """Consume characters during discard mode; return ResyncOutcome when '\\n' restores alignment."""
        if not self._discarding:
            return None

        self._discard_bytes += max(0, byte_end - byte_start)
        self._discard_cps += 1
        if len(self._excerpt_chars) < 160 and char not in ("\r", "\n"):
            self._excerpt_chars.append(char)

        if char == "\n":
            outcome = ResyncOutcome(
                synced=True,
                skipped_bytes=self._discard_bytes,
                skipped_codepoints=self._discard_cps,
                next_byte_offset=byte_end,
                delimiter_found="\\n",
            )
            self._discarding = False
            return outcome
        return None

    def flush_eof(self, final_byte_offset: int, final_cp_offset: int) -> ResyncOutcome | None:
        if not self._discarding:
            return None
        outcome = ResyncOutcome(
            synced=False,
            skipped_bytes=max(self._discard_bytes, final_byte_offset - self._discard_byte_start),
            skipped_codepoints=max(self._discard_cps, final_cp_offset - self._discard_cp_start),
            next_byte_offset=final_byte_offset,
            delimiter_found="EOF",
        )
        self._discarding = False
        return outcome

    def current_metadata(self) -> Dict[str, object]:
        return {
            "reason": self._pending_reason,
            "detail": self._pending_detail,
            "decl_id": self._pending_decl_id,
            "byte_start": self._discard_byte_start,
            "cp_start": self._discard_cp_start,
            "excerpt": "".join(self._excerpt_chars),
        }

    def reset(self) -> None:
        self._discarding = False
        self._discard_byte_start = 0
        self._discard_cp_start = 0
        self._discard_bytes = 0
        self._discard_cps = 0
        self._excerpt_chars.clear()
        self._pending_reason = None
        self._pending_detail = ""
        self._pending_decl_id = None


class BadEntryVault:
    """Thread-safe bounded quarantine repository with deduplicated entry IDs."""

    def __init__(self, config: VaultConfig | None = None) -> None:
        self.config = config or VaultConfig()
        self.config.validate()
        self._entries: deque[QuarantineEntry] = deque()
        self._by_session: Dict[str, List[QuarantineEntry]] = {}
        self._counts: Counter[str] = Counter()
        self._total_recorded: int = 0
        self._evicted: int = 0
        self._lock = threading.RLock()

    def quarantine(
        self,
        *,
        session_id: str,
        frame_index: int,
        reason: QuarantineReason,
        byte_start: int,
        byte_end: int,
        cp_start: int,
        cp_end: int,
        detail: str,
        excerpt: str | bytes = "",
        decl_id: str | None = None,
        tariff_version: str = "",
        recoverable: bool = True,
    ) -> QuarantineEntry:
        clipped_excerpt = self._sanitize_excerpt(excerpt)
        with self._lock:
            self._total_recorded += 1
            digest = hashlib.sha256(
                f"{session_id}:{frame_index}:{reason.value}:{byte_start}:{byte_end}:{self._total_recorded}".encode(
                    "utf-8"
                )
            ).hexdigest()[:12]
            entry = QuarantineEntry(
                entry_id=f"Q-{digest}",
                session_id=session_id,
                frame_index=frame_index,
                reason=reason,
                byte_start=max(0, byte_start),
                byte_end=max(max(0, byte_start), byte_end),
                cp_start=max(0, cp_start),
                cp_end=max(max(0, cp_start), cp_end),
                decl_id=decl_id,
                detail=detail,
                excerpt=clipped_excerpt,
                tariff_version=tariff_version,
                recoverable=recoverable,
            )
            if len(self._entries) >= self.config.max_quarantine_entries:
                evicted = self._entries.popleft()
                self._evicted += 1
                sess_list = self._by_session.get(evicted.session_id)
                if sess_list and sess_list[0].entry_id == evicted.entry_id:
                    sess_list.pop(0)
            self._entries.append(entry)
            self._by_session.setdefault(session_id, []).append(entry)
            self._counts[reason.value] += 1
            return entry

    def entries_for_session(self, session_id: str) -> List[QuarantineEntry]:
        with self._lock:
            return list(self._by_session.get(session_id, ()))

    def all_entries(self, *, reason: QuarantineReason | None = None) -> List[QuarantineEntry]:
        with self._lock:
            if reason is None:
                return list(self._entries)
            return [e for e in self._entries if e.reason == reason]

    def summary(self, session_id: str | None = None) -> VaultSummary:
        with self._lock:
            if session_id is not None:
                scoped = self._by_session.get(session_id, [])
                counts = Counter(e.reason.value for e in scoped)
                return VaultSummary(
                    total_recorded=len(scoped),
                    retained_entries=len(scoped),
                    evicted_entries=0,
                    counts_by_reason=dict(counts),
                    recent_entry_ids=tuple(e.entry_id for e in scoped[-8:]),
                )
            return VaultSummary(
                total_recorded=self._total_recorded,
                retained_entries=len(self._entries),
                evicted_entries=self._evicted,
                counts_by_reason=dict(self._counts),
                recent_entry_ids=tuple(e.entry_id for e in list(self._entries)[-8:]),
            )

    def _sanitize_excerpt(self, excerpt: str | bytes) -> str:
        if isinstance(excerpt, (bytes, bytearray)):
            text = bytes(excerpt).decode("utf-8", errors="replace")
        else:
            text = str(excerpt)
        raw = text.replace("\n", "\\n").replace("\r", "\\r").encode("utf-8")
        if len(raw) <= self.config.excerpt_max_bytes:
            return raw.decode("utf-8", errors="replace")
        truncated = raw[: self.config.excerpt_max_bytes].decode("utf-8", errors="ignore")
        return truncated + "..."

    @staticmethod
    def find_next_frame_offset(buffer: bytes, start: int = 0) -> int:
        """Locate the byte index immediately following the next newline in a raw byte buffer."""
        if start < 0:
            start = 0
        pos = buffer.find(b"\n", start)
        return len(buffer) if pos == -1 else pos + 1

    @staticmethod
    def detect_duplicate_line_numbers(line_numbers: Sequence[int]) -> List[int]:
        seen = set()
        dups: List[int] = []
        for num in line_numbers:
            if num in seen and num not in dups:
                dups.append(num)
            seen.add(num)
        return dups
