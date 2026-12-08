"""Contracts for chunk-split equivalence verification, benchmarking, and fuzzing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Tuple


@dataclass(frozen=True)
class SplitRunDigest:
    regime: str
    chunk_count: int
    item_count: int
    declaration_count: int
    receipt_count: int
    fault_count: int
    canonical_hash: str
    total_bytes: int
    total_codepoints: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "regime": self.regime,
            "chunk_count": self.chunk_count,
            "item_count": self.item_count,
            "declaration_count": self.declaration_count,
            "receipt_count": self.receipt_count,
            "fault_count": self.fault_count,
            "canonical_hash": self.canonical_hash,
            "total_bytes": self.total_bytes,
            "total_codepoints": self.total_codepoints,
        }


@dataclass(frozen=True)
class EquivalenceReport:
    equivalent: bool
    payload_bytes: int
    whole: SplitRunDigest
    one_byte: SplitRunDigest
    random_cuts: Tuple[SplitRunDigest, ...] = field(default_factory=tuple)
    mismatches: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "equivalent": self.equivalent,
            "payload_bytes": self.payload_bytes,
            "whole": self.whole.to_dict(),
            "one_byte": self.one_byte.to_dict(),
            "random_cuts": [r.to_dict() for r in self.random_cuts],
            "mismatches": list(self.mismatches),
        }


@dataclass(frozen=True)
class BenchConfig:
    item_count: int = 1500
    items_per_declaration: int = 5
    chunk_size: int = 256
    seed: int = 202611


@dataclass(frozen=True)
class BenchmarkResult:
    items_processed: int
    declarations_processed: int
    chunks_processed: int
    total_bytes: int
    elapsed_ms: float
    items_per_sec: float
    bytes_per_sec: float
    p50_chunk_us: float
    p95_chunk_us: float
    max_chunk_us: float
    peak_memory_bytes: int
    current_memory_bytes: int

    def to_dict(self) -> Dict[str, object]:
        return {
            "items_processed": self.items_processed,
            "declarations_processed": self.declarations_processed,
            "chunks_processed": self.chunks_processed,
            "total_bytes": self.total_bytes,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "items_per_sec": round(self.items_per_sec, 2),
            "bytes_per_sec": round(self.bytes_per_sec, 2),
            "p50_chunk_us": round(self.p50_chunk_us, 2),
            "p95_chunk_us": round(self.p95_chunk_us, 2),
            "max_chunk_us": round(self.max_chunk_us, 2),
            "peak_memory_bytes": self.peak_memory_bytes,
            "current_memory_bytes": self.current_memory_bytes,
        }


@dataclass(frozen=True)
class FuzzConfig:
    cases: int = 30
    seed: int = 202611
    max_chunk_size: int = 19


@dataclass(frozen=True)
class FuzzReport:
    cases_run: int
    equivalence_passed: bool
    valid_recovered_declarations: int
    quarantined_entries: int
    quarantine_by_reason: Dict[str, int] = field(default_factory=dict)
    errors: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, object]:
        return {
            "cases_run": self.cases_run,
            "equivalence_passed": self.equivalence_passed,
            "valid_recovered_declarations": self.valid_recovered_declarations,
            "quarantined_entries": self.quarantined_entries,
            "quarantine_by_reason": dict(self.quarantine_by_reason),
            "errors": list(self.errors),
        }
