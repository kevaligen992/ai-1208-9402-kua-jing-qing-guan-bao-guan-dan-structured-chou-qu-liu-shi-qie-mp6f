"""Differential chunk-split equivalence harness, benchmark runner, and stream fuzzer."""

from .contracts import (
    BenchConfig,
    BenchmarkResult,
    EquivalenceReport,
    FuzzConfig,
    FuzzReport,
    SplitRunDigest,
)
from .service import MalformedStreamFuzzer, SplitEquivalenceHarness, StreamBenchmarkRunner

__all__ = [
    "BenchConfig",
    "BenchmarkResult",
    "EquivalenceReport",
    "FuzzConfig",
    "FuzzReport",
    "MalformedStreamFuzzer",
    "SplitEquivalenceHarness",
    "SplitRunDigest",
    "StreamBenchmarkRunner",
]
