"""Contracts and error types for bounded multi-port customs stream spooling."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class BackpressureState(str, Enum):
    NORMAL = "normal"
    PAUSED = "paused"
    CLOSED = "closed"


class SpoolErrorCode(str, Enum):
    SPOOL_BACKPRESSURE_OVERFLOW = "SPOOL_BACKPRESSURE_OVERFLOW"
    SPOOL_CHUNK_TOO_LARGE = "SPOOL_CHUNK_TOO_LARGE"
    SPOOL_PORT_CLOSED = "SPOOL_PORT_CLOSED"
    SPOOL_PORT_NOT_FOUND = "SPOOL_PORT_NOT_FOUND"
    SPOOL_INVALID_CONFIG = "SPOOL_INVALID_CONFIG"


class SpoolOverflowError(RuntimeError):
    """Raised when incoming chunk bytes violate bounded spool limits."""

    def __init__(self, code: SpoolErrorCode, message: str, port_id: str, buffered_bytes: int) -> None:
        super().__init__(message)
        self.code = code
        self.port_id = port_id
        self.buffered_bytes = buffered_bytes


@dataclass(frozen=True)
class SpoolConfig:
    max_buffered_bytes: int = 65536
    high_watermark_bytes: int = 49152
    low_watermark_bytes: int = 16384
    max_chunk_bytes: int = 8192

    def validate(self) -> None:
        if self.max_buffered_bytes <= 0:
            raise ValueError("max_buffered_bytes must be positive")
        if self.max_chunk_bytes <= 0 or self.max_chunk_bytes > self.max_buffered_bytes:
            raise ValueError("max_chunk_bytes must be within (0, max_buffered_bytes]")
        if not (0 <= self.low_watermark_bytes <= self.high_watermark_bytes <= self.max_buffered_bytes):
            raise ValueError("watermarks must satisfy 0 <= low <= high <= max_buffered_bytes")


@dataclass(frozen=True)
class SpoolChunk:
    port_id: str
    seq_no: int
    byte_offset: int
    payload: bytes
    eof: bool = False

    @property
    def byte_length(self) -> int:
        return len(self.payload)


@dataclass(frozen=True)
class SpoolIntakeResult:
    accepted: bool
    port_id: str
    seq_no: int
    buffered_bytes: int
    state: BackpressureState
    error_code: SpoolErrorCode | None = None
    reason: str = ""


@dataclass(frozen=True)
class PortSpoolStats:
    port_id: str
    state: BackpressureState
    buffered_bytes: int
    queued_chunks: int
    total_ingested_bytes: int
    total_drained_bytes: int
    total_rejected_chunks: int
    high_watermark_trips: int
    eof_received: bool
    next_seq_no: int
