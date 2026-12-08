"""Bounded per-port chunk buffer with watermark hysteresis and multi-port routing."""

from __future__ import annotations

from collections import deque
import threading
from typing import Dict, List

from .contracts import (
    BackpressureState,
    PortSpoolStats,
    SpoolChunk,
    SpoolConfig,
    SpoolErrorCode,
    SpoolIntakeResult,
    SpoolOverflowError,
)


class PortRingBuffer:
    """Bounded FIFO chunk buffer with explicit high/low backpressure hysteresis."""

    def __init__(self, port_id: str, config: SpoolConfig) -> None:
        config.validate()
        self.port_id = port_id
        self.config = config
        self._chunks: deque[SpoolChunk] = deque()
        self._buffered_bytes: int = 0
        self._next_seq_no: int = 0
        self._next_byte_offset: int = 0
        self._total_ingested_bytes: int = 0
        self._total_drained_bytes: int = 0
        self._total_rejected_chunks: int = 0
        self._high_watermark_trips: int = 0
        self._state: BackpressureState = BackpressureState.NORMAL
        self._eof_received: bool = False

    @property
    def state(self) -> BackpressureState:
        return self._state

    @property
    def buffered_bytes(self) -> int:
        return self._buffered_bytes

    def push(self, payload: bytes, eof: bool = False, *, raise_on_overflow: bool = False) -> SpoolIntakeResult:
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("payload must be bytes or bytearray")
        raw = bytes(payload)
        if self._state == BackpressureState.CLOSED or self._eof_received:
            self._total_rejected_chunks += 1
            result = SpoolIntakeResult(
                accepted=False,
                port_id=self.port_id,
                seq_no=self._next_seq_no,
                buffered_bytes=self._buffered_bytes,
                state=self._state,
                error_code=SpoolErrorCode.SPOOL_PORT_CLOSED,
                reason="port spool is closed or EOF already received",
            )
            if raise_on_overflow:
                raise SpoolOverflowError(result.error_code, result.reason, self.port_id, self._buffered_bytes)
            return result

        if len(raw) > self.config.max_chunk_bytes:
            self._total_rejected_chunks += 1
            result = SpoolIntakeResult(
                accepted=False,
                port_id=self.port_id,
                seq_no=self._next_seq_no,
                buffered_bytes=self._buffered_bytes,
                state=self._state,
                error_code=SpoolErrorCode.SPOOL_CHUNK_TOO_LARGE,
                reason=f"chunk length {len(raw)} exceeds max_chunk_bytes {self.config.max_chunk_bytes}",
            )
            if raise_on_overflow:
                raise SpoolOverflowError(result.error_code, result.reason, self.port_id, self._buffered_bytes)
            return result

        projected = self._buffered_bytes + len(raw)
        if projected > self.config.max_buffered_bytes:
            self._total_rejected_chunks += 1
            if self._state != BackpressureState.PAUSED:
                self._state = BackpressureState.PAUSED
                self._high_watermark_trips += 1
            result = SpoolIntakeResult(
                accepted=False,
                port_id=self.port_id,
                seq_no=self._next_seq_no,
                buffered_bytes=self._buffered_bytes,
                state=self._state,
                error_code=SpoolErrorCode.SPOOL_BACKPRESSURE_OVERFLOW,
                reason=(
                    f"projected buffer {projected} exceeds limit {self.config.max_buffered_bytes}"
                ),
            )
            if raise_on_overflow:
                raise SpoolOverflowError(result.error_code, result.reason, self.port_id, self._buffered_bytes)
            return result

        seq_no = self._next_seq_no
        chunk = SpoolChunk(
            port_id=self.port_id,
            seq_no=seq_no,
            byte_offset=self._next_byte_offset,
            payload=raw,
            eof=eof,
        )
        self._chunks.append(chunk)
        self._next_seq_no += 1
        self._next_byte_offset += len(raw)
        self._buffered_bytes = projected
        self._total_ingested_bytes += len(raw)
        if eof:
            self._eof_received = True

        if self._buffered_bytes >= self.config.high_watermark_bytes and self._state == BackpressureState.NORMAL:
            self._state = BackpressureState.PAUSED
            self._high_watermark_trips += 1

        return SpoolIntakeResult(
            accepted=True,
            port_id=self.port_id,
            seq_no=seq_no,
            buffered_bytes=self._buffered_bytes,
            state=self._state,
        )

    def drain(self, max_bytes: int | None = None) -> List[SpoolChunk]:
        """Drain buffered chunks up to max_bytes, preserving exact chunk boundaries or splitting head."""
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive when specified")
        drained: List[SpoolChunk] = []
        remaining = max_bytes

        while self._chunks:
            head = self._chunks[0]
            if remaining is None or head.byte_length <= remaining:
                self._chunks.popleft()
                drained.append(head)
                self._buffered_bytes -= head.byte_length
                self._total_drained_bytes += head.byte_length
                if remaining is not None:
                    remaining -= head.byte_length
                    if remaining == 0:
                        break
            else:
                if remaining == 0:
                    break
                prefix = head.payload[:remaining]
                suffix = head.payload[remaining:]
                self._chunks[0] = SpoolChunk(
                    port_id=head.port_id,
                    seq_no=head.seq_no,
                    byte_offset=head.byte_offset + remaining,
                    payload=suffix,
                    eof=head.eof,
                )
                drained.append(
                    SpoolChunk(
                        port_id=head.port_id,
                        seq_no=head.seq_no,
                        byte_offset=head.byte_offset,
                        payload=prefix,
                        eof=False,
                    )
                )
                self._buffered_bytes -= remaining
                self._total_drained_bytes += remaining
                break

        if self._state == BackpressureState.PAUSED and self._buffered_bytes <= self.config.low_watermark_bytes:
            self._state = BackpressureState.NORMAL

        return drained

    def close(self, *, drop_buffered: bool = False) -> int:
        dropped = 0
        if drop_buffered:
            dropped = self._buffered_bytes
            self._chunks.clear()
            self._buffered_bytes = 0
        self._state = BackpressureState.CLOSED
        return dropped

    def stats(self) -> PortSpoolStats:
        return PortSpoolStats(
            port_id=self.port_id,
            state=self._state,
            buffered_bytes=self._buffered_bytes,
            queued_chunks=len(self._chunks),
            total_ingested_bytes=self._total_ingested_bytes,
            total_drained_bytes=self._total_drained_bytes,
            total_rejected_chunks=self._total_rejected_chunks,
            high_watermark_trips=self._high_watermark_trips,
            eof_received=self._eof_received,
            next_seq_no=self._next_seq_no,
        )


class ManifestSpoolService:
    """Thread-safe registry managing bounded spools across multiple customs ports/sessions."""

    def __init__(self, default_config: SpoolConfig | None = None) -> None:
        self._default_config = default_config or SpoolConfig()
        self._default_config.validate()
        self._ports: Dict[str, PortRingBuffer] = {}
        self._lock = threading.RLock()

    def register_port(self, port_id: str, config: SpoolConfig | None = None) -> PortSpoolStats:
        if not port_id or not port_id.strip():
            raise ValueError("port_id must be non-empty")
        cfg = config or self._default_config
        cfg.validate()
        with self._lock:
            if port_id in self._ports:
                return self._ports[port_id].stats()
            buf = PortRingBuffer(port_id=port_id, config=cfg)
            self._ports[port_id] = buf
            return buf.stats()

    def ingest(
        self,
        port_id: str,
        payload: bytes,
        eof: bool = False,
        *,
        auto_slice: bool = False,
        raise_on_overflow: bool = False,
    ) -> List[SpoolIntakeResult]:
        with self._lock:
            buf = self._ports.get(port_id)
            if buf is None:
                result = SpoolIntakeResult(
                    accepted=False,
                    port_id=port_id,
                    seq_no=0,
                    buffered_bytes=0,
                    state=BackpressureState.CLOSED,
                    error_code=SpoolErrorCode.SPOOL_PORT_NOT_FOUND,
                    reason=f"unknown port spool '{port_id}'",
                )
                if raise_on_overflow:
                    raise SpoolOverflowError(result.error_code, result.reason, port_id, 0)
                return [result]

            if not auto_slice or len(payload) <= buf.config.max_chunk_bytes:
                return [buf.push(payload, eof=eof, raise_on_overflow=raise_on_overflow)]

            results: List[SpoolIntakeResult] = []
            step = buf.config.max_chunk_bytes
            total = len(payload)
            for start in range(0, total, step):
                part = payload[start : start + step]
                is_last = (start + step) >= total
                res = buf.push(part, eof=(eof and is_last), raise_on_overflow=raise_on_overflow)
                results.append(res)
                if not res.accepted:
                    break
            return results

    def drain(self, port_id: str, max_bytes: int | None = None) -> List[SpoolChunk]:
        with self._lock:
            buf = self._ports.get(port_id)
            if buf is None:
                raise KeyError(f"unknown port spool '{port_id}'")
            return buf.drain(max_bytes=max_bytes)

    def close_port(self, port_id: str, *, drop_buffered: bool = False) -> int:
        with self._lock:
            buf = self._ports.get(port_id)
            if buf is None:
                return 0
            return buf.close(drop_buffered=drop_buffered)

    def stats(self, port_id: str) -> PortSpoolStats:
        with self._lock:
            buf = self._ports.get(port_id)
            if buf is None:
                raise KeyError(f"unknown port spool '{port_id}'")
            return buf.stats()

    def snapshot_all(self) -> Dict[str, PortSpoolStats]:
        with self._lock:
            return {pid: buf.stats() for pid, buf in self._ports.items()}
