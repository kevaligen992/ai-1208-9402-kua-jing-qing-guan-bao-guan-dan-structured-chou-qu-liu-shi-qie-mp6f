"""Unit tests for manifest_spool bounded ring buffers and backpressure watermarks."""

from __future__ import annotations

import unittest

from customs_decl_stream.manifest_spool import (
    BackpressureState,
    ManifestSpoolService,
    PortRingBuffer,
    SpoolConfig,
    SpoolErrorCode,
    SpoolOverflowError,
)


class TestManifestSpool(unittest.TestCase):
    def test_backpressure_watermark_hysteresis_transitions(self) -> None:
        cfg = SpoolConfig(
            max_buffered_bytes=100,
            high_watermark_bytes=60,
            low_watermark_bytes=20,
            max_chunk_bytes=40,
        )
        buf = PortRingBuffer("CNSHA", cfg)

        r1 = buf.push(b"a" * 35)
        self.assertTrue(r1.accepted)
        self.assertEqual(r1.state, BackpressureState.NORMAL)

        r2 = buf.push(b"b" * 30)
        self.assertTrue(r2.accepted)
        self.assertEqual(r2.state, BackpressureState.PAUSED)
        self.assertEqual(buf.stats().high_watermark_trips, 1)

        # Draining down to 35 bytes stays PAUSED because 35 > low_watermark (20)
        drained1 = buf.drain(max_bytes=30)
        self.assertEqual(sum(c.byte_length for c in drained1), 30)
        self.assertEqual(buf.buffered_bytes, 35)
        self.assertEqual(buf.state, BackpressureState.PAUSED)

        # Draining another 20 bytes brings buffered to 15 <= low_watermark (20) -> NORMAL
        drained2 = buf.drain(max_bytes=20)
        self.assertEqual(sum(c.byte_length for c in drained2), 20)
        self.assertEqual(buf.buffered_bytes, 15)
        self.assertEqual(buf.state, BackpressureState.NORMAL)

    def test_overflow_rejected_without_exceeding_capacity(self) -> None:
        cfg = SpoolConfig(
            max_buffered_bytes=64,
            high_watermark_bytes=48,
            low_watermark_bytes=16,
            max_chunk_bytes=40,
        )
        buf = PortRingBuffer("CNSZX", cfg)
        self.assertTrue(buf.push(b"x" * 40).accepted)

        res = buf.push(b"y" * 30)
        self.assertFalse(res.accepted)
        self.assertEqual(res.error_code, SpoolErrorCode.SPOOL_BACKPRESSURE_OVERFLOW)
        self.assertEqual(buf.buffered_bytes, 40)
        self.assertEqual(buf.stats().total_rejected_chunks, 1)

        with self.assertRaises(SpoolOverflowError) as ctx:
            buf.push(b"z" * 30, raise_on_overflow=True)
        self.assertEqual(ctx.exception.code, SpoolErrorCode.SPOOL_BACKPRESSURE_OVERFLOW)

    def test_chunk_too_large_rejected_and_auto_slice_accepted(self) -> None:
        cfg = SpoolConfig(
            max_buffered_bytes=128,
            high_watermark_bytes=96,
            low_watermark_bytes=32,
            max_chunk_bytes=16,
        )
        svc = ManifestSpoolService(cfg)
        svc.register_port("P1")

        direct = svc.ingest("P1", b"0123456789abcdefghij", auto_slice=False)
        self.assertFalse(direct[0].accepted)
        self.assertEqual(direct[0].error_code, SpoolErrorCode.SPOOL_CHUNK_TOO_LARGE)

        sliced = svc.ingest("P1", b"0123456789abcdefghij", eof=True, auto_slice=True)
        self.assertEqual(len(sliced), 2)
        self.assertTrue(all(item.accepted for item in sliced))
        chunks = svc.drain("P1")
        self.assertEqual(b"".join(c.payload for c in chunks), b"0123456789abcdefghij")
        self.assertTrue(chunks[-1].eof)

    def test_partial_drain_preserves_byte_offsets(self) -> None:
        cfg = SpoolConfig(max_buffered_bytes=128, high_watermark_bytes=96, low_watermark_bytes=16, max_chunk_bytes=64)
        buf = PortRingBuffer("CNNBG", cfg)
        buf.push(b"ABCDEFGHIJ")
        buf.push(b"KLMNOP", eof=True)

        p1 = buf.drain(max_bytes=4)
        self.assertEqual(len(p1), 1)
        self.assertEqual(p1[0].payload, b"ABCD")
        self.assertEqual(p1[0].byte_offset, 0)
        self.assertFalse(p1[0].eof)

        p2 = buf.drain(max_bytes=8)
        self.assertEqual(b"".join(c.payload for c in p2), b"EFGHIJKL")
        self.assertEqual(p2[0].byte_offset, 4)
        self.assertEqual(p2[1].byte_offset, 10)

        p3 = buf.drain()
        self.assertEqual(b"".join(c.payload for c in p3), b"MNOP")
        self.assertEqual(p3[0].byte_offset, 12)
        self.assertTrue(p3[-1].eof)

    def test_closed_and_eof_ports_reject_further_writes(self) -> None:
        svc = ManifestSpoolService()
        svc.register_port("P-EOF")
        r1 = svc.ingest("P-EOF", b"hello", eof=True)
        self.assertTrue(r1[0].accepted)
        r2 = svc.ingest("P-EOF", b"extra")
        self.assertFalse(r2[0].accepted)
        self.assertEqual(r2[0].error_code, SpoolErrorCode.SPOOL_PORT_CLOSED)

        svc.register_port("P-DROP")
        svc.ingest("P-DROP", b"123456")
        dropped = svc.close_port("P-DROP", drop_buffered=True)
        self.assertEqual(dropped, 6)
        self.assertEqual(svc.stats("P-DROP").buffered_bytes, 0)
        self.assertEqual(svc.stats("P-DROP").state, BackpressureState.CLOSED)

    def test_multi_port_isolation_and_config_validation(self) -> None:
        svc = ManifestSpoolService()
        svc.register_port("PORT-A")
        svc.register_port("PORT-B")
        svc.ingest("PORT-A", b"alpha")
        svc.ingest("PORT-B", b"beta-data")

        snap = svc.snapshot_all()
        self.assertEqual(snap["PORT-A"].buffered_bytes, 5)
        self.assertEqual(snap["PORT-B"].buffered_bytes, 9)

        missing = svc.ingest("PORT-MISSING", b"x")
        self.assertFalse(missing[0].accepted)
        self.assertEqual(missing[0].error_code, SpoolErrorCode.SPOOL_PORT_NOT_FOUND)

        with self.assertRaises(ValueError):
            SpoolConfig(max_buffered_bytes=100, high_watermark_bytes=20, low_watermark_bytes=50, max_chunk_bytes=10).validate()


if __name__ == "__main__":
    unittest.main()
