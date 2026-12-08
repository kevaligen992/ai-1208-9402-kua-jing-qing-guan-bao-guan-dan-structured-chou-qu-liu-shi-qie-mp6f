"""Unit tests for split_harness differential equivalence, benchmarking, and fuzzing."""

from __future__ import annotations

import unittest

from customs_decl_stream.split_harness import (
    BenchConfig,
    FuzzConfig,
    MalformedStreamFuzzer,
    SplitEquivalenceHarness,
    StreamBenchmarkRunner,
)


class TestSplitHarness(unittest.TestCase):
    def test_whole_one_byte_and_random_cut_equivalence_with_bom_and_surrogates(self) -> None:
        payload = (
            b"\xef\xbb\xbf"
            + (
                '{"decl_id":"HARN-01","port":"CNSHA","currency":"USD","consignee":"东海清关测试",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"稳压器 \\u7a33\\u538b\\u5668 \\ud83d\\udce6","qty":12,"unit_value":"35.25","dual_use":false},'
                '{"line_no":2,"hs_code":"93019000","origin":"US","description":"光学瞄具","qty":1,"unit_value":"900.00","dual_use":true}]}\n'
                '{"decl_id":"HARN-02","port":"CNSHA","currency":"EUR","consignee":"Zürich AG",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"84717010","origin":"DE","description":"SSD \\"NVMe\\"","qty":8,"unit_value":"110.00","dual_use":false}]}\n'
            ).encode("utf-8")
        )
        report = SplitEquivalenceHarness().verify_equivalence(
            payload,
            random_seeds=(7, 19, 42),
            max_random_cut=11,
        )
        self.assertTrue(report.equivalent, msg=f"mismatches: {report.mismatches}")
        self.assertEqual(report.whole.item_count, 3)
        self.assertEqual(report.one_byte.item_count, 3)
        self.assertEqual(report.whole.declaration_count, 2)
        self.assertEqual(report.one_byte.receipt_count, 1)
        self.assertEqual(report.one_byte.canonical_hash, report.whole.canonical_hash)

    def test_empty_and_whitespace_only_streams_equivalent(self) -> None:
        report = SplitEquivalenceHarness().verify_equivalence(b"\xef\xbb\xbf   \n\n", random_seeds=(1,))
        self.assertTrue(report.equivalent)
        self.assertEqual(report.whole.item_count, 0)
        self.assertEqual(report.one_byte.declaration_count, 0)

    def test_benchmark_runner_reports_throughput_latency_and_bounded_memory(self) -> None:
        runner = StreamBenchmarkRunner()
        res = runner.run(BenchConfig(item_count=300, items_per_declaration=5, chunk_size=128, seed=99))
        self.assertEqual(res.items_processed, 300)
        self.assertEqual(res.declarations_processed, 60)
        self.assertGreater(res.items_per_sec, 0.0)
        self.assertGreater(res.bytes_per_sec, 0.0)
        self.assertGreaterEqual(res.p95_chunk_us, res.p50_chunk_us)
        self.assertGreater(res.peak_memory_bytes, 0)
        # Peak memory for 300 streamed items must stay bounded well under 32 MiB
        self.assertLess(res.peak_memory_bytes, 32 * 1024 * 1024)

    def test_malformed_stream_fuzzer_quarantines_and_recovers_all_valid_frames(self) -> None:
        report = MalformedStreamFuzzer().run(FuzzConfig(cases=14, seed=202611, max_chunk_size=17))
        self.assertTrue(report.equivalence_passed)
        self.assertEqual(report.errors, ())
        self.assertEqual(report.valid_recovered_declarations, 14)
        self.assertGreaterEqual(report.quarantined_entries, 14)

    def test_harness_digest_serialization_shape(self) -> None:
        payload = (
            b'{"decl_id":"SER-1","port":"CNSHA","tariff_version":"TARIFF-2026.11-R1",'
            b'"items":[{"line_no":1,"hs_code":"85044019","origin":"JP","qty":1,"unit_value":"10.00"}]}\n'
        )
        rep = SplitEquivalenceHarness().verify_equivalence(payload, random_seeds=(5,))
        as_dict = rep.to_dict()
        self.assertTrue(as_dict["equivalent"])
        self.assertEqual(as_dict["whole"]["declaration_count"], 1)
        self.assertEqual(len(as_dict["random_cuts"]), 1)

    def test_benchmark_workload_generator_is_deterministic(self) -> None:
        runner = StreamBenchmarkRunner()
        w1 = runner.build_workload(BenchConfig(item_count=20, items_per_declaration=4, seed=777))
        w2 = runner.build_workload(BenchConfig(item_count=20, items_per_declaration=4, seed=777))
        self.assertEqual(w1, w2)
        self.assertEqual(len(w1.strip().splitlines()), 5)


if __name__ == "__main__":
    unittest.main()
