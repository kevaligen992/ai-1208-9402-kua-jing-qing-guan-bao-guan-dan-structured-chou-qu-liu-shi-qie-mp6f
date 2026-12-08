"""Differential chunk-split verifier, memory/latency benchmark, and stream fuzzer."""

from __future__ import annotations

from decimal import Decimal
import hashlib
import json
import random
import time
import tracemalloc
from typing import Dict, List, Sequence, Tuple

from customs_decl_stream.bad_entry_vault import BadEntryVault, FrameResynchronizer, QuarantineReason
from customs_decl_stream.codepoint_joiner import CodepointJoiner, JoinerConfig
from customs_decl_stream.customs_journal.contracts import TariffRuleSet
from customs_decl_stream.decl_automaton import AutomatonConfig, DeclarationAutomaton
from customs_decl_stream.embargo_screen import EmbargoScreenService, ScreenConfig, ScreeningMode
from customs_decl_stream.hs_tokenizer import HsJsonTokenizer, TokenizerConfig
from customs_decl_stream.manifest_spool import ManifestSpoolService, SpoolConfig

from .contracts import (
    BenchConfig,
    BenchmarkResult,
    EquivalenceReport,
    FuzzConfig,
    FuzzReport,
    SplitRunDigest,
)


def _default_ruleset() -> TariffRuleSet:
    return TariffRuleSet(
        version="TARIFF-2026.11-R1",
        revision=1,
        embargo_hs_prefixes=("9301", "9302", "2844", "3602", "8710"),
        sanctioned_origins=("KP", "IR", "SY"),
        dual_use_hs_prefixes=("854231", "848620"),
        dual_use_value_threshold_usd=Decimal("25000.00"),
    )


def _slice_random(payload: bytes, seed: int, max_cut: int) -> List[bytes]:
    rng = random.Random(seed)
    chunks: List[bytes] = []
    pos = 0
    total = len(payload)
    while pos < total:
        step = rng.randint(1, max(1, max_cut))
        chunks.append(payload[pos : pos + step])
        pos += step
    return chunks or [b""]


class SplitEquivalenceHarness:
    """Verifies identical output across whole-buffer, 1-byte, and random chunk splits."""

    def __init__(self, ruleset: TariffRuleSet | None = None) -> None:
        self.ruleset = ruleset or _default_ruleset()

    def run_chunks(self, regime: str, chunks: Sequence[bytes]) -> SplitRunDigest:
        spool = ManifestSpoolService(
            SpoolConfig(
                max_buffered_bytes=max(65536, sum(len(c) for c in chunks) + 1024),
                high_watermark_bytes=max(49152, sum(len(c) for c in chunks) + 512),
                low_watermark_bytes=8192,
                max_chunk_bytes=max(8192, max((len(c) for c in chunks), default=1)),
            )
        )
        spool.register_port("HARNESS")
        joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
        tokenizer = HsJsonTokenizer(TokenizerConfig())
        automaton = DeclarationAutomaton(
            AutomatonConfig(
                max_nesting_depth=16,
                reject_duplicate_keys=True,
                default_tariff_version=self.ruleset.version,
                default_port="CNSHA",
            )
        )
        screener = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.FULL_BUFFER, strict_version_match=False))

        canonical_items: List[Dict[str, object]] = []
        canonical_decls: List[Dict[str, object]] = []
        canonical_receipts: List[Dict[str, object]] = []
        fault_count = 0

        total_chunks = len(chunks)
        for idx, raw in enumerate(chunks):
            is_eof = idx == total_chunks - 1
            spool.ingest("HARNESS", raw, eof=is_eof, auto_slice=True)
            for sp_chunk in spool.drain("HARNESS"):
                joined = joiner.feed(sp_chunk.payload, eof=sp_chunk.eof)
                fault_count += len(joined.faults)
                tok_batch = tokenizer.feed_chunk(joined, eof=sp_chunk.eof)
                fault_count += len(tok_batch.faults)
                auto_out = automaton.feed_tokens(tok_batch.tokens, eof=sp_chunk.eof)
                fault_count += len(auto_out.faults)

                for item in auto_out.emitted_items:
                    canonical_items.append(item.to_dict())
                    dec = screener.screen_item(
                        item,
                        session_id="HARNESS",
                        active_ruleset=self.ruleset,
                        mode=ScreeningMode.FULL_BUFFER,
                        strict_version_match=False,
                    )
                    if dec.receipt is not None:
                        canonical_receipts.append(dec.receipt.to_dict())

                for decl in auto_out.completed_declarations:
                    summary = screener.finalize_declaration(
                        decl,
                        session_id="HARNESS",
                        active_ruleset=self.ruleset,
                    )
                    canonical_decls.append(
                        {
                            "decl": decl.to_dict(),
                            "verdict": summary.verdict.value,
                        }
                    )

        snap = joiner.snapshot()
        canonical_blob = json.dumps(
            {
                "items": canonical_items,
                "decls": canonical_decls,
                "receipts": canonical_receipts,
                "faults": fault_count,
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8")
        digest = hashlib.sha256(canonical_blob).hexdigest()
        return SplitRunDigest(
            regime=regime,
            chunk_count=total_chunks,
            item_count=len(canonical_items),
            declaration_count=len(canonical_decls),
            receipt_count=len(canonical_receipts),
            fault_count=fault_count,
            canonical_hash=digest,
            total_bytes=snap.total_bytes_seen,
            total_codepoints=snap.total_codepoints_emitted,
        )

    def verify_equivalence(
        self,
        payload: bytes,
        *,
        random_seeds: Sequence[int] = (101, 202, 303),
        max_random_cut: int = 13,
    ) -> EquivalenceReport:
        whole = self.run_chunks("whole", [payload])
        one_byte = self.run_chunks("one_byte", [payload[i : i + 1] for i in range(len(payload))] or [b""])
        random_runs = tuple(
            self.run_chunks(
                f"random_seed_{seed}",
                _slice_random(payload, seed=seed, max_cut=max_random_cut),
            )
            for seed in random_seeds
        )

        mismatches: List[str] = []
        if one_byte.canonical_hash != whole.canonical_hash:
            mismatches.append(
                f"one_byte hash {one_byte.canonical_hash[:12]} != whole hash {whole.canonical_hash[:12]}"
            )
        if one_byte.total_bytes != whole.total_bytes or one_byte.total_codepoints != whole.total_codepoints:
            mismatches.append("one_byte byte/codepoint totals diverged from whole")
        for run in random_runs:
            if run.canonical_hash != whole.canonical_hash:
                mismatches.append(
                    f"{run.regime} hash {run.canonical_hash[:12]} != whole hash {whole.canonical_hash[:12]}"
                )

        return EquivalenceReport(
            equivalent=not mismatches,
            payload_bytes=len(payload),
            whole=whole,
            one_byte=one_byte,
            random_cuts=random_runs,
            mismatches=tuple(mismatches),
        )


class StreamBenchmarkRunner:
    """Measures throughput, P95 per-chunk latency, and tracemalloc peak memory."""

    def __init__(self, ruleset: TariffRuleSet | None = None) -> None:
        self.ruleset = ruleset or _default_ruleset()

    def build_workload(self, config: BenchConfig) -> bytes:
        rng = random.Random(config.seed)
        hs_pool = ("85044019", "84717010", "62046200", "39269090", "85176299", "90318090")
        origin_pool = ("JP", "DE", "VN", "TH", "KR", "US", "SG", "NL")
        desc_pool = (
            "工业电源模块 \\u7a33\\u538b\\u5668",
            "固态存储控制器 München",
            "高精度光学传感器 \\ud83d\\udce6",
            "无刷伺服电机组件",
        )
        lines: List[str] = []
        created_items = 0
        decl_idx = 0
        while created_items < config.item_count:
            decl_idx += 1
            batch_n = min(config.items_per_declaration, config.item_count - created_items)
            items = []
            for line_no in range(1, batch_n + 1):
                items.append(
                    {
                        "line_no": line_no,
                        "hs_code": rng.choice(hs_pool),
                        "origin": rng.choice(origin_pool),
                        "description": rng.choice(desc_pool),
                        "qty": rng.randint(5, 200),
                        "unit_value": f"{rng.uniform(4.5, 95.0):.2f}",
                        "dual_use": False,
                    }
                )
            created_items += batch_n
            frame = {
                "decl_id": f"BENCH-{decl_idx:05d}",
                "port": "CNSHA",
                "currency": "USD",
                "consignee": f"华东跨境清关批次{decl_idx}",
                "tariff_version": self.ruleset.version,
                "items": items,
            }
            lines.append(json.dumps(frame, ensure_ascii=False))
        return ("\n".join(lines) + "\n").encode("utf-8")

    def run(self, config: BenchConfig | None = None) -> BenchmarkResult:
        cfg = config or BenchConfig()
        payload = self.build_workload(cfg)
        chunks = [
            payload[i : i + cfg.chunk_size]
            for i in range(0, len(payload), max(1, cfg.chunk_size))
        ]
        joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
        tokenizer = HsJsonTokenizer(TokenizerConfig())
        automaton = DeclarationAutomaton(
            AutomatonConfig(
                max_nesting_depth=16,
                reject_duplicate_keys=True,
                default_tariff_version=self.ruleset.version,
                default_port="CNSHA",
            )
        )
        screener = EmbargoScreenService(ScreenConfig(mode=ScreeningMode.EARLY_HALT, strict_version_match=True))

        chunk_latencies_us: List[float] = []
        items_seen = 0
        decls_seen = 0

        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        else:
            tracemalloc.reset_peak()

        t_start = time.perf_counter()
        total_chunks = len(chunks)
        for idx, chunk in enumerate(chunks):
            c_start = time.perf_counter()
            is_eof = idx == total_chunks - 1
            joined = joiner.feed(chunk, eof=is_eof)
            tok_batch = tokenizer.feed_chunk(joined, eof=is_eof)
            auto_out = automaton.feed_tokens(tok_batch.tokens, eof=is_eof)
            for item in auto_out.emitted_items:
                items_seen += 1
                screener.screen_item(item, session_id="BENCH", active_ruleset=self.ruleset)
            for decl in auto_out.completed_declarations:
                decls_seen += 1
                screener.finalize_declaration(decl, session_id="BENCH", active_ruleset=self.ruleset)
            chunk_latencies_us.append((time.perf_counter() - c_start) * 1_000_000.0)
        elapsed_s = max(1e-9, time.perf_counter() - t_start)

        current_mem, peak_mem = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()

        chunk_latencies_us.sort()
        n = len(chunk_latencies_us)
        p50 = chunk_latencies_us[n // 2] if n else 0.0
        p95 = chunk_latencies_us[min(n - 1, int(n * 0.95))] if n else 0.0
        max_us = chunk_latencies_us[-1] if n else 0.0

        return BenchmarkResult(
            items_processed=items_seen,
            declarations_processed=decls_seen,
            chunks_processed=total_chunks,
            total_bytes=len(payload),
            elapsed_ms=elapsed_s * 1000.0,
            items_per_sec=items_seen / elapsed_s,
            bytes_per_sec=len(payload) / elapsed_s,
            p50_chunk_us=p50,
            p95_chunk_us=p95,
            max_chunk_us=max_us,
            peak_memory_bytes=peak_mem,
            current_memory_bytes=current_mem,
        )


class MalformedStreamFuzzer:
    """Executes equivalence checks plus malformed-frame quarantine and resync fuzzing."""

    def __init__(self, ruleset: TariffRuleSet | None = None) -> None:
        self.ruleset = ruleset or _default_ruleset()

    def run(self, config: FuzzConfig | None = None) -> FuzzReport:
        cfg = config or FuzzConfig()
        rng = random.Random(cfg.seed)

        # Part 1: verify 1-byte / random-cut / whole equivalence on rich multilingual BOM stream
        bom_stream = (
            b"\xef\xbb\xbf"
            + (
                '{"decl_id":"EQ-01","port":"CNSHA","currency":"USD","consignee":"海运测试有限公司",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"稳压器 \\u7a33\\u538b\\u5668 \\ud83d\\udce6","qty":10,"unit_value":"42.50","dual_use":false},'
                '{"line_no":2,"hs_code":"93019000","origin":"US","description":"管制部件","qty":1,"unit_value":"800.00","dual_use":true}]}\n'
                '{"decl_id":"EQ-02","port":"CNSHA","currency":"EUR","consignee":"München GmbH",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"84717010","origin":"DE","description":"存储模组 \\"PRO\\"","qty":5,"unit_value":"120.00","dual_use":false}]}\n'
            ).encode("utf-8")
        )
        eq_report = SplitEquivalenceHarness(self.ruleset).verify_equivalence(
            bom_stream,
            random_seeds=(cfg.seed, cfg.seed + 1, cfg.seed + 2),
            max_random_cut=cfg.max_chunk_size,
        )

        # Part 2: adversarial malformed frames interleaved with valid frames
        malformed_templates: List[Tuple[bytes, QuarantineReason]] = [
            (b'{"decl_id":"BAD-UTF8","items":[{"hs_code":"\xff\xfe","origin":"JP"}]}\n', QuarantineReason.UTF8_CORRUPT),
            (b'{"decl_id":"BAD-ESC","items":[{"hs_code":"8504","origin":"JP","description":"bad\\u12ZZ"}]}\n', QuarantineReason.JSON_ESCAPE_ERROR),
            (b'{"decl_id":"BAD-SURR","items":[{"hs_code":"8504","origin":"JP","description":"\\ud83dX"}]}\n', QuarantineReason.JSON_ESCAPE_ERROR),
            (b'{"decl_id":"BAD-DUP","decl_id":"DUP2","items":[]}\n', QuarantineReason.DECL_DUPLICATE_KEY),
            (b'{"decl_id":"BAD-DEPTH","meta":[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]] }\n', QuarantineReason.DECL_DEPTH_EXCEEDED),
            (b'{"decl_id":"BAD-TRUNC","items":[{"hs_code":"85044019","origin":"JP"\n', QuarantineReason.DECL_TRUNCATED_FRAME),
            (b'{"decl_id":"BAD-SYNTAX","items":[:::]]}\n', QuarantineReason.JSON_SYNTAX_ERROR),
        ]

        vault = BadEntryVault()
        errors: List[str] = list(eq_report.mismatches)
        valid_recovered = 0

        for case_idx in range(cfg.cases):
            bad_bytes, _expected_reason = malformed_templates[case_idx % len(malformed_templates)]
            good_after = (
                f'{{"decl_id":"RECOVER-{case_idx:03d}","port":"CNSHA","currency":"USD",'
                f'"tariff_version":"{self.ruleset.version}","items":[{{"line_no":1,"hs_code":"85044019",'
                f'"origin":"SG","description":"恢复报关项 {case_idx}","qty":3,"unit_value":"19.90","dual_use":false}}]}}\n'
            ).encode("utf-8")
            stream = bad_bytes + good_after
            chunks = _slice_random(stream, seed=cfg.seed + case_idx * 17, max_cut=cfg.max_chunk_size)

            joiner = CodepointJoiner(JoinerConfig(strip_bom=True))
            tokenizer = HsJsonTokenizer(TokenizerConfig())
            automaton = DeclarationAutomaton(
                AutomatonConfig(max_nesting_depth=12, reject_duplicate_keys=True, default_tariff_version=self.ruleset.version)
            )
            resync = FrameResynchronizer()
            recovered_here = 0

            for c_idx, chunk in enumerate(chunks):
                is_eof = c_idx == len(chunks) - 1
                joined = joiner.feed(chunk, eof=is_eof)
                if joined.faults and not resync.is_discarding:
                    f0 = joined.faults[0]
                    resync.enter_discard(
                        QuarantineReason.UTF8_CORRUPT,
                        f0.message,
                        f0.byte_start,
                        f0.cp_offset,
                    )
                    tokenizer.reset()
                    automaton.reset_frame(advance_frame=False)

                for span in joined.spans:
                    if resync.is_discarding:
                        outcome = resync.consume_until_newline(span.char, span.byte_start, span.byte_end, span.cp_offset)
                        if outcome is not None:
                            meta = resync.current_metadata()
                            vault.quarantine(
                                session_id=f"FUZZ-{case_idx}",
                                frame_index=automaton.frame_index,
                                reason=meta["reason"] or QuarantineReason.JSON_SYNTAX_ERROR,
                                byte_start=int(meta["byte_start"]),
                                byte_end=outcome.next_byte_offset,
                                cp_start=int(meta["cp_start"]),
                                cp_end=span.cp_offset + 1,
                                detail=str(meta["detail"]),
                                excerpt=str(meta["excerpt"]),
                                decl_id=meta["decl_id"] if isinstance(meta["decl_id"], str) else None,
                                tariff_version=self.ruleset.version,
                            )
                            tokenizer.reset()
                            automaton.reset_frame(advance_frame=True)
                        continue

                    tok_batch = tokenizer.feed_spans((span,), eof=False)
                    if tok_batch.faults:
                        tf = tok_batch.faults[0]
                        reason = (
                            QuarantineReason.JSON_ESCAPE_ERROR
                            if "ESCAPE" in tf.code.value or "SURROGATE" in tf.code.value
                            else QuarantineReason.JSON_SYNTAX_ERROR
                        )
                        if span.char == "\n":
                            vault.quarantine(
                                session_id=f"FUZZ-{case_idx}",
                                frame_index=automaton.frame_index,
                                reason=reason,
                                byte_start=tf.byte_start,
                                byte_end=tf.byte_end,
                                cp_start=tf.cp_start,
                                cp_end=tf.cp_end,
                                detail=tf.message,
                                excerpt=tf.snippet,
                                tariff_version=self.ruleset.version,
                            )
                            tokenizer.reset()
                            automaton.reset_frame(advance_frame=True)
                        else:
                            resync.enter_discard(
                                reason,
                                tf.message,
                                tf.byte_start,
                                tf.cp_start,
                                seed_excerpt=tf.snippet,
                            )
                            tokenizer.reset()
                            automaton.reset_frame(advance_frame=False)
                        continue

                    if tok_batch.tokens:
                        auto_out = automaton.feed_tokens(tok_batch.tokens, eof=False)
                        for af in auto_out.faults:
                            reason = {
                                "DECL_DEPTH_EXCEEDED": QuarantineReason.DECL_DEPTH_EXCEEDED,
                                "DECL_DUPLICATE_KEY": QuarantineReason.DECL_DUPLICATE_KEY,
                                "DECL_TRUNCATED_FRAME": QuarantineReason.DECL_TRUNCATED_FRAME,
                            }.get(af.code.value, QuarantineReason.JSON_SYNTAX_ERROR)
                            vault.quarantine(
                                session_id=f"FUZZ-{case_idx}",
                                frame_index=af.frame_index,
                                reason=reason,
                                byte_start=af.byte_start,
                                byte_end=af.byte_end,
                                cp_start=af.cp_start,
                                cp_end=af.cp_end,
                                detail=af.message,
                                decl_id=af.decl_id,
                                tariff_version=self.ruleset.version,
                            )
                        recovered_here += len(auto_out.completed_declarations)

                if is_eof and not resync.is_discarding:
                    eof_tok = tokenizer.feed_spans((), eof=True)
                    auto_out = automaton.feed_tokens(eof_tok.tokens, eof=True)
                    recovered_here += len(auto_out.completed_declarations)

            if recovered_here != 1:
                errors.append(f"case {case_idx} failed to recover valid trailing declaration (got {recovered_here})")
            valid_recovered += recovered_here

        summary = vault.summary()
        return FuzzReport(
            cases_run=cfg.cases,
            equivalence_passed=eq_report.equivalent,
            valid_recovered_declarations=valid_recovered,
            quarantined_entries=summary.total_recorded,
            quarantine_by_reason=summary.counts_by_reason,
            errors=tuple(errors),
        )
