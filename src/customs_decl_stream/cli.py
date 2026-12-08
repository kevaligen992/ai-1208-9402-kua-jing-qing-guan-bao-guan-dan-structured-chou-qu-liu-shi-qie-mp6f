"""Command-line interface for demo, benchmark, fuzzing, and HTTP server modes."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
from typing import List, Sequence

from customs_decl_stream.runtime import CustomsStreamRuntime
from customs_decl_stream.server import create_http_server
from customs_decl_stream.split_harness import BenchConfig, FuzzConfig


def run_demo(*, data_dir: str | None = None) -> dict:
    """Execute end-to-end streaming demo with BOM, \\uXXXX escapes, early-halt, and tariff upgrade."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="customs_demo_") if data_dir is None else None
    target_dir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(data_dir)
    runtime = CustomsStreamRuntime(data_dir=target_dir)
    try:
        # Session 1: normal + early-halt embargo interception fed in small awkward chunks
        s1 = runtime.open_session(port_code="CNSHA", screening_mode="early_halt")
        bom_stream = (
            b"\xef\xbb\xbf"
            + (
                '{"decl_id":"DEMO-0001","port":"CNSHA","currency":"USD","consignee":"东海精密电子有限公司",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"工业稳压器 \\u7a33\\u538b\\u5668 \\ud83d\\udce6","qty":120,"unit_value":"45.50","dual_use":false},'
                '{"line_no":2,"hs_code":"84717010","origin":"DE","description":"存储控制器 München","qty":40,"unit_value":"185.00","dual_use":false}]}\n'
                '{"decl_id":"DEMO-0002","port":"CNSHA","currency":"USD","consignee":"华南跨境供应链",'
                '"tariff_version":"TARIFF-2026.11-R1","items":['
                '{"line_no":1,"hs_code":"62046200","origin":"VN","description":"工装长裤","qty":500,"unit_value":"12.80","dual_use":false},'
                '{"line_no":2,"hs_code":"93019000","origin":"US","description":"管制光学组件","qty":2,"unit_value":"1200.00","dual_use":true},'
                '{"line_no":3,"hs_code":"39269090","origin":"TH","description":"防静电托盘","qty":1000,"unit_value":"0.95","dual_use":false}]}\n'
            ).encode("utf-8")
        )
        # Deliberately feed in 7-byte chunks to split BOM, CJK, and \uXXXX surrogate sequences
        feed_steps = 0
        for start in range(0, len(bom_stream), 7):
            part = bom_stream[start : start + 7]
            is_eof = (start + 7) >= len(bom_stream)
            runtime.feed_chunk(s1.session_id, part, eof=is_eof)
            feed_steps += 1
        s1_summary = runtime.get_session_summary(s1.session_id)

        # Session 2: tariff version propagation and stale-version isolation
        s2 = runtime.open_session(port_code="CNSZX", screening_mode="full_buffer")
        active = runtime.active_tariff_ruleset()
        upgraded = runtime.publish_tariff_version(
            version="TARIFF-2026.11-R2",
            expected_revision=active.revision,
            embargo_hs_prefixes=list(active.embargo_hs_prefixes) + ["9015"],
            sanctioned_origins=list(active.sanctioned_origins),
            dual_use_hs_prefixes=list(active.dual_use_hs_prefixes),
            dual_use_value_threshold_usd="20000.00",
        )
        stale_frame = (
            '{"decl_id":"DEMO-STALE-01","port":"CNSZX","currency":"USD",'
            '"tariff_version":"TARIFF-2026.11-R1","items":['
            '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"旧版本税则申报项","qty":5,"unit_value":"30.00","dual_use":false}]}\n'
        ).encode("utf-8")
        stale_resp = runtime.feed_chunk(s2.session_id, stale_frame, eof=True)

        return {
            "command": "demo",
            "feed_chunks": feed_steps,
            "early_halt_session": {
                "session_id": s1.session_id,
                "status": s1_summary["session"]["status"],
                "committed_declarations": len(s1_summary["committed_declarations"]),
                "emitted_items": len(s1_summary["emitted_items"]),
                "embargo_receipts": s1_summary["embargo_receipts"],
                "quarantine_count": len(s1_summary["quarantine_entries"]),
            },
            "version_upgrade_check": {
                "upgraded_version": upgraded.version,
                "upgraded_revision": upgraded.revision,
                "stale_session_quarantined": len(stale_resp["quarantined"]),
                "stale_reasons": [q["reason"] for q in stale_resp["quarantined"]],
            },
            "health": runtime.health_status(),
        }
    finally:
        runtime.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="customs-decl-stream",
        description="Cross-border customs declaration streaming parser and early-halt embargo engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run end-to-end streaming demo scenario")
    p_demo.add_argument("--data-dir", default=None, help="Optional SQLite journal directory")

    p_bench = sub.add_parser("bench", help="Run scaled throughput, P95 latency, and tracemalloc benchmark")
    p_bench.add_argument("--items", type=int, default=1500, help="Total customs line items to stream")
    p_bench.add_argument("--chunk-size", type=int, default=256, help="Input chunk size in bytes")
    p_bench.add_argument("--seed", type=int, default=202611, help="Deterministic RNG seed")

    p_fuzz = sub.add_parser("fuzz", help="Run chunk-split equivalence and malformed stream fuzz suite")
    p_fuzz.add_argument("--cases", type=int, default=35, help="Malformed stream fuzz cases")
    p_fuzz.add_argument("--seed", type=int, default=202611, help="Deterministic RNG seed")
    p_fuzz.add_argument("--max-cut", type=int, default=19, help="Maximum random chunk cut size")

    p_serve = sub.add_parser("serve", help="Start multithreaded HTTP API server")
    p_serve.add_argument("--host", default="0.0.0.0", help="Bind host address")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port")
    p_serve.add_argument("--data-dir", default=None, help="SQLite WAL data directory")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)

    if args.command == "demo":
        output = run_demo(data_dir=args.data_dir)
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0

    if args.command == "bench":
        with tempfile.TemporaryDirectory(prefix="customs_bench_") as tmp:
            runtime = CustomsStreamRuntime(data_dir=tmp)
            try:
                res = runtime.run_benchmark(
                    BenchConfig(
                        item_count=args.items,
                        chunk_size=args.chunk_size,
                        seed=args.seed,
                    )
                )
            finally:
                runtime.close()
        print(json.dumps({"command": "bench", **res.to_dict()}, ensure_ascii=False, indent=2))
        return 0

    if args.command == "fuzz":
        with tempfile.TemporaryDirectory(prefix="customs_fuzz_") as tmp:
            runtime = CustomsStreamRuntime(data_dir=tmp)
            try:
                rep = runtime.run_fuzz(
                    FuzzConfig(
                        cases=args.cases,
                        seed=args.seed,
                        max_chunk_size=args.max_cut,
                    )
                )
            finally:
                runtime.close()
        print(json.dumps({"command": "fuzz", **rep.to_dict()}, ensure_ascii=False, indent=2))
        return 0 if (rep.equivalence_passed and not rep.errors) else 1

    if args.command == "serve":
        runtime = CustomsStreamRuntime(data_dir=args.data_dir)
        server = create_http_server(args.host, args.port, runtime=runtime)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
            runtime.close()
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
