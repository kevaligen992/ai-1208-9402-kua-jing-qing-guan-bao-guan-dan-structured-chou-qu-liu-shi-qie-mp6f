"""End-to-end tests for runtime version propagation, CLI commands, and HTTP server."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from urllib import error as urllib_error
from urllib import request as urllib_request
from contextlib import redirect_stdout

from customs_decl_stream.cli import main as cli_main
from customs_decl_stream.runtime import CustomsStreamRuntime
from customs_decl_stream.server import create_http_server


def _http_json(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib_request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib_request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib_error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestCliHttpEndToEnd(unittest.TestCase):
    def test_early_halt_and_quarantine_across_split_chunks_in_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e2e_halt_") as tmp:
            rt = CustomsStreamRuntime(data_dir=tmp)
            try:
                cp = rt.open_session(port_code="CNSHA", screening_mode="early_halt")
                stream = (
                    b"\xef\xbb\xbf"
                    + (
                        '{"decl_id":"D-OK","port":"CNSHA","currency":"USD","tariff_version":"TARIFF-2026.11-R1","items":['
                        '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"稳压器","qty":10,"unit_value":"10.00"},'
                        '{"line_no":1,"hs_code":"85044019","origin":"JP","description":"重复行号","qty":10,"unit_value":"10.00"}]}\n'
                        '{"decl_id":"D-HALT","port":"CNSHA","currency":"USD","tariff_version":"TARIFF-2026.11-R1","items":['
                        '{"line_no":1,"hs_code":"93019000","origin":"US","description":"禁运项","qty":1,"unit_value":"500.00"},'
                        '{"line_no":2,"hs_code":"39269090","origin":"TH","description":"不应被放行","qty":1,"unit_value":"1.00"}]}\n'
                    ).encode("utf-8")
                )
                for i in range(0, len(stream), 9):
                    rt.feed_chunk(cp.session_id, stream[i : i + 9], eof=(i + 9 >= len(stream)))

                summary = rt.get_session_summary(cp.session_id)
                self.assertEqual(summary["session"]["status"], "halted_embargo")
                # D-OK committed once with deduplicated item count 1 and total 100.00 (not 200.00)
                self.assertEqual(len(summary["committed_declarations"]), 1)
                self.assertEqual(summary["committed_declarations"][0]["item_count"], 1)
                self.assertEqual(summary["committed_declarations"][0]["total_value_usd"], "100.00")
                # Early-halt emitted receipt for 93019000 and halted before line 2
                self.assertEqual(len(summary["embargo_receipts"]), 1)
                self.assertEqual(summary["embargo_receipts"][0]["hs_code"], "93019000")
                reasons = {q["reason"] for q in summary["quarantine_entries"]}
                self.assertIn("DECL_DUPLICATE_LINE", reasons)
                self.assertIn("EMBARGO_HALT_TRUNCATED", reasons)
            finally:
                rt.close()

    def test_cross_module_version_propagation_and_cancel_partial_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e2e_ver_") as tmp:
            rt = CustomsStreamRuntime(data_dir=tmp)
            try:
                s_old = rt.open_session(port_code="CNSHA", screening_mode="full_buffer")
                active = rt.active_tariff_ruleset()
                rt.publish_tariff_version(
                    version="TARIFF-2026.11-R2",
                    expected_revision=active.revision,
                    embargo_hs_prefixes=list(active.embargo_hs_prefixes) + ["9015"],
                    sanctioned_origins=list(active.sanctioned_origins),
                    dual_use_hs_prefixes=list(active.dual_use_hs_prefixes),
                    dual_use_value_threshold_usd="20000.00",
                )

                # Feed an item on the older session -> rejected as STALE_TARIFF_VERSION
                resp = rt.feed_chunk(
                    s_old.session_id,
                    b'{"decl_id":"OLD-1","port":"CNSHA","tariff_version":"TARIFF-2026.11-R1","items":[{"line_no":1,"hs_code":"85044019","origin":"JP","qty":1,"unit_value":"10.00"}]}\n',
                    eof=False,
                )
                self.assertEqual(len(resp["quarantined"]), 1)
                self.assertEqual(resp["quarantined"][0]["reason"], "STALE_TARIFF_VERSION")

                # Feed partial frame then cancel -> isolated as SESSION_CANCELLED_PARTIAL
                rt.feed_chunk(s_old.session_id, b'{"decl_id":"PARTIAL-X","items":[{"line_no":1', eof=False)
                cancel_out = rt.cancel_session(s_old.session_id, reason="tariff_rollover")
                self.assertEqual(cancel_out["status"], "cancelled")
                self.assertEqual(cancel_out["quarantined"][0]["reason"], "SESSION_CANCELLED_PARTIAL")
            finally:
                rt.close()

    def test_live_http_server_full_api_workflow(self) -> None:
        with tempfile.TemporaryDirectory(prefix="e2e_http_") as tmp:
            rt = CustomsStreamRuntime(data_dir=tmp)
            srv = create_http_server("127.0.0.1", 0, runtime=rt)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                st, health = _http_json(f"{base}/healthz")
                self.assertEqual(st, 200)
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["journal_mode"], "wal")

                st, routes = _http_json(f"{base}/routes")
                self.assertEqual(st, 200)
                paths = {r["path"] for r in routes["routes"]}
                self.assertIn("/api/v1/declarations/open", paths)
                self.assertIn("/api/v1/tariff/versions", paths)

                st, opened = _http_json(
                    f"{base}/api/v1/declarations/open",
                    method="POST",
                    payload={"port_code": "CNSHA", "screening_mode": "early_halt"},
                )
                self.assertEqual(st, 201)
                sid = opened["session"]["session_id"]

                raw_line = (
                    b'\xef\xbb\xbf{"decl_id":"HTTP-01","port":"CNSHA","currency":"USD","items":['
                    b'{"line_no":1,"hs_code":"85044019","origin":"DE","description":"\\u7a33\\u538b\\u5668","qty":5,"unit_value":"20.00"}]}\n'
                )
                mid = len(raw_line) // 2
                st1, f1 = _http_json(
                    f"{base}/api/v1/declarations/{sid}/feed",
                    method="POST",
                    payload={"chunk_b64": base64.b64encode(raw_line[:mid]).decode("ascii"), "eof": False},
                )
                self.assertEqual(st1, 200)
                self.assertTrue(f1["accepted"])

                st2, f2 = _http_json(
                    f"{base}/api/v1/declarations/{sid}/feed",
                    method="POST",
                    payload={"chunk_b64": base64.b64encode(raw_line[mid:]).decode("ascii"), "eof": True},
                )
                self.assertEqual(st2, 200)
                self.assertEqual(f2["status"], "completed")
                self.assertEqual(len(f2["completed_declarations"]), 1)

                st3, summary = _http_json(f"{base}/api/v1/declarations/{sid}/summary")
                self.assertEqual(st3, 200)
                self.assertEqual(summary["counts"]["committed_declarations"], 1)
                self.assertEqual(summary["emitted_items"][0]["description"], "稳压器")

                # Publish tariff version and verify optimistic conflict on stale revision
                st_ok, pub = _http_json(
                    f"{base}/api/v1/tariff/versions",
                    method="POST",
                    payload={
                        "version": "TARIFF-2026.11-R2",
                        "expected_revision": 1,
                        "embargo_hs_prefixes": ["9301", "2844"],
                        "sanctioned_origins": ["KP", "IR"],
                        "dual_use_hs_prefixes": ["854231"],
                        "dual_use_value_threshold_usd": "18000.00",
                    },
                )
                self.assertEqual(st_ok, 201)
                self.assertEqual(pub["tariff_ruleset"]["revision"], 2)

                st_conflict, err = _http_json(
                    f"{base}/api/v1/tariff/versions",
                    method="POST",
                    payload={
                        "version": "TARIFF-2026.11-R3",
                        "expected_revision": 1,
                        "embargo_hs_prefixes": ["9301"],
                    },
                )
                self.assertEqual(st_conflict, 409)
                self.assertEqual(err["error"], "OPTIMISTIC_LOCK_CONFLICT")
            finally:
                srv.shutdown()
                srv.server_close()
                rt.close()

    def test_cli_demo_returns_structured_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["command"], "demo")
        self.assertEqual(data["early_halt_session"]["status"], "halted_embargo")
        self.assertEqual(data["version_upgrade_check"]["stale_reasons"], ["STALE_TARIFF_VERSION"])

    def test_cli_bench_returns_metrics_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["bench", "--items", "200", "--chunk-size", "128"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["command"], "bench")
        self.assertEqual(data["items_processed"], 200)
        self.assertGreater(data["peak_memory_bytes"], 0)

    def test_cli_fuzz_passes_equivalence_and_quarantine_resync(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["fuzz", "--cases", "14", "--seed", "202611"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["command"], "fuzz")
        self.assertTrue(data["equivalence_passed"])
        self.assertEqual(data["valid_recovered_declarations"], 14)


if __name__ == "__main__":
    unittest.main()
