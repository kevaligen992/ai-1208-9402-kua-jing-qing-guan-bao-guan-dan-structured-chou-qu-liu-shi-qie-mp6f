# Interface & Protocol Specification — `customs_decl_stream`

## 1. Stream Wire Format
Input streams arrive as UTF-8 encoded JSONL (newline-delimited JSON objects) over arbitrary byte chunk boundaries, including 1-byte chunks and optional leading UTF-8 BOM (`0xEF 0xBB 0xBF`).

Each JSONL frame represents a customs declaration envelope:

```json
{
  "decl_id": "DECL-202611-0001",
  "port": "CNSHA",
  "currency": "USD",
  "consignee": "东海精密电子有限公司",
  "tariff_version": "TARIFF-2026.11-R1",
  "items": [
    {
      "line_no": 1,
      "hs_code": "85044019",
      "origin": "JP",
      "description": "工业电源模块 \\u7a33\\u538b\\u5668",
      "qty": 120,
      "unit_value": "45.50",
      "dual_use": false
    }
  ]
}
```

### Coordinate Guarantees
- **Byte Offsets (`byte_start`, `byte_end`)**: Exact half-open byte intervals `[start, end)` relative to the raw input stream (counting any leading BOM bytes before stripped content).
- **Codepoint Offsets (`cp_start`, `cp_end`)**: Exact half-open Unicode scalar value intervals `[start, end)` relative to the decoded stream (excluding stripped leading BOM).
- For every parsed `CustomsLineItem`, both `hs_code` and `origin` carry exact `FieldSpan` coordinates matching their raw JSON string token span in the source stream, invariant to how the stream was chunked.

## 2. Error & Quarantine Codes
| Code | Severity | Trigger Condition |
|------|----------|-------------------|
| `SPOOL_BACKPRESSURE_OVERFLOW` | `ERROR` | Incoming chunk exceeds `max_buffered_bytes` ring capacity |
| `UTF8_INVALID_SEQUENCE` | `ERROR` | Malformed UTF-8 lead/continuation byte or overlong encoding |
| `UTF8_TRUNCATED_EOF` | `ERROR` | Stream ended with incomplete multi-byte UTF-8 sequence |
| `JSON_INVALID_ESCAPE` | `ERROR` | Unknown escape or invalid `\uXXXX` / lone UTF-16 surrogate |
| `JSON_UNTERMINATED_STRING` | `ERROR` | Frame/EOF reached inside an open string literal |
| `JSON_SYNTAX_ERROR` | `ERROR` | Unexpected token or structural mismatch |
| `DECL_DEPTH_EXCEEDED` | `ERROR` | Nesting depth exceeds `max_nesting_depth` |
| `DECL_DUPLICATE_KEY` | `ERROR` | Duplicate key inside the same JSON object |
| `DECL_DUPLICATE_LINE` | `WARN` | Repeated `line_no` within the same declaration |
| `DECL_TRUNCATED_FRAME` | `ERROR` | Newline or EOF encountered mid-declaration |
| `STALE_TARIFF_VERSION` | `ERROR` | Declaration or session tariff version differs from active rule version under strict mode |
| `EMBARGO_HALT_TRIGGERED` | `HALT` | Embargoed HS prefix, sanctioned origin, or thresholded dual-use item intercepted |
| `SESSION_CANCELLED_PARTIAL` | `WARN` | Session cancelled while partial frame bytes remained in parser state |

## 3. Screening Modes
- `early_halt`: Evaluates each `CustomsLineItem` the instant its JSON object closes, even while subsequent items in the same declaration have not yet arrived. On match, emits an `EmbargoReceipt` immediately, halts the session, and quarantines trailing unparsed bytes.
- `full_buffer`: Buffers all line items of a declaration until the closing envelope brace, evaluates all items, and returns the aggregate screening verdict while preserving every matched item receipt.

## 4. HTTP API Endpoints
- `GET /healthz`: Returns `{"status": "ok", "active_tariff_version": "...", "open_sessions": N}`.
- `GET /routes`: Returns JSON list of supported HTTP routes and methods.
- `POST /api/v1/declarations/open`: Opens a new port streaming session bound to the current (or requested) tariff rule version and screening mode (`early_halt` / `full_buffer`).
- `POST /api/v1/declarations/<session_id>/feed`: Feeds raw base64 or UTF-8 chunk payload (with optional `eof: true`) into the session pipeline; returns newly emitted line items, receipts, quarantine entries, and checkpoint offsets.
- `GET /api/v1/declarations/<session_id>/summary`: Returns persisted session status, committed declarations, aligned offsets, embargo receipts, and quarantined records.
- `POST /api/v1/tariff/versions`: Publishes a new tariff/embargo rule version using optimistic concurrency control (`expected_revision`).

## 5. CLI Interface
- `python3 -m customs_decl_stream.cli demo`: Executes a multi-declaration streaming scenario with UTF-8 BOM, `\uXXXX` escapes, surrogate pairs, embargo early-halt, and version upgrade rejection.
- `python3 -m customs_decl_stream.cli bench --items 1500`: Benchmarks streaming throughput, P95 per-chunk latency (`time.perf_counter`), and peak heap allocation (`tracemalloc`).
- `python3 -m customs_decl_stream.cli fuzz --cases 40 --seed 202611`: Verifies 1-byte, random-cut, and whole-buffer parsing equivalence and runs malformed frame resynchronization fuzzing.
- `python3 -m customs_decl_stream.cli serve --host 0.0.0.0 --port 8000`: Launches the multithreaded HTTP service.
