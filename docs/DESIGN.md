# Architecture & Module Design — `customs_decl_stream`

## 1. System Overview
`customs_decl_stream` processes cross-border customs declaration JSONL byte streams incrementally using Python 3.11 standard library components only. The pipeline converts arbitrarily segmented network byte chunks into offset-aligned `CustomsLineItem` records, screens items against versioned tariff/embargo policies with early-halt interception, isolates malformed frames without losing stream synchronization, and commits durable checkpoints to SQLite WAL storage.

## 2. Module Dependency DAG
The package contains eight physically isolated domain sub-packages organized in a strict acyclic graph:

```
manifest_spool      codepoint_joiner      bad_entry_vault      customs_journal
                          |                                          |
                          v                                          |
                     hs_tokenizer                                    |
                          |                                          |
                          v                                          |
                    decl_automaton                                   |
                          |                                          |
                          +--------------------+---------------------+
                                               |
                                               v
                                         embargo_screen

split_harness -> (depends on public facades of the 7 modules above for differential & fuzz testing)
runtime.py    -> (top-level coordinator wiring all 8 sub-packages)
```

### Sub-package Responsibilities
1. `manifest_spool`: Manages per-port bounded byte queues (`collections.deque`) with explicit high/low watermarks, backpressure signaling, and chunk slicing.
2. `codepoint_joiner`: Performs stateful incremental UTF-8 decoding with leading BOM stripping and trailing partial multi-byte carryover, tracking both raw byte offsets and Unicode codepoint offsets per character.
3. `hs_tokenizer`: Implements a resumable character-by-character JSON/JSONL lexer supporting strings split across chunk boundaries, `\uXXXX` hex escapes, UTF-16 surrogate pair combining, numeric literals, booleans/null, structural punctuation, and newline frame delimiters.
4. `decl_automaton`: Consumes token streams through an explicit stack-based automaton enforcing nesting depth caps, duplicate object key rejection, and incremental emission of `CustomsLineItem` objects as soon as each item closes (prior to envelope completion).
5. `embargo_screen`: Evaluates line items against versioned `TariffRuleSet` definitions (HS prefix tree/set, sanctioned ISO country codes, and value-thresholded dual-use items) under either `early_halt` or `full_buffer` mode.
6. `bad_entry_vault`: Records malformed frames, stale-version rejections, duplicate line items, and cancelled partials with bounded memory retention, and provides newline-based stream resynchronization helpers.
7. `customs_journal`: Persists versioned tariff rules, port session states, idempotent declaration commits, embargo receipts, and quarantine summaries in SQLite configured with `PRAGMA journal_mode=WAL` and optimistic concurrency revision checks.
8. `split_harness`: Executes differential chunk-boundary equivalence checks (1-byte vs random-cut vs whole-buffer), `tracemalloc` memory & P95 latency benchmarks, and deterministic malformed-stream fuzz suites.

## 3. Cross-Module State & Version Propagation
1. `customs_journal` acts as the authoritative store for the active `TariffRuleSet` (`version`, `revision`, embargo prefixes, sanctioned origins, dual-use thresholds) and session offset checkpoints (`committed_bytes`, `committed_codepoints`, `status`).
2. When a port session opens, `runtime.py` binds the session to the active tariff version from `customs_journal` and initializes `decl_automaton` and `embargo_screen` with that version context.
3. During `feed()`, `decl_automaton` stamps each emitted item with exact byte/codepoint spans and the declaration's tariff version; `embargo_screen` validates version currency against `customs_journal` before screening.
4. If an operator publishes a newer tariff version via `POST /api/v1/tariff/versions` (checked with `expected_revision` optimistic lock), strict-mode sessions carrying an older version have subsequent items rejected (`STALE_TARIFF_VERSION`) and isolated into `bad_entry_vault`, while the session state is recorded in `customs_journal`.
5. If an embargo match occurs in `early_halt` mode, `embargo_screen` emits an immediate halt receipt, `runtime.py` halts parsing of the current frame, quarantines any remaining unparsed partial bytes in `bad_entry_vault`, and commits the halt receipt and offset checkpoint atomically to `customs_journal`.

## 4. Concurrency & Durability
- `customs_journal` uses per-operation SQLite transactions (`BEGIN IMMEDIATE`) with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000`.
- `server.py` uses `http.server.ThreadingHTTPServer` with a per-session lock in `runtime.py` so concurrent HTTP requests against different sessions proceed in parallel while intra-session chunk feeds remain strictly ordered.
- `APP_DATA_DIR` defaults to a writable temporary directory when unset, keeping source directories read-only safe during container execution.
