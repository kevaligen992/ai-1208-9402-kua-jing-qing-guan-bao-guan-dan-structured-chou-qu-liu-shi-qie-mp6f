> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# `customs_decl_stream`

Incremental streaming parser, offset aligner, and early-halt embargo screener for cross-border customs declaration JSONL streams. Built exclusively with the Python 3.11 standard library.

## Capabilities
- **Arbitrary Chunk Invariance**: Produces identical parsed items, exact source byte offsets, and exact Unicode codepoint offsets whether input arrives 1 byte at a time, in random cuts, or as a single buffer.
- **UTF-8 & JSON Escape Fidelity**: Incrementally stitches split multi-byte UTF-8 characters, strips leading UTF-8 BOM without shifting raw byte accounting, and decodes split `\uXXXX` sequences including UTF-16 surrogate pairs.
- **Early-Halt Embargo Screening**: Intercepts embargoed HS tariff prefixes, sanctioned origin countries, and thresholded dual-use goods immediately as each line item closes mid-stream, or buffers full declarations in `full_buffer` mode.
- **Fault Isolation & Resynchronization**: Quarantines malformed UTF-8 sequences, broken JSON escapes, excessive nesting depth, duplicate keys, stale tariff versions, and truncated frames while recovering at the next valid JSONL boundary.
- **SQLite WAL Persistence**: Persists versioned tariff rules with optimistic concurrency locks, idempotent declaration commits, embargo receipts, and byte/codepoint session checkpoints.

## Project Layout
- `src/customs_decl_stream/manifest_spool/`: Bounded ring buffer and backpressure watermarks per customs port.
- `src/customs_decl_stream/codepoint_joiner/`: Incremental UTF-8/BOM decoder with byte and codepoint offset tracking.
- `src/customs_decl_stream/hs_tokenizer/`: Resumable JSON/JSONL streaming lexer for split tokens and `\uXXXX` escapes.
- `src/customs_decl_stream/decl_automaton/`: Depth-capped declaration protocol state machine with field span alignment.
- `src/customs_decl_stream/embargo_screen/`: Early-halt and full-buffer policy engine with tariff version enforcement.
- `src/customs_decl_stream/bad_entry_vault/`: Quarantine store and frame resynchronizer.
- `src/customs_decl_stream/customs_journal/`: SQLite WAL persistence for tariff versions, checkpoints, and idempotent commits.
- `src/customs_decl_stream/split_harness/`: Differential chunk-split verifier, benchmark suite, and malformed stream fuzzer.
- `src/customs_decl_stream/{runtime.py,cli.py,server.py}`: Runtime coordinator, CLI entrypoint, and HTTP API server.

## Quick Start

### Run Unit Tests
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
```

### Run CLI Commands
```bash
PYTHONPATH=src python3 -m customs_decl_stream.cli demo
PYTHONPATH=src python3 -m customs_decl_stream.cli bench --items 1500
PYTHONPATH=src python3 -m customs_decl_stream.cli fuzz --cases 40 --seed 202611
PYTHONPATH=src python3 -m customs_decl_stream.cli serve --host 127.0.0.1 --port 8000
```

### Run via Docker Compose
```bash
docker compose up -d --build
curl -fsS http://127.0.0.1:18301/healthz
curl -fsS http://127.0.0.1:18301/routes
```
