# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: SemVer.

## [0.1.0] - 2026-11-29

First public release.

### Added
- Compression pipeline: 6 deterministic strategies (blob placeholder, JSON
  compaction, log dedupe, whitespace normalize, diff context collapse,
  budget-aware head/tail cut) × 3 profiles (`safe` / `balanced` / `tight`),
  with per-strategy savings trail and byte-level determinism guarantee.
- Prompt-injection & payload heuristics audit: instruction-override, role
  hijack, spoofed system tags, exfiltration pipes, destructive commands,
  credential-shaped literals, hidden/bidi Unicode, encoded blobs; severity
  levels, line numbers, 0–100 risk score.
- Context budget allocator (`allocate` / `allocate_pairs`) with floors and
  proportional spreading; pure integer math.
- Tamper-evident journal: append-only JSONL with SHA-256 hash chain plus
  `verify()`.
- CLI: `ctxtrim shrink / audit / verify / split / serve`.
- MCP server (`ctxtrim serve`): stdio JSON-RPC, tools `ctxtrim_shrink`,
  `ctxtrim_audit`, `ctxtrim_split`.
- 67 offline tests including a source-security self-audit (bans network,
  process, and dynamic-execution primitives in `src/`).
- Benchmarks (`tools/benchmark.py`) and demo GIF generator (`tools/make_demo_gif.py`).
