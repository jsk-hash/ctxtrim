# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: SemVer.

## [0.4.0] - 2026-11-30

Zero-burden release ([docs/zero-burden.md](docs/zero-burden.md)): adopting
ctxtrim must never require changing your AI vendor, your app form factor,
or your workflow. Contains **breaking changes** (no external users yet, so
we move fast) — the v0.3.0 byte-level behavior freeze is gone.

### Changed (breaking)
- **Default profile is now `auto`** in `compress()` and the CLI: JSON input
  gets the `safe` profile, everything else `balanced`; a budget escalates to
  `tight`. Pass an explicit profile for the old fixed behavior.
- **Removed the golden-output behavior freeze.** Outputs may change between
  versions; determinism within a version is still tested byte-for-byte, and
  the permanent promises (JSON validity, no silent elision, no crashes) now
  live in tests/test_invariants.py.

### Added
- Token-native budgets: `estimate_tokens()` (CJK-aware heuristic, zero
  dependencies, ±30%), `CompressResult.est_tokens_in/out`, token counts in
  summaries and `--json` reports, and `--budget-tokens N` (deterministic
  escalation; JSON stays parseable whenever possible).
- `ctxtrim init [--for claude-code|mcp|agents-md|shell|all] [--write-config]`:
  prints ready-to-paste integration snippets for your setup.
- Single-file distribution: `python tools/build_single.py` produces
  `dist-single/ctxtrim.py` — one stdlib-only file (no exec/eval, plain text
  assembly) with byte-identical CLI behavior to the package; built and
  smoke-tested in the suite.
- docs/adapters.md: zero-change recipes per form factor — shell pipes,
  Claude Code, AGENTS.md readers (Codex/OpenClaw), Cursor, Gemini CLI,
  LangChain/LlamaIndex, n8n, OpenWebUI, MCP desktop hosts, custom harnesses.
- 12 new tests (194 total).

## [0.3.0] - 2026-11-30

Twenty high-value polish items (see [docs/polish-20.md](docs/polish-20.md))
under the theme "好用，人人爱用" — with **zero behavior change** for
existing invocations, enforced by a new golden-output compatibility test.

### Added
- `ctxtrim demo`: one-command first impression (dense sample + benchmark table).
- Directory batch mode: `ctxtrim shrink logs/ --ext log,txt [--in-place |
  --out-dir DIR]` — report-only by default, `.ctxtrimignore` support,
  dot-file skipping, `--max-mb` cap (default 20 MB), deterministic ordering,
  `--json` report, per-file journal records.
- `-o/--out FILE` and `--in-place` for `shrink` and `redact` (UTF-8 output,
  original line endings preserved); hook recipes simplified to one line.
- `-` as path = stdin (classic convention; `--stdin` unchanged).
- Structure-aware JSON budget cuts (`json_budget`, tight profile): when a
  hard budget bites, JSON is shrunk progressively (arrays 3+3 → 1+1, values
  400 → 120 chars) to stay **parseable**; head/tail remains the honest
  last-resort byte cut.
- `allocate` / `allocate_pairs` optional `weights` parameter: importance-
  weighted budget sharing (default equal weights — fully compatible).
- `risk_label(score)`: clean / low / elevated / high banding in human and
  `--json` audit output.
- `--preview N` now shows first **and** last N lines (errors live at the
  tail); short outputs are shown whole and labeled honestly.
- Friendly errors: missing files say so (with a stdin hint), permission
  errors say so, typo'd subcommands get did-you-mean (exit codes unchanged).
- Bare `ctxtrim` prints a quick-start overview (exit code unchanged at 2).
- `shrink --json` gains `profile` + `ctxtrim_version` provenance fields.
- `--stream` now warns loudly instead of silently ignoring `--journal` /
  `--budget`, and rejects `-o`/`--in-place`.
- MCP `initialize` result carries an `instructions` field describing when
  to call each tool.
- Golden-output compatibility test: SHA-256 digests of example × profile
  outputs pin existing behavior — any silent behavior change breaks CI.
- docs/faq.md (privacy, determinism, JSON validity, Windows quirks).
- Python 3.9 compatibility maintained; new tests bring the suite to 171.

### Fixed
- Deeply nested JSON (2000+ levels) no longer risks `RecursionError` — the
  JSON strategies degrade gracefully to pass-through.
- `.ctxtrimignore` directory patterns (`sub/`) and `--max-mb` skipping now
  behave as documented in batch mode.

## [0.2.0] - 2026-11-29

Thirty improvements across creativity, performance, security, compatibility
and UX — each traced to a pattern observed in the 1089-repo survey
([docs/optimization-30.md](docs/optimization-30.md)).

### Added
- New compression strategies: `ansi_strip` (ANSI/OSC escapes),
  `prefix_trim` (repeated timestamps/logger prefixes, recorded in a marker),
  `stack_collapse` (deep tracebacks keep first/last frames),
  `test_collapse` (dense passing-test streams collapse; FAIL/ERROR always
  survive), `url_trim` (known tracking params stripped from long URLs).
- `json_compact` now handles NDJSON (one JSON value per line) and dedupes
  repeated long string values (span/trace ids, urls) across documents while
  staying valid JSON.
- `auto` profile: content sniffing picks `safe` for JSON, `balanced` for
  logs; a budget always escalates to `tight`.
- `redact` command + library call: credential-shaped literals become
  `[ctxtrim redacted sha256=…]` markers.
- New audit rules: tool-call spoofing, jailbreak personas, cloud metadata
  endpoints, fake `<system-reminder>` tags; findings now count every
  matching line (previously capped at 5).
- Inline audit suppressions: `ctxtrim:ignore` / `ctxtrim:ignore[rule]`,
  always reported (`audit --show-suppressed`), never silent.
- `audit --fail-on {low,medium,high}` for CI exit thresholds.
- `shrink --audit` and `--max-risk N`: audit the input, refuse to emit
  output above the risk gate (exit 4).
- `shrink --stream`: bounded-memory line-batch mode for huge logs
  (line-local strategies only; documented).
- `shrink --quiet / --stats-only / --preview N` for hook-friendly output.
- stdin auto-detection: no path + piped stdin reads the pipe (ripgrep-style).
- `.ctxtrim.json` config files (project then home; CLI wins; bad configs
  warn and are ignored).
- `ctxtrim bench` subcommand with built-in workloads and `--check`
  compression-floor gate (deterministic; wired into CI).
- `ctxtrim completions {bash,zsh,fish}` generated from the argparse tree.
- `verify --stats` (kind histogram + time span); journal appends are
  `fsync`ed; `verify_text()` for in-memory chains.
- MCP: protocol-version negotiation (2024-11-05 / 2025-03-26 / 2025-06-18),
  tool execution errors as `isError` results, `ctxtrim_verify` and
  `ctxtrim_redact` tools.
- Agent-skill package: [skills/ctxtrim/SKILL.md](skills/ctxtrim/SKILL.md);
  Claude Code hook recipe completed in docs/integrate.md.
- `py.typed` marker (PEP 561); Python 3.14 added to CI matrix and
  classifiers.
- 67 new/updated tests (134 total) including randomized-input determinism
  checks.

### Changed
- Pipeline refactor: line strategies share one split/join per run; early
  exits skip strategies that cannot apply (no ESC byte, short inputs).
- CRLF-aware: CRLF inputs return CRLF-consistent (markers included); file
  and pipe reads no longer let text-mode translation hide line endings.
- Windows pipes switch to UTF-8 output (consoles keep their encoding,
  `errors="replace"` everywhere) — no more UnicodeEncodeError on cp936.

### Fixed
- test-runner-shaped output compressed at ~30% before; dense pytest/go -v
  streams now compress 95%+ while failures survive.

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
