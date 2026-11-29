# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: SemVer.

## [0.5.0] - 2026-11-30

Machine-readable, explainable, auditable — the "one line into your harness,
CI, MCP client or IDE" release. Every report has a stable JSON shape, every
shrink can be explained strategy by strategy, and every audit can be
published where reviewers look. No breaking changes; one behavior change,
listed under Changed. Ten step-by-step recipes with the real output of every
command: [docs/cookbook/](docs/cookbook/README.md).

### Added
- `ctxtrim why [--all] [--profile P] [--budget N] [--skip NAMES] [--json]`:
  replays the shrink pipeline strategy by strategy, with the same numbers
  `shrink --json` reports (`resolve_profile()` and `explain_strategies()` in
  the library). `--all` judges every strategy independently against the
  original text and says so.
- `ctxtrim rules [--json]`: every audit rule as `{id, severity, hint}`
  (`audit.rules_table()`); `audit.rule_patterns()` exposes the regex behind
  each rule.
- `audit --explain N`: the Nth finding in detail — every hit line
  (`audit.all_hit_lines()`), two lines of context around each of the first
  three, the hint and the regex.
- `audit --sarif [--compact]`: a SARIF 2.1.0 report for code-scanning tools —
  rule ids `ctxtrim/<rule>`, severities mapped to note/warning/error, one
  location per hit line, percent-encoded paths. Exit codes unchanged.
- `--json --compact` on `shrink`, `why`, `audit`, `redact`, `rules` and
  directory batches: one line, exactly the same data.
- `shrink --digest-only`: a fixed-shape card instead of the text — kind,
  chars, lines, tokens, sha256 prefix and the last error lines.
- `shrink --diff`: the change as a unified diff (two lines of context);
  refused above 2 MB or 50,000 lines.
- `shrink --skip NAME[,NAME]`, and `skip=` on `compress()` and
  `compress_stream()`: leave named strategies out of the pipeline. Unknown
  names exit 3 (CLI) or raise `ValueError` (library).
- `--encoding CODEC` on `shrink`, `audit`, `redact` and `why`: an explicit
  input transcode for files that are not UTF-8 (GBK, Shift-JIS, …). Text
  codecs only; files written back with `-o`/`--in-place` are always UTF-8,
  and stderr says so.
- `shrink --wrap[=LABEL]`: `[ctxtrim untrusted begin …]` and
  `[ctxtrim untrusted end …]` markers around the output, the begin marker
  carrying the body's sha256 prefix and line count. With `--journal`, the
  framed text is what gets hashed (the body's hash moves to
  `extra.body_sha256`).
- `redact --allow KEY[,KEY]` (`audit.redact_detailed()`): spares `key: value`
  pairs by key family — `api_key`, `api-key` and `apikey` are one. Token
  shapes (`sk-…`, `ghp_…`, `AKIA…`) are never allowable, and a key that
  matched nothing is reported on stderr and in `--json`.
- `strategies.sanitize_text()`: strips ANSI escapes and control characters,
  and shows invisible Unicode in its `\uXXXX` form instead of letting it
  vanish. Used by the digest card, `audit --explain` and SARIF messages.
- JSON Schemas (draft 2020-12) for the reports:
  [shrink-report.schema.json](docs/schema/shrink-report.schema.json) for
  single-file and directory reports,
  [audit-report.schema.json](docs/schema/audit-report.schema.json) for
  `audit --json`. [tools/schema_check.py](tools/schema_check.py) validates a
  report against them with the standard library only.
- [tools/coverage.py](tools/coverage.py): line coverage of `src/ctxtrim` from
  the standard library's `trace` module — `--json`, `--fail-under N`, no
  files left behind; `--pattern` limits the traced tests. Run it as
  `python tools/coverage.py` or `python -m tools.coverage`.
- [tools/gen_api_docs.py](tools/gen_api_docs.py): generates `docs/api.md`
  from the sources' AST and docstrings, deterministically; `--check` exits 1
  when the reference is stale.
- Ecosystem entry points: the reusable composite GitHub Action
  [action/ctxtrim-check](action/ctxtrim-check/action.yml) (audit, or a
  secrets-only check, on a file or glob; a pinned release by default),
  [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml) with
  [examples/pre-commit-config.yaml](examples/pre-commit-config.yaml) for the
  same audit before each commit, and a CI job that self-tests the action on
  every push. The action starts the CLI with `python -I -m ctxtrim`, so a
  `ctxtrim.py` or `ctxtrim/` inside the checked-out repository cannot stand
  in for the pinned release.
- `tests/corpus/injection/`: 26 hand-written samples with hand-written
  expectations covering all 12 audit rules; the suite asserts exact hit sets
  and never regenerates the expectations.
- Quality gates: a Python 3.9 syntax gate, an annotation-and-docstring
  completeness gate for the public API, and loose performance budgets
  (5 MB log, 1 MB audit and redact, 30 s each; `CTXTRIM_SKIP_PERF=1` skips
  them).
- 191 new tests (386 total).

### Changed
- **ANSI stripping is stricter on malformed input.** `ansi_strip` now repeats
  its three patterns (CSI, OSC, two-character escapes) until nothing
  changes. Well-formed input is byte-identical to before. On malformed or
  nested sequences the cleaner never leaves a complete escape sequence behind
  and never returns more than the previous single pass did — `ESC ESC[0m]0;title BEL`,
  which used to leave a title-setting OSC sequence in "clean" output, now
  comes out empty. A differential test keeps the previous algorithm and
  asserts all three properties.

### Fixed
- The test suite no longer leaves open file handles; it is clean under
  `-W error::ResourceWarning`.
- Help text now matches the tool: the `ctxtrim --help` examples no longer
  show a `--auto` flag that does not exist, `redact --help` shows an
  `--allow` key that can actually match, and `-o/--out` says that stdout
  keeps receiving the output.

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
- 12 new tests (195 total).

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
