# Changelog

All notable changes are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning: SemVer.

## [0.6.0] - 2026-12-01

Structure-aware shrinking and auditable extensibility: six new strategies
(log paths, hexdumps, XML/HTML, CSV, data-URI images, isomorphic log lines),
custom audit rules with a ReDoS budget, secret detection that catches
unprefixed high-entropy tokens, `verify --expect-head` against journals cut
at the end, and a byte-exact stdout. The idempotency suite now proves that
marker-bearing output is a pipeline fixed point. Four observable behavior
changes, listed under Changed — read them before piping ctxtrim into
byte-sensitive tooling. Ten step-by-step recipes with the real output of
every command: [docs/cookbook/](docs/cookbook/README.md); a PowerShell
reference is new: [docs/powershell.md](docs/powershell.md).

### Changed
- **stdout is byte-exact, and nothing is appended.** Content output ends
  with the last byte of the shrunk text — no trailing newline is added when
  the input (and result) had none. On Windows, piped and redirected stdout
  writes LF as LF instead of translating `\n` to `\r\n`: a CRLF input now
  comes back CRLF through a pipe (0.5.x produced `\r\r\n`), LF stays LF, and
  `--wrap` frame lines follow the body's line endings. `-o`, `--in-place`
  and file writes were byte-exact before and are unchanged.
- **CRLF is counted on the same scale as the output.** `original_chars`,
  `final_chars`, token estimates and per-step trail numbers all include the
  `\r` of CRLF endings, so an input whose content never triggers any
  strategy reports a ratio of exactly 0.0 (0.5.x counted the `\r` only on
  the output side, reporting phantom savings).
- **An auto-detected stdin pipe that carries no bytes is an input error
  (exit 3).** `some-cmd | ctxtrim shrink` — no path given, stdin
  auto-detected — where the command produced nothing used to shrink an
  empty input and report success; it now exits 3 with the stdin hint,
  like a missing file. Explicit `-` or `--stdin` keeps accepting empty
  input.
- **`credential-literal` and `redact` see more key shapes.** Composite key
  names ending in a secret word (`DB_PASSWORD=`, `CLIENT_SECRET=`),
  `*_KEY`/`*_TOKEN` names qualified by secret/password/credential/api_key/
  access/auth/session/refresh/private/signing/login (so `next_token` and
  `page_token` stay clean), modern prefixes (`sk-ant-api03-`, `sk-proj-`,
  `sk_live_`, `sk_test_`) and values containing `+/` now match. On the
  synthetic evaluation corpus detection recall rises from 93.3% to 95.8%
  (`tools/secret_eval.py`); the 12-file clean corpus gains zero new hits.

### Added
- Six strategies, in pipeline order: `image_meta` (data-URI images become a
  format + dimensions + sha256 summary; png/jpeg/gif/webp sniffed from
  magic bytes — a lying `data:image/png` label does not survive), `xml_compact`
  (comments and inter-element whitespace out, >20 same-name siblings folded
  to head-10+tail-10; by range excision, never re-serialization, with a
  re-parse accounting check that refuses the result on any doubt), `csv_trim`
  (drops all-empty columns — names recorded in the note — and alignment
  padding; a `csv`-module round-trip guards every value), `path_fold` (long
  common directory prefixes folded per line, filename and line numbers kept
  so `file:line` references stay restorable), `hexdump_fold` (runs of
  same-content rows with a constant offset step become a count marker with
  the offset range), and `shape_dedupe` (numbers, units, hex, UUIDs and SQL
  strings normalize to shapes; isomorphic lines and whole blocks fold behind
  gating — timestamp/level/SQL plus a template-word floor — so prose and
  numbered lists are safe).
- Custom audit rules: `.ctxtrim-rules.json` adds rules, never removes or
  weakens a built-in. Loaded from `~/.ctxtrim-rules.json` (automatic) and
  explicit `--rules FILE`, repeatable; a file in the working directory is
  opt-in by design — audited repos do not get to choose which regexes run on
  your machine. Every rule passes a static complexity budget (at most one
  unbounded quantifier per chain, bounded quantifier product ≤ 128, anchor
  or failing-element requirements, no nesting/backreferences) tuned on 82
  hostile shapes — the pathological ones are rejected with a hint, the
  rest of the file is ignored with a stderr warning when anything is wrong.
  `rules`, `--explain`, `--sarif`, `shrink --audit|--max-risk` and the MCP
  `ctxtrim_audit` tool all honor custom rules, and `rules_warnings` keeps
  the ignoring loud.
- Two audit rules (12 → 14): `private-key-block` (high) for PEM/OpenSSH/PGP
  and PuTTY `Private-Lines` key material, and `high-entropy-secret` (medium)
  — a Shannon-entropy floor (≥ 4.4 bits/char with ≥ 2 digits, ≥ 5.0 without)
  in integer arithmetic that catches unprefixed tokens, while skipping data
  URIs, SRI hashes, `go.sum` `h1:` lines, public keys, IPFS CIDs, `pk_live_`,
  URL/path segments, PEM body lines and 200+-char runs (those stay
  `encoded-blob`'s).
- `verify --expect-head SEQ/HASH`: pin the journal's chain head (printed by
  `verify`, `verify --json`'s `head` field, and every `shrink --journal` run
  on stderr). A journal that no longer ends at the pinned head — records
  cut from the tail, or a different journal — exits 2 with expected and
  actual, closing the "shortened journal still verifies" gap for anyone who
  keeps the head elsewhere. Without the flag, behavior is unchanged.
- Environment configuration: `CTXTRIM_PROFILE` and `CTXTRIM_BUDGET_TOKENS`,
  at priority default < env < `~/.ctxtrim.json` < `./.ctxtrim.json` < CLI.
  Empty means unset; invalid values warn and are ignored; conflicts with a
  contradicting CLI flag still exit 3. `ctxtrim why` reads the same layer
  and replays the same plan, so its explanation matches what `shrink` does
  while the env is active.
- `--progress`: a single stderr line per strategy (`[3/16] log_dedupe`,
  carriage-refreshed) when stderr is a terminal; zero output through pipes,
  `--json`, `--quiet` or on directory/stream modes, so determinism of the
  output stream is untouched.
- `--keep-empty`: keep JSON empty fields (for downstreams that depend on a
  schema); on `shrink`, `why`, `compress_to_token_budget(keep_empty=)` and
  MCP `ctxtrim_shrink`. Default behavior unchanged; mutually exclusive with
  `--stream` (exit 3).
- MCP resources: `resources/list` and `resources/read` serve
  `ctxtrim://rules` (the rule table `ctxtrim rules --json` prints, custom
  rules included) and `ctxtrim://journal` (a `verify` summary — ok, records,
  head — only when `CTXTRIM_JOURNAL` was set at startup; never the journal
  text itself). Unknown URIs answer the standard `-32602`.
- Development tools: [tools/fuzz.py](tools/fuzz.py) (seeded, reproducible
  fuzzing over 12 corpus families × 10 mutators; crashes land in
  `tests/fuzz/crashes/` with a `.meta.json` traceback — its first smoke run
  caught a real one), [tools/py_compat.py](tools/py_compat.py)
  (discovers installed interpreters — `py -0p` first on Windows — and runs
  a syntax and smoke check on each; missing versions are informational),
  and [tools/secret_eval.py](tools/secret_eval.py) (reproducible
  recall/false-positive numbers for the secret rules over synthetic,
  fixed-seed corpora).
- An idempotency suite pinning `f(f(x)) == f(x)` per strategy and per corpus
  family, plus marker byte-stability across passes; 249 new tests (635
  total).

### Fixed
- Deeply nested JSON input (thousands of levels) no longer crashes the
  content sniffer with `RecursionError` — the sniff path now degrades to
  pass-through exactly like the JSON strategies it feeds. Found by the fuzz
  harness on its first smoke run.
- `json_compact` recognizes its own markers. An elision marker
  `{"ctxtrim_elided": N}` was re-folded on the next pass (its count shrank,
  the report stopped being reproducible), and a string truncation marker
  `[ctxtrim string +N chars sha256=…]` had its digest recomputed every pass
  — never converging, and pointing at the wrong text from pass two onward.
  Both are now pipeline fixed points: markers keep their bytes exactly from
  the pass that wrote them. Content that merely looks like a marker (full
  shape, parseable 16-hex digest, anchored at the value's end) is preserved
  byte-for-byte rather than re-compressed — it forgoes one compression
  chance instead of ever lying about the content.
- `shape_dedupe` could drop lines silently: a block whose fold did not clear
  the profit threshold was still skipped past, keeping the first copy and
  discarding the rest without any marker. Unprofitable segments are now kept
  whole.
- `xml_compact` no longer changes rendered text: a space before the last of
  several inline elements (`<b>a</b> <i>b</i> <b>c</b>`) survived, and an
  HTML comment that ends differently for html.parser and for browsers
  (`<!-- c -- > SECRET -->`) — where the browser hides what the shrink
  would reveal — now makes the tool leave the whole document untouched.
- Two MCP crashes: on a cp936 Windows codepage `ctxtrim serve` mis-decoded
  stdin and `python -m ctxtrim.mcp_server` answered in GBK (both entries now
  speak byte-layer UTF-8 with LF), and `ctxtrim_shrink` with `budget_tokens`
  raised `NameError` in the installed package (a missing import that the
  single-file build masked).
- `split --names` with more names than `--need` files silently dropped the
  extra names; it is now a usage error (exit 3) naming the extras. Fewer
  names than files keeps the 0.5.x pairing.
- Journal edge cases: a line that is JSON but not an object (say `5`)
  crashed `verify` with a traceback instead of a verdict; a torn multi-byte
  character at the truncation point crashed the decoder; and appending
  after a record that lost its trailing newline glued two records into one
  permanently broken line. All three now yield a clear verdict — and an
  append closes the dangling line first, with a warning.
- `ctxtrim … | head` closing the pipe early used to exit 3 and skip the
  `-o`/journal writes; the remaining work now completes quietly and exits 0.
- `audit --explain` sanitizes a custom rule's regex before printing it, so
  an ESC control character in a rules file cannot manipulate the terminal.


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
