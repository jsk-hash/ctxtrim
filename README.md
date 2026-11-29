# ctxtrim

**Any AI vendor. Any setup — CLI, desktop app, or agent platform. One dumb pipe: your tool output goes in, a context-sized version comes out.**
**任何 AI 厂商、任何形态——CLI、桌面应用、agent 平台。一条管道：工具输出进，上下文装得下的版本出。**

Deterministic (same input → same output), auditable (prompt-injection
heuristics + tamper-evident journal), zero dependencies, zero network,
zero changes to how you use AI today.

确定性（同输入必同输出）、可审计（提示注入启发式 + 防篡改日志）、零依赖、
零联网、**零改动你当前的 AI 使用方式**。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/Tests-blue.svg)](.github/workflows/ci.yml)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](pyproject.toml)

![ctxtrim terminal demo](docs/demo.gif)

---

## Why / 为什么

Coding agents burn their context window on redundant tool output: 50 repeated
build lines, 3,000-line unchanged diffs, base64 blobs, pretty-printed JSON.
That means slower agents, higher bills, and worse answers. Existing tools fix
this with proxies and runtimes tied to one agent.

ctxtrim is the missing **library**: pure functions your tool, MCP server, or
agent harness calls before handing text to an LLM. Same input → same output,
every time. Every saved character is accounted for, rule by rule. And because
tool output is untrusted input, ctxtrim also **audits it** for prompt
injection and hidden payloads, and keeps a **tamper-evident log** of what
entered the context.

编码 agent 的上下文窗口被冗余的工具输出吃掉:重复 50 遍的构建日志、3000 行未变更的
diff、base64 大块、格式化过的 JSON。结果是 agent 更慢、更贵、回答更差。现有方案
都是绑定单一 agent 的代理或运行时。

ctxtrim 补上缺失的**库**这一层:你的工具、MCP server、agent harness 在把文本交给
LLM 之前调用它。相同输入必得相同输出,每个字符的去向都有逐条规则留痕。工具输出是
不可信输入,ctxtrim 顺带**审计**提示注入与隐藏载荷,并保存**防篡改日志**。

## Quick start / 快速开始

```bash
pip install ctxtrim        # or: pip install git+https://github.com/jsk-hash/ctxtrim.git
ctxtrim demo               # 30 seconds: watch it shrink a sample, right now
```

Can't / won't pip install? **Single-file distribution** — one stdlib-only
file, download and run ([build it](tools/build_single.py) or grab a release
asset): `python ctxtrim.py shrink big.log --stats-only`

Wire it into your setup with one command — it prints ready-to-paste
snippets for your shape (and it never changes how you talk to your AI
vendor): [docs/adapters.md](docs/adapters.md)

```bash
ctxtrim init                          # hooks / MCP / AGENTS.md / shell blocks
ctxtrim init --for claude-code        # just the Claude Code hook
ctxtrim init --write-config           # write .ctxtrim.json (profile=auto)
```

```bash
# shrink a tool output — zero flags: auto profile sniffs JSON vs logs
$ ctxtrim shrink build.log
[... compressed output ...]
---
ctxtrim: 1759 -> 372 chars (78.9% saved, ~440 -> 93 tokens, 1 strategies)

# budgets in the unit you actually think in: model tokens (heuristic, no deps)
$ some-cmd | ctxtrim shrink - --budget-tokens 1500
$ ctxtrim shrink huge.json --budget 2000 --profile tight   # chars, if you prefer
$ ctxtrim shrink pytest.log --stats-only                   # just the summary line
$ ctxtrim shrink pytest.log --preview 10                   # first+last 10 lines

# batch a whole directory: report by default, write only if you ask
$ ctxtrim shrink logs/ --ext log,txt,json             # table report
$ ctxtrim shrink logs/ --ext log --in-place           # rewrite in place
$ ctxtrim shrink logs/ --ext log --out-dir clean/     # compressed copies

# write results to a file (hook-friendly; line endings kept)
$ ctxtrim shrink build.log -o build.trimmed.log

# respect a hard budget (JSON stays parseable whenever possible)
$ ctxtrim shrink huge.json --budget 2000 --profile tight

# audit untrusted text before it enters your agent's context
$ ctxtrim audit untrusted.txt
ctxtrim audit: risk score 60/100 (high)
  [HIGH] instruction-override x1 lines=3 — Text asks the model to ignore its instructions...

# redact credential-shaped secrets before pasting logs anywhere
$ cat crash.log | ctxtrim redact
api_key=[ctxtrim redacted sha256=f4ae5f38ccec]

# share one context budget across several tool outputs
$ ctxtrim split --names log,db --need build.log --need db.json --total 4000

# prove later that nothing was edited
$ ctxtrim verify journal.jsonl --stats
journal OK: 3 record(s)
kinds: shrink x3 | span: 2026-11-29T10:00:00Z .. 2026-11-29T10:04:12Z (seq 1-3)
```

More questions? [docs/faq.md](docs/faq.md) — privacy, determinism, JSON
validity, Windows quirks, and what ctxtrim is *not*.

### MCP server / 作为 MCP 服务器运行

`ctxtrim serve` speaks MCP (newline-delimited JSON-RPC over stdio), so any
MCP client can call ctxtrim as tools — add one block to your client config:

```json
{ "mcpServers": { "ctxtrim": { "command": "ctxtrim", "args": ["serve"] } } }
```

Tools exposed: `ctxtrim_shrink`, `ctxtrim_audit`, `ctxtrim_split`,
`ctxtrim_verify`, `ctxtrim_redact`. Protocol versions negotiated:
2024-11-05 / 2025-03-26 / 2025-06-18.

```bash
# or from source
python -m ctxtrim.mcp_server
```

More recipes (Claude Code hook, in-process library wrapper): [docs/integrate.md](docs/integrate.md)

```python
from ctxtrim import compress, audit, allocate_pairs, redact, Journal

res = compress(tool_output, budget=2000, profile="auto")
res.ratio          # 0.483 — chars saved
res.trail()        # per-strategy accounting, exactly what ran
res.text           # still valid JSON if the input was JSON

findings = audit(untrusted_text)          # prompt-injection & payload heuristics
clean, n = redact(untrusted_text)         # secrets -> sha256 markers
budgets = allocate_pairs(["log", "db"], [len(a), len(b)], 4000)

Journal("journal.jsonl").append(kind="shrink",
                                input_sha256=sha256(tool_output),
                                output_sha256=sha256(res.text))
```

## Benchmarks / 基准

`ctxtrim bench` (built-in workloads, profile=balanced, budget=2000):

| workload | original | ctxtrim | saved |
|---|---:|---:|---:|
| build_log.txt | 1,759 | 372 | **78.8%** |
| tool_output.json | 3,696 | 1,911 | **48.3%** (still valid JSON) |
| pytest_stream (400 pass + 1 fail) | 23,741 | 393 | **98.3%** (fail survives) |
| go_test -v stream | 30,138 | 154 | **99.5%** |
| diff_400ctx | 13,177 | 323 | **97.5%** |
| ansi_colored_log | 9,237 | 93 | **99.0%** |
| ndjson_log (repeated span ids) | 34,289 | 27,992 | **18.4%** (still valid NDJSON) |

CI runs `benchmark --check`: every workload must stay above its
compression floor, so effectiveness regressions break the build —
deterministically, never timing-based. Deterministic end-to-end; the
134-test suite includes a byte-level determinism check over randomized
inputs.

## How it works / 工作原理

Strategies run in a fixed order; each one is optional and reports its own
savings. Line-based strategies share a single `split("\n")` pass (one join
at the end), so the pipeline stays fast on megabyte inputs. Lossless-ish
strategies run always; the lossy head/tail cut runs only under a budget,
only in the `tight` profile.

| # | strategy | what it does | lossy? |
|---|---|---|---|
| 1 | ansi_strip | strips ANSI/OSC color & control escapes (unlocks exact-line dedupe) | no |
| 2 | blob_placeholder | replaces giant base64/hex runs (>1200 chars) with `[ctxtrim blob N chars sha256=…]` | no* |
| 3 | json_compact | drops null/empty fields, trims arrays to head-10+tail-10 with an elision marker, dedupes repeated long values (span ids, urls), truncates giant strings — **output stays valid JSON/NDJSON** | near-lossless |
| 4 | url_trim | strips known tracking params (`utm_*`, `fbclid`, …) from long URLs | near-lossless |
| 5 | log_dedupe | collapses runs of ≥3 identical consecutive lines to `line + [ctxtrim repeat xN]` | no |
| 6 | ws_normalize | strips trailing spaces, collapses blank-line runs, dedents common indent | no |
| 7 | prefix_trim | strips a long identical line prefix (timestamps, logger names) repeated on ≥80% of lines — recorded once in a marker | near-lossless |
| 8 | stack_collapse | deep tracebacks (Python/JS/Java/Rust frames) keep first+last 3 frames | near-lossless |
| 9 | test_collapse | dense passing-test streams collapse to a count; FAIL/ERROR lines always survive | near-lossless |
| 10 | diff_collapse | collapses >8-line runs of unchanged diff context to 3+marker+3 | no* |
| 11 | json_budget | budget-only: progressive structure-aware compaction keeps JSON parseable while meeting a hard budget | near-lossless |
| 12 | head_tail | cuts to budget keeping 70% head / 30% tail with an elision marker — last resort after json_budget | **yes** |

Profiles: `safe` (1–3, 5–6: never loses content), `balanced` (1–10),
`tight` (1–12, budget-aware), `auto` (**default** — sniffs the content:
JSON → `safe`, logs → `balanced`; a `--budget`/`--budget-tokens` always
escalates to `tight`).

\* elided content is replaced by a SHA-256 digest + exact byte count, so the
omission is explicit, not silent.

Inputs are CRLF-aware: a CRLF file comes back CRLF-consistent (markers
included), and piped/file reads never crash on Windows codepages. For
hundreds-of-megabytes logs, `shrink --stream` processes line batches with
bounded memory (line-local strategies only).

### Audit rules / 审计规则

`ctxtrim audit` scans untrusted text with deterministic heuristics (regex
only, no model calls): instruction-override phrasing, role hijacking,
spoofed system/chat-template tags (incl. fake `<system-reminder>`),
agent tool-call spoofing (`<tool_call>`, `<function_results>`), jailbreak
personas, cloud metadata endpoints, `curl … | sh` style exfiltration,
destructive commands, credential-shaped literals, hidden/bidi Unicode,
large encoded blobs. Every matching line is counted; findings carry
severity, line numbers and a hint. Lines may opt out with an inline
`ctxtrim:ignore[rule]` — suppressed hits stay visible in the report.
`--fail-on medium|high` sets the CI exit threshold. Full reference table
with false-positive notes: [SECURITY.md](SECURITY.md).
**Heuristics raise attention; they are not a security guarantee** — that
honesty is part of the design.

### Journal / 审计日志

`Journal` appends JSONL records where each record's SHA-256 covers the record
and the previous record's hash; appends are `fsync`ed. `verify()` walks the
whole chain and reports exactly which record was edited or removed;
`verify --stats` adds a kind histogram and time span. Stdlib only,
greppable, diffable.

## Security posture / 安全姿态

- **Zero runtime dependencies** — nothing to hijack in a supply chain; CI fails if `dependencies` stops being `[]`.
- **No network, no process spawning, no dynamic execution** — `eval/exec/compile/__import__/subprocess/socket/urllib/pickle/ctypes` are banned from `src/` and a dedicated test enforces it.
- **Deterministic transforms** — reviewed line by line; no model-in-the-loop rewriting of your content.
- **Opt-in safety gate** — `shrink --audit --max-risk N` refuses to emit high-risk output (exit 4) instead of feeding it to your agent.
- **Secrets hygiene** — `ctxtrim redact` turns credential-shaped literals into SHA-256 markers before logs travel anywhere.
- See [SECURITY.md](SECURITY.md) for the threat model, the full rule table and reporting policy.

## Comparison / 与同类项目的差异

| | proxies / runtimes (rtk, headroom…) | meme tools | **ctxtrim** |
|---|---|---|---|
| integration | binds to one agent/workflow | chat-only | **embeddable library + standalone CLI** |
| transform | varies, often model-assisted | lossy joke | **deterministic rules, per-rule trail** |
| reproducibility | not guaranteed | no | **same input → same output, tested** |
| injection auditing | no | no | **built-in heuristics** |
| tamper evidence | no | no | **hash-chained journal** |
| dependencies | many | varies | **zero (stdlib only)** |

Complementary, not competitive: use ctxtrim *inside* whatever harness you run.

## Requirements / 环境

Python 3.9 – 3.14, any OS. Nothing else.

## Roadmap / 路线图

- [x] MCP server wrapper (`ctxtrim serve`) exposing shrink/audit/split/verify/redact as tools, with protocol-version negotiation
- [x] Claude Code hook recipe ([docs/integrate.md](docs/integrate.md)) + agent-skill package ([skills/ctxtrim/SKILL.md](skills/ctxtrim/SKILL.md)) + zero-change adapter guides ([docs/adapters.md](docs/adapters.md))
- [x] redact command, audit suppressions & `--fail-on`, `--max-risk` gate (v0.2.0)
- [x] auto profile, CRLF awareness, `--stream`, `bench --check` gate, shell completions, `.ctxtrim.json` config (v0.2.0)
- [x] directory batch mode, `-o/--in-place`, structure-aware JSON budget cuts, weighted budget allocation, `demo` command (v0.3.0)
- [x] **zero-burden release**: `auto` by default (zero flags), token budgets (`--budget-tokens`), `ctxtrim init` scaffolder, single-file distribution (v0.4.0)
- [ ] pluggable custom strategies via entry points
- [ ] optional exact tokenization (real tokenizer adapters, still optional deps)
- [ ] `--report html` static audit report

## Contributing / 参与

PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Every PR runs the full
suite including the source-security self-audit.

## License / 协议

[MIT](LICENSE) — the most permissive mainstream license. Use it, fork it,
ship it.

## Acknowledgements / 致谢

The problem statement was validated by the 2025–2026 wave of context-cost
tools (rtk, headroom, context-mode, caveman & friends). ctxtrim takes the
idea to the library layer with determinism and auditability as first-class
citizens.
