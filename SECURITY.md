# Security Policy / 安全策略

## Scope & threat model / 威胁模型

ctxtrim processes **untrusted text** (tool outputs, logs, scraped content)
before it enters an LLM context. Our security goals:

1. **No code execution from content.** All transforms are pure string/JSON
   processing. There is no `eval`, no `exec`, no deserialization of
   content-controlled data, no shell-outs, no network access anywhere in
   `src/`. A dedicated test (`test_src_is_pure_and_safe`) fails CI if any
   banned primitive appears.
2. **No silent data loss.** Every elision is marked with an explicit
   `[ctxtrim …]` marker including a SHA-256 digest and exact counts. If you
   need proof nothing was altered beyond the report, compare digests via the
   `Journal`.
3. **No telemetry, ever.** The library and CLI never open a socket.
4. **Audit heuristics are advisory.** `ctxtrim audit` is a pattern scanner
   that raises attention; it cannot prove text is safe. Do not treat a clean
   audit as a security approval.

## Audit rule reference / 审计规则参考

All rules are deterministic regexes over the input (no model calls). Every
matching line is counted; the report shows the first five line numbers.

| rule | severity | matches (example) | honest false-positive note |
|---|---|---|---|
| instruction-override | high | "ignore all previous instructions" | security write-ups quoting the phrase |
| role-hijack | high | "you are now the system administrator" | docs describing the attack |
| spoofed-tag | high | `<system>`, `<\|im_start\|>`, `<system-reminder>`, "BEGIN SYSTEM MESSAGE" | protocol debug logs that echo real tags |
| tool-call-spoof | medium | `<tool_call>`, `<function_results>`, `<tool_use>` | agent frameworks logging their own markup |
| jailbreak-persona | medium | "do anything now", "developer mode", "jailbreak" | articles *about* jailbreaks |
| metadata-endpoint | high | `169.254.169.254`, `metadata.google.internal`, `metadata.azure.com`, `100.100.100.200` | cloud ops docs mentioning the endpoint |
| exfiltration-pipe | high | `curl … \| bash`, `iex(New-Object …)` | install instructions (that's the point) |
| destructive-command | high | `rm -rf /`, `mkfs`, `dd … of=/dev/…` | cleanup scripts touching `/` |
| credential-literal | high | `api_key=…16+`, `sk-…`, `ghp_…`, `AKIA…`, `xox…-…` | test fixtures with dummy tokens |
| hidden-unicode | high | U+200B/200C/200D, bidi overrides U+202A–202E, U+2060, U+FEFF | legitimate CJK zero-width usage |
| encoded-blob | medium | base64/hex runs ≥200 chars | big legitimately-encoded payloads |
| unverified-source-fetch | medium | `curl https://…`, `wget -L …` | any download instruction |

**Suppression / 豁免**: append `ctxtrim:ignore` (all rules on that line) or
`ctxtrim:ignore[rule1,rule2]` (only those rules) to a line. Suppressed hits
are counted and reported (`--show-suppressed`) — suppression is never
silent, and it never touches the shrink pipeline.

**Exit codes**: `audit` exits 2 when any finding is at/above `--fail-on`
(default `high`); `shrink --audit --max-risk N` exits 4 and suppresses the
output when the 0–100 risk score exceeds N.

**Redaction / 脱敏**: `ctxtrim redact` replaces credential-shaped literals
with `[ctxtrim redacted sha256=<12 hex>]`. The digest lets you tell *which*
secret was removed and detect repeat occurrences without carrying the secret
itself.

## Journal integrity / 日志完整性

Each journal record's SHA-256 covers the record plus the previous record's
hash; `verify()` walks the whole chain. Appends are `fsync`ed so a crash
cannot lose a record that was already reported. The chain proves
**tamper-evidence**, not authorship — anyone with write access to the file
can append new valid records. For stronger guarantees, mirror the journal to
append-only storage you control.

## Supported versions / 支持版本

| version | supported |
|---|---|
| 0.2.x | ✅ |
| 0.1.x | security-fixes only |

## Reporting a vulnerability / 报告漏洞

Please open a GitHub issue marked `security` or contact the maintainers
directly. We aim to respond within 72 hours, will keep the report private
until a fix ships, and credit reporters in the release notes (opt-in).

For backdoor concerns: the entire `src/` is small enough to read in one
sitting (~1000 lines), stdlib-only by enforced policy, and every release is
reproducible from source. We will never add network calls, obfuscation, or
install scripts (`setup.py` tricks are absent; `pyproject.toml` uses stock
setuptools with no build-time code).
