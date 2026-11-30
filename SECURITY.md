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
5. **What ctxtrim prints *about* untrusted text is sanitized.** The
   `shrink --digest-only` card, the context shown by `audit --explain` and the
   message text in SARIF all pass through `sanitize_text()`: ANSI escapes and
   control characters are removed, invisible and bidi Unicode is shown as
   `\uXXXX` (never silently dropped), and long lines are cut only behind a
   visible marker. The shrunk text itself is content and is emitted as such.

## Audit rule reference / 审计规则参考

All rules are deterministic regexes over the input (no model calls). Every
matching line is counted; the report shows the first five line numbers.
`ctxtrim rules` prints this table (`--json` for machines); `audit --explain N`
lists every hit line of a finding with its context and the rule's regex.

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
| private-key-block | high | `-----BEGIN … PRIVATE KEY-----`, OpenSSH/PGP/PuTTY key material | docs that quote a key to explain the format |
| high-entropy-secret | medium | 30+-char token too random to be an identifier, no known credential prefix (entropy ≥ 4.4 bits/char with ≥ 2 digits, ≥ 5.0 without) | hashes, UUIDs and long random ids on purpose; data URIs, SRI hashes, `go.sum` lines, public keys and URLs are skipped |
| hidden-unicode | high | U+200B/200C/200D, bidi overrides U+202A–202E, U+2060, U+FEFF | legitimate CJK zero-width usage |
| encoded-blob | medium | base64/hex runs ≥200 chars | big legitimately-encoded payloads |
| unverified-source-fetch | medium | `curl https://…`, `wget -L …` | any download instruction |

**Custom rules / 自定义规则**: a `.ctxtrim-rules.json` can **add** rules —
never remove or weaken a built-in (a colliding id rejects the whole file).
Files are loaded from `~/.ctxtrim-rules.json` (automatic) and explicit
`--rules FILE` (repeatable); a rules file sitting in the directory being
audited is **not** loaded implicitly — audited content does not get to
choose which regexes run on your machine or which findings fail your CI.
Every regex passes a static complexity budget (bounded quantifiers, no
nesting or backreferences) so a hostile rule cannot become a ReDoS; a file
with any problem is ignored as a whole with a stderr warning, and
`audit --json`/`--sarif` carry `custom_rules` and `rules_warnings` so the
ignoring is loud. `--explain` sanitizes a custom regex before printing it.

**Suppression / 豁免**: append `ctxtrim:ignore` (all rules on that line) or
`ctxtrim:ignore[rule1,rule2]` (only those rules) to a line. Suppressed hits
are counted and reported (`--show-suppressed`) — suppression is never
silent, and it never touches the shrink pipeline.

**Exit codes**: `audit` exits 2 when any finding is at/above `--fail-on`
(default `high`) and 3 on bad input or conflicting flags. `audit --sarif`
emits the same findings as a SARIF 2.1.0 report for code-scanning tools —
`$schema` is a plain string and nothing is fetched, rule ids are
`ctxtrim/<rule>`, each hit line becomes a location, paths are percent-encoded;
the exit codes do not change. `shrink --audit --max-risk N` exits 4 and
suppresses the output when the 0–100 risk score exceeds N.

**Redaction / 脱敏**: `ctxtrim redact` replaces credential-shaped literals
with `[ctxtrim redacted sha256=<12 hex>]`. The digest lets you tell *which*
secret was removed and detect repeat occurrences without carrying the secret
itself. `redact --allow KEY` spares `key: value` pairs whose key is in the
list (one family per key: `api_key`, `api-key` and `apikey` are the same).
Well-known token shapes (`sk-…`, `ghp_…`, `github_pat_…`, `AKIA…`, `xox…`)
are never allowable, and a listed key that matched nothing is reported on
stderr and in `--json` — a typo cannot quietly widen the list.

**Untrusted framing / 不可信加框**: `shrink --wrap[=LABEL]` brackets the
output with `[ctxtrim untrusted begin LABEL sha256:… lines:N]` and
`[ctxtrim untrusted end LABEL]`. It is a label for the reader, not a
boundary: the body can still contain a forged end marker, and the frame does
not make the text safe. Labels you choose must not contain `ctxtrim` or
`untrusted` (exit 3); `[`, `]` and line breaks in a label are replaced.

## Journal integrity / 日志完整性

Each journal record's SHA-256 covers the record plus the previous record's
hash; `verify()` walks the whole chain and names the first record that was
edited, reordered, or that lost the record before it. Appends are `fsync`ed
so a crash cannot lose a record that was already reported. The chain proves
**tamper-evidence**, not authorship or completeness: anyone with write access
to the file can append new valid records, and a journal truncated at its end
still verifies. Mirror the journal to append-only storage you control, and
keep the latest `seq` and `hash` elsewhere, for stronger guarantees — since
0.6.0, `verify --expect-head SEQ/HASH` turns that stored head into a check:
a journal that no longer *ends* at the pinned head exits 2 (`head mismatch /
链头不符`, with expected and actual). Every `shrink --journal` run prints the
new head on stderr; `verify --stats` and `verify --json` (`head` field)
print it on demand. With `shrink --wrap --journal`, `output_sha256` is the
hash of the framed text and the body's hash is in `extra.body_sha256`.

## Supported versions / 支持版本

| version | supported |
|---|---|
| 0.6.x | ✅ |
| 0.5.x | security-fixes only |
| 0.4.x | security-fixes only |

## Reporting a vulnerability / 报告漏洞

Please open a GitHub issue marked `security` or contact the maintainers
directly. We aim to respond within 72 hours, will keep the report private
until a fix ships, and credit reporters in the release notes (opt-in).

For backdoor concerns: the entire `src/` is small enough to read in one
sitting (~3,700 lines), stdlib-only by enforced policy, and every release is
reproducible from source. We will never add network calls, obfuscation, or
install scripts (`setup.py` tricks are absent; `pyproject.toml` uses stock
setuptools with no build-time code).
