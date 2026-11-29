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

## Supported versions / 支持版本

| version | supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability / 报告漏洞

Please open a GitHub issue marked `security` or contact the maintainers
directly. We aim to respond within 72 hours, will keep the report private
until a fix ships, and credit reporters in the release notes (opt-in).

For backdoor concerns: the entire `src/` is small enough to read in one
sitting (~600 lines), stdlib-only by enforced policy, and every release is
reproducible from source. We will never add network calls, obfuscation, or
install scripts (`setup.py` tricks are absent; `pyproject.toml` uses stock
setuptools with no build-time code).
