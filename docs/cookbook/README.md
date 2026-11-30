# ctxtrim cookbook / ctxtrim 食谱

Ten step-by-step recipes, one per page. Every command in them was run against
this repository's CLI and its output is reproduced as printed, exit codes
included. ctxtrim is deterministic, so you can reproduce each page byte for
byte (timestamps and temporary paths excepted).

Audit results are heuristics that raise attention; they are not a security
guarantee.

| # | Recipe / 食谱 | Use it when / 什么时候用 |
|---|---|---|
| 1 | [Shrink tool output before it reaches the model](01-hook-shrink-tool-output.md) | an agent harness reads large tool output |
| 2 | [Expose ctxtrim as MCP tools](02-mcp-server.md) | your client speaks MCP |
| 3 | [Gate a CI pipeline](03-ci-gate.md) | untrusted text or logs land in a repository |
| 4 | [Audit untrusted text](04-audit-untrusted-text.md) | a page, issue or log is about to reach a model |
| 5 | [Redact secrets before sharing logs](05-redact-before-sharing.md) | a log is about to be pasted or uploaded |
| 6 | [Keep a tamper-evident journal](06-journal-paper-trail.md) | you must prove later what was fed to the model |
| 7 | [Windows: GBK logs and CRLF line endings](07-windows-gbk-crlf.md) | files are not UTF-8, or not LF |
| 8 | [Batch a whole log directory](08-directory-batch.md) | many files at once |
| 9 | [Share one budget across outputs](09-split-budget.md) | several outputs must fit one context |
| 10 | [Explain, review and frame a shrink](10-explain-review-wrap.md) | you need to see what changed, or mark it untrusted |

## Conventions / 约定

- `$ command` is what you type; the block right after it is what was
  printed. Lines that follow a `---` separator go to stderr, the rest to
  stdout.
- `Exit code: N` is the process exit code of the command above it.
- Commands assume bash; recipe 7 also shows PowerShell, and
  [docs/powershell.md](../powershell.md) is the full PowerShell reference.
- `ctxtrim shrink` prints the shrunk text even when `-o` or `--in-place` is
  given. When exact bytes matter, take the file: `-o` and `--in-place` write
  exactly the shrunk text, and since 0.6.0 stdout is byte-exact too — LF
  stays LF, CRLF stays CRLF, nothing is appended (0.5.x translated `\n` to
  `\r\n` on Windows, corrupting a CRLF input to `\r\r\n` through a pipe).
  PowerShell's own `>` / `Out-File` still decode and re-encode what they
  capture; [docs/powershell.md](../powershell.md) shows when that matters.
- Nothing is printed after the content — stdout ends with the last byte of
  the text (0.5.x added one extra newline after content that already ended
  with one).
