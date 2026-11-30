# 7. Windows: GBK logs and CRLF line endings / Windows：GBK 日志与 CRLF 行尾

**Goal / 目标** — shrink, audit and redact files that are not UTF-8, and keep
line endings intact on the way out.

**You need / 准备** — `pip install ctxtrim`; PowerShell for the last step.

## Step 1 — a log in GBK

Plenty of tools on Chinese Windows still write GBK (code page 936) with CRLF
line endings:

```bash
$ python - <<'PY'
lines = ["[错误] 数据库连接失败：用户 'app' 被拒绝 (1045)",
         "[信息] 正在重试 1/3", "[信息] 正在重试 2/3", "[信息] 正在重试 3/3",
         "[致命] 放弃：连接超时 30s"]
with open("gbk.log", "w", encoding="gbk", newline="\r\n") as fh:
    fh.write("\n".join(lines) + "\n")
PY
$ python -c "print(open('gbk.log','rb').read()[:24])"
```
```text
b'[\xb4\xed\xce\xf3] \xca\xfd\xbe\xdd\xbf\xe2\xc1\xac\xbd\xd3\xca\xa7\xb0\xdc\xa3\xba\xd3'
```

Exit code: **0** — two bytes per Chinese character, no UTF-8 in sight.

## Step 2 — what happens without `--encoding`

ctxtrim reads UTF-8 by default. It never crashes on other bytes: everything
it cannot decode becomes U+FFFD, so the Chinese text turns into mojibake:

```bash
$ ctxtrim shrink gbk.log --quiet | python -c "import sys; t=sys.stdin.buffer.read().decode('utf-8'); print(len(t), 'characters,', t.count(chr(0xfffd)), 'of them U+FFFD')"
```
```text
129 characters, 64 of them U+FFFD
```

Exit code: **0** — nothing crashed, but more than half of the text is gone:
each Chinese character was two bytes that make no sense in UTF-8.

## Step 3 — decode it explicitly

`--encoding CODEC` is an opt-in transcode of the input. It works for files
and stdin, on `shrink`, `audit`, `redact` and `why`:

```bash
$ ctxtrim shrink gbk.log --encoding gbk --quiet
```
```text
[错误] 数据库连接失败：用户 'app' 被拒绝 (1045)
[信息] 正在重试 1/3
[信息] 正在重试 2/3
[信息] 正在重试 3/3
[致命] 放弃：连接超时 30s
```

Exit code: **0**

From stdin, with the raw bytes piped in:

```bash
$ python -c "import sys; sys.stdout.buffer.write(open('gbk.log','rb').read())" | ctxtrim shrink - --encoding gbk --quiet
```
```text
[错误] 数据库连接失败：用户 'app' 被拒绝 (1045)
[信息] 正在重试 1/3
[信息] 正在重试 2/3
[信息] 正在重试 3/3
[致命] 放弃：连接超时 30s
```

Exit code: **0**

The reports record which codec was used:

```bash
$ ctxtrim audit gbk.log --encoding gbk --json
```
```text
{
  "path": "gbk.log",
  "risk_score": 0,
  "risk_label": "clean",
  "findings": [],
  "suppressed_hits": 0,
  "encoding": "gbk"
}
```

Exit code: **0**

## Step 4 — writing back is always UTF-8

`-o` and `--in-place` write UTF-8 whatever the input encoding was, and say
so on stderr:

```bash
$ ctxtrim shrink gbk.log --encoding gbk -o utf8.log > /dev/null
```
```text
ctxtrim: decoded as gbk — written back as UTF-8
ctxtrim: wrote -> utf8.log
---
ctxtrim: 97 -> 97 chars (0.0% saved, ~55 -> 55 tokens, 0 strategies) | steps: 
```

Exit code: **0** — nothing triggered for this log, so the ratio is exactly
0.0; the `\r` of the CRLF endings counts toward `original_chars` in reports,
on the same scale as `final_chars`.

Same text, now UTF-8, and still CRLF:

```bash
$ python -c "b=open('utf8.log','rb').read(); print(b[:24]); print(b[-6:])"
```
```text
b'[\xe9\x94\x99\xe8\xaf\xaf] \xe6\x95\xb0\xe6\x8d\xae\xe5\xba\x93\xe8\xbf\x9e\xe6\x8e\xa5'
b' 30s\r\n'
```

Exit code: **0**

`--quiet` hides the notice. Keep it on for `--in-place`: that one rewrites
your original file in a different encoding.

## Step 5 — only text codecs are accepted

Byte transforms such as `base64`, `hex`, `rot13`, `zlib` or `uu` are codecs
to Python but not to ctxtrim; they are refused rather than misapplied:

```bash
$ ctxtrim shrink gbk.log --encoding base64
```
```text
error: --encoding must be a text codec, not a bytes transform: base64
```

Exit code: **3**

```bash
$ ctxtrim shrink gbk.log --encoding nope
```
```text
error: unknown --encoding codec: nope
```

Exit code: **3**

## Step 6 — CRLF line endings

Line endings are kept. A CRLF input written with `-o` comes back CRLF:

```bash
$ python -c "open('crlf.txt','w',newline='').write('a\r\nb\r\n')"
$ ctxtrim shrink crlf.txt --quiet -o crlf.out
$ python -c "print(open('crlf.out','rb').read())"
```
```text
b'a\r\nb\r\n'
```

Exit code: **0**

Since 0.6.0 stdout is byte-exact too, not just files: CRLF passes a pipe or
a redirect unchanged, LF stays LF, and no trailing newline is appended.
Check the redirect with a hex eye:

```bash
$ ctxtrim shrink crlf.txt --quiet > redirected.txt
$ python -c "print(open('redirected.txt','rb').read())"
```
```text
b'a\r\nb\r\n'
```

Exit code: **0** — in 0.5.x this same redirect produced `b'a\r\r\nb\r\r\n'`
on Windows, because stdout was a translating text stream. `-o` and
`--in-place` were byte-exact before and still are. One redirect still lies:
PowerShell's own `>` / `Out-File` decode the bytes and re-encode them
(UTF-16 by default) — see [docs/powershell.md](../powershell.md) for the
PowerShell-specific cases.

## Step 7 — the same in PowerShell

```powershell
PS> [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
PS> $env:PYTHONIOENCODING = "utf-8"
PS> python -m ctxtrim shrink gbk.log --encoding gbk --quiet
[错误] 数据库连接失败：用户 'app' 被拒绝 (1045)
[信息] 正在重试 1/3
[信息] 正在重试 2/3
[信息] 正在重试 3/3
[致命] 放弃：连接超时 30s
PS> function ctx { $input | ctxtrim shrink - --budget-tokens 2000 --quiet }
PS> 1..6 | ForEach-Object { "[INFO] bundling 1024 modules" } | ctx
[INFO] bundling 1024 modules
[ctxtrim repeat x6 (lines 1-6)]
```

The first two lines were set before this session was recorded: they tell
the console and Python to use UTF-8. Whether you need them depends on your
console's code page. The `ctx` function is what `ctxtrim init --for shell`
prints for PowerShell.

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | read, transcoded, written |
| 3 | unknown codec, or a codec that is not a text encoding |
