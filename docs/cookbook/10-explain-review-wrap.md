# 10. Explain, review and frame a shrink / 解释、审阅与加框

**Goal / 目标** — see which strategy did what, review the change as a diff,
and hand the result to a model marked as untrusted.

**You need / 准备** — `pip install ctxtrim`.

## Step 1 — a log with colour and repeats

```bash
$ for i in 1 2 3 4 5 6; do printf '\033[32m[INFO]\033[0m bundling 1024 modules\n'; done > build.log
$ printf '\033[33m[WARN]\033[0m slow import: left-pad (412ms)\n' >> build.log
$ printf '\033[31m[ERROR]\033[0m TS2307: cannot find module %s\n' "'left-pad'" "'left-pad'" >> build.log
$ printf 'npm ERR! code ELIFECYCLE\nnpm ERR! errno 1\n' >> build.log
$ cat -v build.log | head -n 3
```
```text
^[[32m[INFO]^[[0m bundling 1024 modules
^[[32m[INFO]^[[0m bundling 1024 modules
^[[32m[INFO]^[[0m bundling 1024 modules
```

Exit code: **0** — six colour-coded identical lines, then a warning, two
errors and two `npm ERR` lines: 426 bytes.

## Step 2 — why does it shrink?

```bash
$ ctxtrim why build.log
```
```text
ctxtrim why: build.log | pipeline replay of profile balanced (auto resolved) (numbers match shrink) | 426 chars
  ansi_strip       [text] HIT   426 -> 345             safe/balanced/tight
                   stripped 18 ANSI escape sequence(s)
  image_meta       [text] miss                         safe/balanced/tight
  blob_placeholder [text] miss                         safe/balanced/tight
  json_compact     [text] miss                         safe/balanced/tight
  xml_compact      [text] miss                         balanced/tight
  csv_trim         [text] miss                         balanced/tight
  url_trim         [text] miss                         balanced/tight
  log_dedupe       [line] HIT   345 -> 232             safe/balanced/tight
                   collapsed 5 duplicated line(s)
  ws_normalize     [line] miss                         safe/balanced/tight
  prefix_trim      [line] miss                         balanced/tight
  stack_collapse   [line] miss                         balanced/tight
  test_collapse    [line] miss                         balanced/tight
  diff_collapse    [line] miss                         balanced/tight
  path_fold        [line] miss                         balanced/tight
  hexdump_fold     [line] miss                         balanced/tight
  shape_dedupe     [line] miss                         balanced/tight
```

Exit code: **0**

One line per strategy of the profile, in pipeline order. `HIT` means it
changed the text; the note under it says how. The last column lists the
profiles the strategy belongs to. The profile grew in 0.6.0: `image_meta`,
`xml_compact`, `csv_trim`, `path_fold`, `hexdump_fold` and `shape_dedupe`
are new — none of them triggers on this log.

`why` replays the real pipeline — each strategy acts on what the previous one
left — so its numbers are exactly those `shrink --json` reports:

```bash
$ ctxtrim why build.log --json | python -c "import json,sys; [print(e['strategy'], e['before'], e['after']) for e in json.load(sys.stdin)['strategies'] if e['triggered']]"
$ ctxtrim shrink build.log --json --quiet | python -c "import json,sys; [print(s['strategy'], s['before'], s['after']) for s in json.load(sys.stdin)['steps']]"
```
```text
ansi_strip 426 345
log_dedupe 345 232
ansi_strip 426 345
log_dedupe 345 232
```

Exit code: **0**

`auto` picked `balanced` for this log and says so. For JSON it picks `safe`,
and only that profile's strategies are listed:

```bash
$ printf '{"ok": true, "count": 2, "rows": [{"id": 1}, {"id": 2}], "next": null, "warnings": []}\n' > tool.json
$ ctxtrim why tool.json
```
```text
ctxtrim why: tool.json | pipeline replay of profile safe (auto resolved) (numbers match shrink) | 87 chars
  ansi_strip       [text] miss                         safe/balanced/tight
  image_meta       [text] miss                         safe/balanced/tight
  blob_placeholder [text] miss                         safe/balanced/tight
  json_compact     [text] HIT   87 -> 48               safe/balanced/tight
                   JSON compacted (empty fields dropped, arrays/values trimmed)
  log_dedupe       [line] miss                         safe/balanced/tight
  ws_normalize     [line] miss                         safe/balanced/tight
```

Exit code: **0**

`--profile` and `--budget` let `why` replay any shrink call you have in mind:

```bash
$ ctxtrim why build.log --profile tight --budget 120
```
```text
ctxtrim why: build.log | pipeline replay of profile tight (numbers match shrink) | 426 chars
  ansi_strip       [text] HIT   426 -> 345             safe/balanced/tight
                   stripped 18 ANSI escape sequence(s)
  image_meta       [text] miss                         safe/balanced/tight
  blob_placeholder [text] miss                         safe/balanced/tight
  json_compact     [text] miss                         safe/balanced/tight
  xml_compact      [text] miss                         balanced/tight
  csv_trim         [text] miss                         balanced/tight
  url_trim         [text] miss                         balanced/tight
  log_dedupe       [line] HIT   345 -> 232             safe/balanced/tight
                   collapsed 5 duplicated line(s)
  ws_normalize     [line] miss                         safe/balanced/tight
  prefix_trim      [line] miss                         balanced/tight
  stack_collapse   [line] miss                         balanced/tight
  test_collapse    [line] miss                         balanced/tight
  diff_collapse    [line] miss                         balanced/tight
  path_fold        [line] miss                         balanced/tight
  hexdump_fold     [line] miss                         balanced/tight
  shape_dedupe     [line] miss                         balanced/tight
  json_budget      [text] miss                         tight
  head_tail        [text] HIT   232 -> 101             tight
                   truncated to budget (232 -> 101)
```

Exit code: **0** — with a budget of 120 characters the last-resort cut runs,
and `why` shows it before you use it.

`--all` asks a different question: what would *each* strategy do to the
original text on its own? Those are not pipeline numbers, and the header says
so:

```bash
$ ctxtrim why build.log --all
```
```text
ctxtrim why: build.log | all strategies, each judged independently against the original text (not pipeline numbers) | 426 chars
  ansi_strip       [text] HIT   426 -> 345             safe/balanced/tight
                   stripped 18 ANSI escape sequence(s)
  image_meta       [text] miss                         safe/balanced/tight
  blob_placeholder [text] miss                         safe/balanced/tight
  json_compact     [text] miss                         safe/balanced/tight
  xml_compact      [text] miss                         balanced/tight
  csv_trim         [text] miss                         balanced/tight
  url_trim         [text] miss                         balanced/tight
  json_budget      [text] miss                         tight
  head_tail        [text] miss                         tight
  log_dedupe       [line] HIT   426 -> 268             safe/balanced/tight
                   collapsed 5 duplicated line(s)
  ws_normalize     [line] miss                         safe/balanced/tight
  prefix_trim      [line] miss                         balanced/tight
  stack_collapse   [line] miss                         balanced/tight
  test_collapse    [line] miss                         balanced/tight
  diff_collapse    [line] miss                         balanced/tight
  path_fold        [line] miss                         balanced/tight
  hexdump_fold     [line] miss                         balanced/tight
  shape_dedupe     [line] HIT   426 -> 291             balanced/tight
                   folded 5 isomorphic line(s) in 1 run(s)
```

Exit code: **0** — judged on its own, the new `shape_dedupe` also folds this
log's six identical `INFO` lines (it normalizes literals first, so lines that
merely look alike collapse too); in the real pipeline `log_dedupe` gets them
first.

## Step 3 — turn one strategy off

`--skip NAME[,NAME]` takes a strategy out of the pipeline, on `shrink` and on
`why`. The legal names are the eighteen strategies `why` lists:

```bash
$ ctxtrim shrink build.log --skip log_dedupe --quiet
```
```text
[INFO] bundling 1024 modules
[ctxtrim similar x6 (lines 1-6, only literals differ)]
[WARN] slow import: left-pad (412ms)
[ERROR] TS2307: cannot find module 'left-pad'
[ERROR] TS2307: cannot find module 'left-pad'
npm ERR! code ELIFECYCLE
npm ERR! errno 1
```

Exit code: **0** — the colour codes are gone, and the six repeats survive as
one line: with `log_dedupe` out of the way, the newer `shape_dedupe` folds
them (in 0.5.x the repeats stayed as six raw lines).

`why` shows a skipped strategy as `miss`; its JSON lists it under `skipped`:

```bash
$ ctxtrim why build.log --skip log_dedupe
```
```text
ctxtrim why: build.log | pipeline replay of profile balanced (auto resolved) (numbers match shrink) | 426 chars
  ansi_strip       [text] HIT   426 -> 345             safe/balanced/tight
                   stripped 18 ANSI escape sequence(s)
  image_meta       [text] miss                         safe/balanced/tight
  blob_placeholder [text] miss                         safe/balanced/tight
  json_compact     [text] miss                         safe/balanced/tight
  xml_compact      [text] miss                         balanced/tight
  csv_trim         [text] miss                         balanced/tight
  url_trim         [text] miss                         balanced/tight
  log_dedupe       [line] miss                         safe/balanced/tight
  ws_normalize     [line] miss                         safe/balanced/tight
  prefix_trim      [line] miss                         balanced/tight
  stack_collapse   [line] miss                         balanced/tight
  test_collapse    [line] miss                         balanced/tight
  diff_collapse    [line] miss                         balanced/tight
  path_fold        [line] miss                         balanced/tight
  hexdump_fold     [line] miss                         balanced/tight
  shape_dedupe     [line] HIT   345 -> 255             balanced/tight
                   folded 5 isomorphic line(s) in 1 run(s)
```

Exit code: **0**

An unknown name is an error, and the message lists the legal ones:

```bash
$ ctxtrim shrink build.log --skip nope
```
```text
error: unknown strategy: nope (valid: ansi_strip, image_meta, blob_placeholder, json_compact, xml_compact, csv_trim, url_trim, json_budget, head_tail, log_dedupe, ws_normalize, prefix_trim, stack_collapse, test_collapse, diff_collapse, path_fold, hexdump_fold, shape_dedupe)
```

Exit code: **3**

## Step 4 — review the change as a diff

`--diff` prints a unified diff, two lines of context, of the text before and
after:

```bash
$ ctxtrim shrink build.log --diff --quiet | python -c "import sys; [print(l.rstrip().replace(chr(27), 'ESC')) for l in sys.stdin]"
```
```text
--- original
+++ shrunk
@@ -1,11 +1,7 @@
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[32m[INFO]ESC[0m bundling 1024 modules
-ESC[33m[WARN]ESC[0m slow import: left-pad (412ms)
-ESC[31m[ERROR]ESC[0m TS2307: cannot find module 'left-pad'
-ESC[31m[ERROR]ESC[0m TS2307: cannot find module 'left-pad'
+[INFO] bundling 1024 modules
+[ctxtrim repeat x6 (lines 1-6)]
+[WARN] slow import: left-pad (412ms)
+[ERROR] TS2307: cannot find module 'left-pad'
+[ERROR] TS2307: cannot find module 'left-pad'
 npm ERR! code ELIFECYCLE
 npm ERR! errno 1
```

Exit code: **0**

The one-liner only makes the escape byte visible as `ESC`: the `-` lines
still carry the colour codes of the original, invisible on a colour terminal
— which is exactly what makes them easy to miss.

Limits of `--diff`:

- It needs the whole text in memory. Over 2 MB or 50,000 lines it exits 3
  and suggests `--preview`.
- It cannot be combined with `--json`, `--wrap`, `-o` or `--in-place`:

```bash
$ ctxtrim shrink build.log --diff --json
```
```text
error: --diff cannot be combined with --json
```

Exit code: **3**

## Step 5 — just the essentials

`--digest-only` replaces the text with a fixed-shape card — what it is, how
big, its digest, and where the errors are:

```bash
$ ctxtrim shrink build.log --digest-only
```
```text
kind: text | 426 chars | 11 lines | ~107 tokens | sha256:adee8600e3c96e91
errors: 2 matching line(s), last 2:
  L8: [ERROR] TS2307: cannot find module 'left-pad'
  L9: [ERROR] TS2307: cannot find module 'left-pad'
```

Exit code: **0**

The card is the same every time for the same input. Error lines are cleaned —
no colour codes, no control characters — and cut at 200 characters each.
`kind` is sniffed as `text`, `json`, `ndjson` or `diff`. `--json` returns the
card as an object:

```bash
$ ctxtrim shrink build.log --digest-only --json
```
```text
{
  "kind": "text",
  "chars": 426,
  "lines": 11,
  "tokens": 107,
  "sha256_16": "adee8600e3c96e91",
  "error_count": 2,
  "errors": [
    {
      "line": 8,
      "text": "[ERROR] TS2307: cannot find module 'left-pad'"
    },
    {
      "line": 9,
      "text": "[ERROR] TS2307: cannot find module 'left-pad'"
    }
  ]
}
```

Exit code: **0**

`--digest-only` cannot be combined with `--preview`, `--stats-only`, `-o`,
`--in-place` or `--wrap`; each combination exits 3.

## Step 6 — frame the result as untrusted

`--wrap` puts a begin and an end marker around the shrunk text. The begin
marker carries a label, the body's digest prefix and its line count:

```bash
$ ctxtrim shrink build.log --wrap --quiet
```
```text
[ctxtrim untrusted begin build.log sha256:46cd791ad7df40c9 lines:7]
[INFO] bundling 1024 modules
[ctxtrim repeat x6 (lines 1-6)]
[WARN] slow import: left-pad (412ms)
[ERROR] TS2307: cannot find module 'left-pad'
[ERROR] TS2307: cannot find module 'left-pad'
npm ERR! code ELIFECYCLE
npm ERR! errno 1
[ctxtrim untrusted end build.log]
```

Exit code: **0**

The label defaults to the input path — `<stdin>` for piped input.
`--wrap=LABEL` chooses your own:

```bash
$ ctxtrim shrink build.log --wrap=deployment.log -o framed.txt --quiet > /dev/null
$ head -n 1 framed.txt
$ tail -n 1 framed.txt
```
```text
[ctxtrim untrusted begin deployment.log sha256:46cd791ad7df40c9 lines:7]
[ctxtrim untrusted end deployment.log]
```

Exit code: **0**

The frame is part of what `-o` writes and of what a journal records. With
`--journal`, `output_sha256` is the hash of the *framed* text and the body's
hash moves to `extra.body_sha256`:

```bash
$ ctxtrim shrink build.log --wrap -o framed.txt --journal wrap.journal --quiet > /dev/null
$ python -c "import json; r=json.loads(open('wrap.journal').readline()); print('output_sha256', r['output_sha256'][:16]); print('body_sha256 ', r['extra']['body_sha256'][:16])"
```
```text
output_sha256 cd643e2ed2f0585e
body_sha256  46cd791ad7df40c9
```

Exit code: **0** — the first is the hash of `framed.txt`, the second that of
the text between the markers.

What the frame does and does not do:

- It tells the model where untrusted text starts and ends. It cannot stop the
  body itself from containing a forged end marker — treat it as a label, not
  as a boundary.
- A default label taken from a path that contains those words is neutralised
  instead of refused: `ctxtrim-logs/build.log` becomes
  `ctx_trim-logs/build.log`. `[`, `]` and line breaks in any label are
  replaced by `_`.
- `--wrap` cannot be combined with `--json`, `--digest-only` or `--diff`
  (exit 3), and it is single-file only.

A label you choose yourself must not carry the marker's own words, because it
would read like a forged marker:

```bash
$ ctxtrim shrink build.log --wrap=untrusted-output
```
```text
error: --wrap LABEL must not contain 'ctxtrim' or 'untrusted' (it would collide with the marker namespace)
```

Exit code: **3**

## Step 7 — one-line JSON

With `--json`, `--compact` puts a report on a single line with exactly the
same data — the form to use when reports themselves end up in a log:

```bash
$ ctxtrim shrink build.log --json --compact --quiet > shrink.json
$ wc -l shrink.json
$ python -c "import json; print(sorted(json.load(open('shrink.json'))))"
```
```text
1 shrink.json
['ctxtrim_version', 'est_tokens_in', 'est_tokens_out', 'final_chars', 'input_sha256', 'original_chars', 'output_sha256', 'path', 'profile', 'ratio', 'steps', 'text']
```

Exit code: **0**

The same flag exists on `audit`, `why`, `redact`, `rules` and directory
batches, and on `audit --sarif`. Without `--json` (or `--sarif`) it is an
error:

```bash
$ ctxtrim shrink build.log --compact
```
```text
error: --compact needs --json
```

Exit code: **2**

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | report printed |
| 2 | `--compact` without `--json` |
| 3 | unknown strategy, conflicting flags, a bad `--wrap` label, input too large for `--diff` |
