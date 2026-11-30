# 8. Batch a whole log directory / 目录批处理

**Goal / 目标** — measure, then optionally rewrite, every log under a
directory — with one command, in a deterministic order, without touching
files you did not ask for.

**You need / 准备** — `pip install ctxtrim`.

## Step 1 — a directory of logs

```bash
$ mkdir -p logs/sub
$ python - <<'PY'
with open("logs/app.log", "w", encoding="utf-8", newline="\n") as fh:
    for _ in range(4):
        fh.write("[INFO] heartbeat ok\n")
    fh.write("[ERROR] disk full\n")
with open("logs/debug.txt", "w", encoding="utf-8", newline="\n") as fh:
    for _ in range(4):
        fh.write("debug tick 42\n")
with open("logs/sub/trace.log", "w", encoding="utf-8", newline="\n") as fh:
    fh.write("step one\nstep two\n")
with open("logs/huge.log", "w", encoding="utf-8", newline="\n") as fh:
    fh.write("x" * 300000)
PY
```

Four files in three formats, one of them far too large to bother with.

## Step 2 — report only

`shrink` on a directory is a report. Nothing is written unless you add
`--in-place` or `--out-dir`. `--max-mb` is 20 by default; it is set to 0.1
here so that the size cap shows up:

```bash
$ ctxtrim shrink logs/ --ext log,txt --max-mb 0.1
```
```text
file                                          orig   ctxtrim    saved
---------------------------------------------------------------------
app.log                                         98        70    28.6%
debug.txt                                       56        46    17.9%
sub/trace.log                                   18        18     0.0%
---------------------------------------------------------------------
total: 172 -> 134 chars (22.1% saved) across 3 file(s)
---
ctxtrim: skipped huge.log (> 0.1 MB)
ctxtrim: report only (add --in-place or --out-dir DIR to write) | auto
```

Exit code: **0**

What the walk does on its own:

- only files ending in one of the `--ext` suffixes (case-insensitive);
- dot-files and dot-directories are skipped;
- subdirectories are walked, and paths are listed relative to the root;
- files above `--max-mb` are skipped and named on stderr;
- order is sorted, so two runs list the same files in the same order.

`--stats-only` prints just the total; `--quiet` drops the last line:

```bash
$ ctxtrim shrink logs/ --ext log,txt --max-mb 0.1 --stats-only
```
```text
---------------------------------------------------------------------
total: 172 -> 134 chars (22.1% saved) across 3 file(s)
---
ctxtrim: skipped huge.log (> 0.1 MB)
ctxtrim: report only (add --in-place or --out-dir DIR to write) | auto
```

Exit code: **0**

## Step 3 — leave some files out on purpose

A `.ctxtrimignore` in the root works like a small `.gitignore`: one pattern
per line, matched against the relative path or the file name; a trailing `/`
ignores everything under a directory.

```bash
$ printf 'debug.txt\n' > logs/.ctxtrimignore
$ ctxtrim shrink logs/ --ext log,txt --max-mb 0.1 --quiet
```
```text
file                                          orig   ctxtrim    saved
---------------------------------------------------------------------
app.log                                         98        70    28.6%
sub/trace.log                                   18        18     0.0%
---------------------------------------------------------------------
total: 116 -> 88 chars (24.1% saved) across 2 file(s)
---
ctxtrim: skipped huge.log (> 0.1 MB)
```

Exit code: **0**

## Step 4 — write compressed copies

`--out-dir` mirrors the tree into another directory and leaves the originals
alone. The target has to exist:

```bash
$ rm logs/.ctxtrimignore
$ mkdir clean
$ ctxtrim shrink logs/ --ext log --max-mb 0.1 --out-dir clean
```
```text
file                                          orig   ctxtrim    saved
---------------------------------------------------------------------
app.log                                         98        70    28.6%
sub/trace.log                                   18        18     0.0%
---------------------------------------------------------------------
total: 116 -> 88 chars (24.1% saved) across 2 file(s)
---
ctxtrim: skipped huge.log (> 0.1 MB)
ctxtrim: wrote compressed copies to clean | auto
```

Exit code: **0**

```bash
$ find clean -type f | sort
$ cat clean/app.log
```
```text
clean/app.log
clean/sub/trace.log
[INFO] heartbeat ok
[ctxtrim repeat x4 (lines 1-4)]
[ERROR] disk full
```

## Step 5 — rewrite in place

`--in-place` overwrites the matched files. Do it on a copy, or make sure the
directory is expendable — there is no undo:

```bash
$ ctxtrim shrink logs/ --ext txt --max-mb 0.1 --in-place
```
```text
file                                          orig   ctxtrim    saved
---------------------------------------------------------------------
debug.txt                                       56        46    17.9%
---------------------------------------------------------------------
total: 56 -> 46 chars (17.9% saved) across 1 file(s)
---
ctxtrim: rewrote 1 file(s) in place | auto
```

Exit code: **0**

```bash
$ cat logs/debug.txt
```
```text
debug tick 42
[ctxtrim repeat x4 (lines 1-4)]
```

## Step 6 — a record per file

`--journal` writes one record per file, each with the file's relative path:

```bash
$ ctxtrim shrink logs/ --ext log --max-mb 0.1 --journal batch.journal --quiet > /dev/null
$ ctxtrim verify batch.journal --stats
```
```text
journal OK: 2 record(s) | head 2/9f1fc48bd82bae0d703702d9252d1e46c0487b651110e0b06da2f83d4af9c058
kinds: shrink x2 | span: 2026-11-30T19:41:17Z .. 2026-11-30T19:41:17Z (seq 1-2)
```

Exit code: **0** — the timestamps are those of the run, and the `head` is
the chain tip you can pin with `verify --expect-head` (recipe 6).

## Step 7 — machine-readable report, and what the mode refuses

`--json` returns the same table as one object — `root`, `files` (path, sizes,
ratio and the per-strategy `steps`), the totals, and the profile:

```bash
$ ctxtrim shrink logs/ --ext log --max-mb 0.1 --quiet --json > dir.json
$ python -c "import json; d=json.load(open('dir.json')); print(list(d)); print(d['files'][0])"
```
```text
['root', 'files', 'original_chars', 'final_chars', 'profile', 'ctxtrim_version']
{'path': 'app.log', 'original_chars': 98, 'final_chars': 70, 'ratio': 0.2857, 'steps': [{'strategy': 'log_dedupe', 'before': 98, 'after': 70, 'note': 'collapsed 3 duplicated line(s)'}]}
```

Exit code: **0**

`--json --compact` puts it on one line.

The single-file views need the whole text of one input, so directory mode
refuses them instead of ignoring them:

```bash
$ ctxtrim shrink logs/ --ext log --max-mb 0.1 --digest-only
```
```text
error: --digest-only is single-file only; directory batching does not support it
```

Exit code: **3** — the same for `--diff` and `--wrap`. `-o FILE` is refused
too: `error: -o/--out expects a single file; directory mode uses --out-dir DIR`.

A suffix nothing matches is not an error:

```bash
$ ctxtrim shrink logs/ --ext nomatch
```
```text
no matching files under logs/ (hint: --ext log,txt,json)
```

Exit code: **0**

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | report written (and files written, if asked) |
| 3 | a single-file flag on a directory, a missing `--out-dir` target, a missing directory |
