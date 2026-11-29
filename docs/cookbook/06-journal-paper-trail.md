# 6. Keep a tamper-evident journal / 留一份防篡改流水

**Goal / 目标** — record every shrink with hashes, so that you can prove
later which text was fed to the model and that the record was not edited.

**You need / 准备** — `pip install ctxtrim`.

## Step 1 — record every shrink

`--journal FILE` appends one JSON line per run. Each record holds the
SHA-256 of its input and output, and a `hash` that covers the record *and*
the hash of the record before it:

```bash
$ for i in 1 2 3 4 5 6; do printf '\033[32m[INFO]\033[0m bundling 1024 modules\n'; done > build.log
$ printf '\033[33m[WARN]\033[0m slow import: left-pad (412ms)\n' >> build.log
$ printf '\033[31m[ERROR]\033[0m TS2307: cannot find module %s\n' "'left-pad'" "'left-pad'" >> build.log
$ printf 'npm ERR! code ELIFECYCLE\nnpm ERR! errno 1\n' >> build.log
$ ctxtrim shrink build.log -o small.log --journal ctxtrim.journal --quiet > /dev/null
$ ctxtrim shrink build.log -o small.log --journal ctxtrim.journal --quiet > /dev/null
$ wc -l ctxtrim.journal
```
```text
2 ctxtrim.journal
```

Exit code: **0**

This is what the two lines look like. `ts` is a UTC timestamp, and `hash` and
`prev_hash` cover it — those three differ on every run:

```bash
$ cat ctxtrim.journal
```
```text
{"extra":{"path":"build.log","ratio":0.4554},"hash":"d573ef3eda7d738d5c0a0cf8e08f863b7f442111a15c7a62b9856ca38f999fe5","input_sha256":"adee8600e3c96e91f4232a53ca85f23eb245a5723aea889cb7a606f46232dd63","kind":"shrink","output_sha256":"46cd791ad7df40c9d63b010f23a411c85f2d0c428368e99cf0761529f14468ca","params":{"budget":null,"budget_tokens":null,"profile":"auto"},"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1,"ts":"2026-11-29T21:36:03Z"}
{"extra":{"path":"build.log","ratio":0.4554},"hash":"9acd96e975c1726d4be2cca68e4abf869a3b0536746b43fb80e6e39694ef13a4","input_sha256":"adee8600e3c96e91f4232a53ca85f23eb245a5723aea889cb7a606f46232dd63","kind":"shrink","output_sha256":"46cd791ad7df40c9d63b010f23a411c85f2d0c428368e99cf0761529f14468ca","params":{"budget":null,"budget_tokens":null,"profile":"auto"},"prev_hash":"d573ef3eda7d738d5c0a0cf8e08f863b7f442111a15c7a62b9856ca38f999fe5","seq":2,"ts":"2026-11-29T21:36:03Z"}
```

`seq` counts from 1. The first record's `prev_hash` is 64 zeros; the second
record's is the first record's `hash`.

## Step 2 — verify

```bash
$ ctxtrim verify ctxtrim.journal --stats
```
```text
journal OK: 2 record(s)
kinds: shrink x2 | span: 2026-11-29T21:36:03Z .. 2026-11-29T21:36:03Z (seq 1-2)
```

Exit code: **0**

`--json` returns the verdict for scripts; add `--stats` for the histogram:

```bash
$ ctxtrim verify ctxtrim.journal --json
```
```text
{
  "ok": true,
  "records": 2,
  "broken_at": null,
  "reason": ""
}
```

Exit code: **0**

## Step 3 — the hashes check out by hand

`output_sha256` is the SHA-256 of what was written, `input_sha256` that of
what was read:

```bash
$ python -c "import hashlib; print(hashlib.sha256(open('small.log','rb').read()).hexdigest())"
$ python -c "import hashlib; print(hashlib.sha256(open('build.log','rb').read()).hexdigest())"
```
```text
46cd791ad7df40c9d63b010f23a411c85f2d0c428368e99cf0761529f14468ca
adee8600e3c96e91f4232a53ca85f23eb245a5723aea889cb7a606f46232dd63
```

Exit code: **0** — the same two digests the journal holds.

## Step 4 — what tampering looks like

Change one digit of the first record:

```bash
$ cp ctxtrim.journal edit.jsonl
$ sed -i 's/"ratio":0.4554/"ratio":0.9554/' edit.jsonl
$ ctxtrim verify edit.jsonl
```
```text
journal TAMPERED: 1 record(s) — broken at seq 1 (hash mismatch (record edited))
```

Exit code: **2** — verification stops at the first broken record.

Drop the first record and keep the second:

```bash
$ tail -n 1 ctxtrim.journal > middle.jsonl
$ ctxtrim verify middle.jsonl
```
```text
journal TAMPERED: 1 record(s) — broken at seq 2 (hash mismatch (record edited))
```

Exit code: **2** — record 2 no longer follows record 1's hash.

Swap the two records and it fails the same way, at seq 2.

## Honest limits / 诚实边界

- **A shortened journal passes.** Keep only the first record and the chain is
  intact:

```bash
$ head -n 1 ctxtrim.journal > tail.jsonl
$ ctxtrim verify tail.jsonl
```

```text
journal OK: 1 record(s)
```

  Exit code: **0** — the chain proves that no *retained* record was edited or
  reordered and that none was removed before the last one. It cannot know
  about records that were never there. To catch that, keep the latest `seq`
  and `hash` somewhere else — a CI variable, a signed tag, a second copy.
- **Anyone who can write the file can append valid records.** The chain is
  tamper-*evident*, not tamper-proof; mirror the journal to storage you
  control if that matters.
- `--stream` cannot write journal records and says so on stderr.

## Step 5 — the error you will meet

```bash
$ ctxtrim verify nosuch.jsonl
```
```text
error: no such file: nosuch.jsonl — check the path, or pipe text on stdin (or use '-')
```

Exit code: **3**

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | every record checks out |
| 2 | the chain is broken; the first broken record is named |
| 3 | the file cannot be read |
