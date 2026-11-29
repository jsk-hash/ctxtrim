# 5. Redact secrets before sharing logs / 贴日志前脱敏

**Goal / 目标** — replace credential-shaped literals in a log with digest
markers before it leaves the machine, while keeping the look-alike
placeholders that are not secrets.

**You need / 准备** — `pip install ctxtrim`.

## Step 1 — redact a log

```bash
$ cat > crash.log <<'EOF'
Traceback (most recent call last):
  File "app.py", line 42, in connect
ConnectionError: db=prod user=app
config: api_key=ABCDEFGHIJKLMNOPQRSTUVWXYZ012345
config: api-key=abcdefghijklmnopqrstuvwxyz012345
config: password=CorrectHorseBatteryStaple99
config: secret=hunter2hunter2hunter2hunter2
token: ghp_abcdefghijklmnopqrstuvwxyz0123456789
EOF
$ cp crash.log original.log
$ cat crash.log | ctxtrim redact
```
```text
Traceback (most recent call last):
  File "app.py", line 42, in connect
ConnectionError: db=prod user=app
config: api_key=[ctxtrim redacted sha256=5d854a6bcae8]
config: api-key=[ctxtrim redacted sha256=653bb1245e82]
config: password=[ctxtrim redacted sha256=4c621b455d2a]
config: secret=[ctxtrim redacted sha256=2beebf19f95a]
token: [ctxtrim redacted sha256=03aafb028d53]
---
ctxtrim redact: 5 credential-shaped literal(s) replaced by sha256 markers
```

Exit code: **0** — redact reports on stderr and leaves the exit code at 0
whether or not anything was found.

What counts as credential-shaped:

- `key: value` or `key = value` where the key is one of `api_key`, `secret`,
  `token`, `passwd`, `password` (any case, `-` or `_` between words) and the
  value has 16 or more characters — or 8, when quoted;
- the well-known token shapes `sk-…`, `ghp_…`, `github_pat_…`, `AKIA…`,
  `xox…-…`, whatever they are called.

Each marker carries the first 12 hex digits of the value's SHA-256, so you
can tell which secret was removed and spot repeats without the secret ever
being written. `db=prod` and `user=app` stay: short values are not
credential-shaped.

## Step 2 — keep the placeholders that are not secrets

Test fixtures and local defaults are often long but harmless. `--allow KEY`
keeps `key: value` pairs whose key is named, and says so on stderr:

```bash
$ ctxtrim redact crash.log --allow password --quiet
```
```text
Traceback (most recent call last):
  File "app.py", line 42, in connect
ConnectionError: db=prod user=app
config: api_key=[ctxtrim redacted sha256=5d854a6bcae8]
config: api-key=[ctxtrim redacted sha256=653bb1245e82]
config: password=CorrectHorseBatteryStaple99
config: secret=[ctxtrim redacted sha256=2beebf19f95a]
token: [ctxtrim redacted sha256=03aafb028d53]
```

Exit code: **0**

Keys are matched as families, ignoring case and the separator between words.
`--allow api-key` therefore keeps both `api_key=` and `api-key=`:

```bash
$ ctxtrim redact crash.log --allow api-key
```
```text
Traceback (most recent call last):
  File "app.py", line 42, in connect
ConnectionError: db=prod user=app
config: api_key=ABCDEFGHIJKLMNOPQRSTUVWXYZ012345
config: api-key=abcdefghijklmnopqrstuvwxyz012345
config: password=[ctxtrim redacted sha256=4c621b455d2a]
config: secret=[ctxtrim redacted sha256=2beebf19f95a]
token: [ctxtrim redacted sha256=03aafb028d53]
---
ctxtrim redact: 2 occurrence(s) allow-listed by key(s): api-key (token shapes are never allowable)
---
ctxtrim redact: 3 credential-shaped literal(s) replaced by sha256 markers
```

Exit code: **0**

The note spells out the rule: only `key: value` shapes can be allow-listed.
The `token: ghp_…` line is still redacted, because token shapes are never
allowable — not even with `--allow token`.

A key that matched nothing is reported, so a typo can never quietly widen the
allow-list:

```bash
$ ctxtrim redact crash.log --allow apikeys
```
```text
ctxtrim warning: no key:value occurrence matched --allow key(s): apikeys
---
ctxtrim redact: 5 credential-shaped literal(s) replaced by sha256 markers
```

Exit code: **0** — nothing was allow-listed. In a script, read it from
`--json` instead of stderr:

```bash
$ ctxtrim redact crash.log --allow password,apikeys --json --quiet > redacted.json
$ python -c "import json; d=json.load(open('redacted.json')); print({k: d[k] for k in ('redacted', 'allowed', 'allow')}); print('unmatched:', d.get('unmatched_allow_keys'))"
```
```text
{'redacted': 4, 'allowed': 1, 'allow': ['password', 'apikeys']}
unmatched: ['apikeys']
```

Exit code: **0**

The report has `redacted`, `allowed`, `text`, `input_sha256` and
`output_sha256`; `allow` appears when `--allow` was given and
`unmatched_allow_keys` when one of its keys matched nothing.

## Step 3 — write the result

Nothing on disk changes unless you say so. `-o` writes a new file:

```bash
$ ctxtrim redact crash.log -o clean.log --quiet > /dev/null
$ cmp crash.log original.log && echo "crash.log untouched"
```
```text
crash.log untouched
```

Exit code: **0**

`--in-place` rewrites the file itself. Like `-o`, it still prints the result
to stdout:

```bash
$ ctxtrim redact crash.log --in-place --quiet > /dev/null
$ tail -n 4 crash.log
```
```text
config: api-key=[ctxtrim redacted sha256=653bb1245e82]
config: password=[ctxtrim redacted sha256=4c621b455d2a]
config: secret=[ctxtrim redacted sha256=2beebf19f95a]
token: [ctxtrim redacted sha256=03aafb028d53]
```

Exit code: **0**

In place cannot be undone. Keep the original, or run on a copy.

## Step 4 — the errors you will meet

```bash
$ ctxtrim redact crash.log --allow ','
```
```text
error: --allow needs at least one key name
```

Exit code: **3**

```bash
$ ctxtrim redact crash.log --compact
```
```text
error: --compact needs --json
```

Exit code: **2**

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | done — whether or not anything was redacted |
| 2 | `--compact` without `--json` |
| 3 | bad input: a missing file, an empty `--allow` |
