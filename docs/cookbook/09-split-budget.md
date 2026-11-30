# 9. Share one budget across outputs / 多份输出共享预算

**Goal / 目标** — when several tool outputs have to fit into one context
window, give each one a fair share instead of guessing.

**You need / 准备** — `pip install ctxtrim`.

## Step 1 — measure what each output wants

Two outputs: a build log and a JSON response.

```bash
$ for i in 1 2 3 4 5 6; do printf '\033[32m[INFO]\033[0m bundling 1024 modules\n'; done > build.log
$ printf '\033[33m[WARN]\033[0m slow import: left-pad (412ms)\n' >> build.log
$ printf '\033[31m[ERROR]\033[0m TS2307: cannot find module %s\n' "'left-pad'" "'left-pad'" >> build.log
$ printf 'npm ERR! code ELIFECYCLE\nnpm ERR! errno 1\n' >> build.log
$ cat > db.json <<'EOF'
{"rows": [{"id": 1, "name": "alice", "email": null, "tags": []},
          {"id": 2, "name": "bob", "email": null, "tags": []},
          {"id": 3, "name": "carol", "email": null, "tags": []}],
 "count": 3, "next": null, "warnings": []}
EOF
$ wc -c build.log db.json
```
```text
426 build.log
237 db.json
663 total
```

Together they want 663 characters; say only 600 are available.

## Step 2 — split the budget

`split` takes a name per item, one `--need FILE` per item (its length is what
the item wants), and the total. It prints a budget per name, tab-separated:

```bash
$ ctxtrim split --names build,db --need build.log --need db.json --total 600
```
```text
build	372
db	228
```

Exit code: **0**

How the numbers come about:

- An item that fits gets everything it wants. Here neither does.
- Every item is guaranteed a floor of 200 characters.
- What is left is shared in proportion to how much each item still wants:
  the log is 226 over its floor, the JSON 37, so the log gets most of the
  remaining 200.

The budgets always add up to at most the total, and the same inputs always
give the same budgets.

```bash
$ ctxtrim split --names build,db --need build.log --need db.json --total 400
```
```text
build	200
db	200
```

Exit code: **0** — with 400 available there is nothing left after the two
floors.

`--json` returns the same mapping as an object:

```bash
$ ctxtrim split --names build,db --need build.log --need db.json --total 600 --json
```
```text
{
  "build": 372,
  "db": 228
}
```

Exit code: **0**

Names and `--need` files are paired in order — give exactly one file per
name. More names than files is refused instead of guessing (exit 3, and the
extra names are pointed at):

```bash
$ ctxtrim split --names build,db,extra --need build.log --need db.json --total 600
```
```text
error: --names lists 3 name(s) but only 2 --need file(s) were given; extra name(s): extra — add one --need per name, or remove them
```

Exit code: **3** — fewer names than files keeps the 0.5.x pairing behavior
(extras are ignored).

## Step 3 — shrink each output to its budget

A budget turns the numbers into a command per item:

```bash
$ ctxtrim shrink build.log --budget 372 --stats-only --quiet
$ ctxtrim shrink db.json --budget 228 --stats-only --quiet
```
```text
426 -> 232 chars (45.5% saved, ~107 -> 58 tokens, 2 strategies)
237 -> 90 chars (62.0% saved, ~60 -> 23 tokens, 1 strategies)
```

Exit code: **0**

Both came in under budget without the lossy last-resort cut. The JSON is
still JSON — for JSON input the budget is met by dropping empty fields and
trimming arrays and long values, not by cutting bytes:

```bash
$ ctxtrim shrink db.json --budget 228 --quiet
```
```text
{"rows":[{"id":1,"name":"alice"},{"id":2,"name":"bob"},{"id":3,"name":"carol"}],"count":3}
```

Exit code: **0** — `next` and `warnings` were empty and are gone, every row is
still there.

## Step 4 — the errors you will meet

```bash
$ ctxtrim split --names build --need nosuch.log --total 100
```
```text
error: no such file: nosuch.log — check the path, or pipe text on stdin (or use '-')
```

Exit code: **3**

## Exit codes / 退出码

| code | meaning |
|---|---|
| 0 | budgets printed |
| 3 | a `--need` file cannot be read, `--names` is empty, or more `--names` than `--need` files |
