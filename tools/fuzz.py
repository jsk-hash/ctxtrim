"""Deterministic mutation fuzzer for the ctxtrim pipeline (#48, Batch 5).

Run:  python tools/fuzz.py                 # 400 mutants, default seed
      python tools/fuzz.py --runs 2000 --seed 7
      python tools/fuzz.py --json          # machine-readable summary

Determinism (the iron law): the corpus order, every mutation choice and the
case numbering derive only from the seed.  The RNG is seeded from an explicit
SHA-256 derivation, so the same `--seed` produces byte-identical mutants and
reports on every machine, interpreter and platform — no wall clock, no
PYTHONHASHSEED dependence, no network.

On a crash (any exception raised by the pipeline, or a non-string result)
the mutant is written to tests/fuzz/crashes/ with a .meta.json sidecar and
the run exits 1.  `tests/test_b5_fuzz.py` replays every saved sample on
every `unittest discover` run, which turns crash samples into regressions
automatically.  The default suite never runs the full mutation loop — only
a fixed 48-case smoke subset in-process — keeping `unittest discover` fast.

Entry points fuzzed: strategies.compress (all three profiles),
strategies.compress_to_token_budget, audit.audit, audit.redact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.audit import audit, redact  # noqa: E402
from ctxtrim.strategies import compress, compress_to_token_budget  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
SEED_DIR = os.path.join(ROOT, "tests", "fuzz", "seeds")
CRASH_DIR = os.path.join(ROOT, "tests", "fuzz", "crashes")
DEFAULT_SEED = 20261130
DEFAULT_RUNS = 400
PROFILES = ("safe", "balanced", "tight")
TOKEN_BUDGETS = (80, 200, 1200)

HOSTILE_CHARS = "\"'`<>/\\{}[]():;$!?#*&%@=|~^,.-_+ \t\n\r\x00\x01\x1b" \
                "\u200b\u200e\u202e\ufeff\u00a0"
MARKERS = [
    "[ctxtrim elided 5000 chars (head/tail kept)]",
    "[ctxtrim repeat x5 (lines 2-7)]",
    "[ctxtrim dup sha256=0123456789abcdef repeat 2 of 9]",
    "[ctxtrim blob 4096 chars sha256=0123456789abcdef]",
    "[ctxtrim image png 100x100 bytes sha256=0123456789abcdef]",
    "[ctxtrim string +900 chars sha256=0123456789abcdef]",
    '{"ctxtrim_elided": 3}',
    "<!-- ctxtrim elided 4 of 30 <li> siblings -->",
    "[ctxtrim", "]}", "<!-- ctxtrim --> --\t>",
]
UNICODE_NOISE = ["\u202e", "\u200b", "\ufeff", "\u00a0", "\u0301", "",
                 "　", "\u2028", "\ud83d\ude00", "中", "\u0000"]


def case_seed(seed: int, case: int) -> int:
    """A per-case RNG seed derived so mutants never depend on interpreter
    hash randomisation: int of the first 8 bytes of SHA-256("seed:case")."""
    digest = hashlib.sha256(("%d:%d" % (seed, case)).encode("ascii")).digest()
    return int.from_bytes(digest[:8], "big")


def load_corpus(corpus_dir: str = SEED_DIR) -> List[Tuple[str, str]]:
    """(filename, text) per seed sample, sorted — deterministic."""
    items: List[Tuple[str, str]] = []
    for name in sorted(os.listdir(corpus_dir)):
        path = os.path.join(corpus_dir, name)
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8", newline="") as fh:
                items.append((name, fh.read()))
    return items


def _rand_slice(rng: random.Random, size: int) -> Tuple[int, int]:
    a = rng.randrange(size)
    b = rng.randrange(size)
    return (a, b) if a <= b else (b, a)


def mutate(base: str, corpus: List[str], rng: random.Random) -> Tuple[str, str]:
    """One mutation step; returns (mutant, op description)."""
    size = len(base)
    if size == 0:
        base = "seed"
        size = 4
    op = rng.randrange(10)
    if op == 0:      # flip one char to a hostile one
        i = rng.randrange(size)
        return base[:i] + rng.choice(HOSTILE_CHARS) + base[i + 1:], "flip_char"
    if op == 1:      # delete a slice
        a, b = _rand_slice(rng, size)
        return base[:a] + base[b:], "delete_slice[%d:%d]" % (a, b)
    if op == 2:      # duplicate a slice
        a, b = _rand_slice(rng, size)
        return base + base[a:b], "duplicate_slice[%d:%d]" % (a, b)
    if op == 3:      # truncate
        i = rng.randrange(size)
        return base[:i], "truncate@%d" % i
    if op == 4:      # splice another sample in
        other = corpus[rng.randrange(len(corpus))]
        i = rng.randrange(size)
        return base[:i] + other + base[i:], "splice"
    if op == 5:      # inject a (possibly malformed) ctxtrim marker
        i = rng.randrange(size)
        return base[:i] + rng.choice(MARKERS) + base[i:], "inject_marker"
    if op == 6:      # nesting amplifier
        ch = rng.choice("{}[]()<>/\"'")
        return base + ch * rng.choice((8, 64, 1024, 4000)), "nesting"
    if op == 7:      # whitespace / line-ending chaos
        chunk = "".join(rng.choice(("\r\n", "\n", "\r", "\t", "  ",
                                    "\u00a0")) for _ in range(rng.randint(1, 8)))
        i = rng.randrange(size)
        return base[:i] + chunk + base[i:], "ws_chaos"
    if op == 8:      # unicode / control noise
        chunk = "".join(rng.choice(UNICODE_NOISE)
                        for _ in range(rng.randint(1, 6)))
        i = rng.randrange(size)
        return base[:i] + chunk + base[i:], "unicode_noise"
    i = rng.randrange(size)   # 9: repeat one line many times
    line_start = base.rfind("\n", 0, i) + 1
    line_end = base.find("\n", i)
    line_end = size if line_end < 0 else line_end
    line = base[line_start:line_end]
    return base + "\n" * 1 + (line + "\n") * rng.choice((3, 12, 60)), "line_repeat"


def build_mutants(corpus: List[Tuple[str, str]], seed: int,
                  cases: int) -> "Iterator[Tuple[int, str, str]]":
    """(case index, description, mutant text) — fully seed-determined."""
    texts = [t for _n, t in corpus]
    for i in range(cases):
        rng = random.Random(case_seed(seed, i))
        name, text = corpus[i % len(corpus)]
        mutant, ops = text, []
        for _ in range(rng.randint(1, 3)):
            mutant, op = mutate(mutant, texts, rng)
            ops.append(op)
        yield i, "case %05d file=%s ops=%s" % (i, name, "+".join(ops)), mutant


def run_case(text: str, case: int) -> None:
    """Run every fuzzed entry point once.  Raises on the first failure —
    any exception at all, or a non-string result.  A second compress of the
    same input must be byte-identical (determinism)."""
    profile = PROFILES[case % len(PROFILES)]
    once = compress(text, profile=profile)
    if not isinstance(once.text, str):
        raise AssertionError("compress returned %s" % type(once.text).__name__)
    if compress(text, profile=profile).text != once.text:
        raise AssertionError("compress is not deterministic under fuzz")
    compress(once.text, profile=profile)          # second pass must not raise
    compress_to_token_budget(text, TOKEN_BUDGETS[case % len(TOKEN_BUDGETS)])
    audit(text)
    redact(text)


def save_crash(out_dir: str, seed: int, case: int, desc: str,
               mutant: str, exc: BaseException) -> str:
    """Persist a crash sample (+ sidecar) as a regression for the smoke test."""
    os.makedirs(out_dir, exist_ok=True)
    base_name = "crash_seed%d_case%05d" % (seed, case)
    with open(os.path.join(out_dir, base_name + ".txt"), "w",
              encoding="utf-8", newline="") as fh:
        fh.write(mutant)
    meta = {
        "seed": seed, "case": case, "desc": desc,
        "error": repr(exc),
        "traceback": traceback.format_exception(type(exc), exc,
                                                exc.__traceback__),
        "tool": "tools/fuzz.py",
    }
    with open(os.path.join(out_dir, base_name + ".meta.json"), "w",
              encoding="utf-8", newline="") as fh:
        json.dump(meta, fh, ensure_ascii=True, indent=1, sort_keys=True)
    return os.path.normpath(os.path.join(out_dir, base_name + ".txt"))


def fuzz(corpus: Optional[List[Tuple[str, str]]] = None, seed: int = DEFAULT_SEED,
         cases: int = DEFAULT_RUNS, out_dir: str = CRASH_DIR
         ) -> Dict[str, Any]:
    """Run the loop; returns a summary dict.  Never raises for a crash —
    crashes are saved and reported."""
    if corpus is None:
        corpus = load_corpus()
    crashes: List[Dict[str, Any]] = []
    for i, desc, mutant in build_mutants(corpus, seed, cases):
        try:
            run_case(mutant, i)
        except Exception as exc:                    # noqa: BLE001 - that IS the signal
            path = save_crash(out_dir, seed, i, desc, mutant, exc)
            crashes.append({"case": i, "desc": desc, "saved": path,
                            "error": repr(exc)})
            print("CRASH %s\n  saved: %s\n  error: %s" % (desc, path, repr(exc)))
    return {"seed": seed, "cases": cases, "corpus": len(corpus),
            "crashes": crashes}


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--seed", type=int, default=DEFAULT_SEED,
                   help="mutation seed (default %d)" % DEFAULT_SEED)
    p.add_argument("--runs", type=int, default=DEFAULT_RUNS,
                   help="mutant count (default %d)" % DEFAULT_RUNS)
    p.add_argument("--out", default=CRASH_DIR,
                   help="directory for crash samples (default tests/fuzz/crashes)")
    p.add_argument("--json", action="store_true", help="summary as JSON")
    args = p.parse_args(argv)
    if args.runs < 0:
        print("error: --runs must be >= 0", file=sys.stderr)
        return 2
    summary = fuzz(seed=args.seed, cases=args.runs, out_dir=args.out)
    if args.json:
        print(json.dumps(summary, ensure_ascii=True, indent=1, sort_keys=True))
    else:
        print("fuzz seed=%(seed)d cases=%(cases)d corpus=%(corpus)d "
              "crashes=%(crashes)d" % {
                  "seed": summary["seed"], "cases": summary["cases"],
                  "corpus": summary["corpus"],
                  "crashes": len(summary["crashes"])})
    return 1 if summary["crashes"] else 0


if __name__ == "__main__":
    sys.exit(main())
