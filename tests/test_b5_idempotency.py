"""#17 (Batch 5): idempotency — the boundary of compress(compress(x)).

The contract pinned here (pool item 18):

  P1  fixed point      compress(compress(x)).text == compress(x).text
                       (no budget) — for every profile, every corpus family.
  P2  budget monotone  with a budget, a second run may only shrink or keep:
                       len(c2) <= len(c1), and a third run changes nothing:
                       len(c3) == len(c2), c3 == c2 byte-identical.
  P3  token budget     same boundary as P2 for compress_to_token_budget().
  P4  per strategy     every strategy applied twice to its own output is a
                       no-op (f(f(x)) == f(x)).
  P5  markers          a marker emitted in pass 1 survives pass 2 byte-for-
                       byte; marker-shaped lines are never folded again.
  P6  skip-all         skipping every strategy of a profile returns the
                       input verbatim (trivially idempotent).

Marker round-trip (G1/G2): json_compact is marker-aware on re-read, so
P1/P2/P3 hold for documents it actually compacted.  Found by this very
file — the three assertions below were `expectedFailure` tripwires in the
segment that wrote them and turned green the moment json_compact learned
to recognise its own markers; the fix (segment-4 small repair):

  G1  a list that already carries the array-elision marker
      {"ctxtrim_elided": N} is not re-elided: the count N survives
      byte-for-byte (it states how many items that pass dropped).
  G2  a string value that ends with exactly the trim-marker shape
      ([ctxtrim string +N chars sha256=H], hex digest parseable) is left
      untouched: no re-truncation, no re-hash — the sha keeps naming the
      original payload and the bytes are stable from the pass that
      created them.

Honest limit: recognition can only match the marker SHAPE.  User content
that happens to end with exactly that shape (and a parseable digest) is
treated as already-marked: its bytes are preserved verbatim — never
re-truncated — at the cost of one missed compaction on that value.

The mixed-text block-folding regression itself is not re-pinned here —
tests/test_b5_stage3.py::TestShapeDedupeKeepsUnprofitableBlocks already
owns it; the mixed corpus below only crosses profiles with it.
"""
from __future__ import annotations

import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.strategies import (LINE_STRATEGIES, PROFILES, STRATEGY_NAMES,  # noqa: E402
                                TEXT_STRATEGIES, compress,
                                compress_to_token_budget)

CORPUS = {
    # log_dedupe: identical adjacent runs -> [ctxtrim repeat] markers
    "duplog": "\n".join(["2026-01-01 00:00:00 INFO worker heartbeat ok"] * 40),
    "ndjson": "\n".join(json.dumps({"i": i, "span": "ab" * 32})
                        for i in range(30)),
    # json_compact: array elision + string trim + null drop (KNOWN GAP)
    "json": json.dumps({"items": list(range(200)), "note": None,
                        "body": "word " * 500}),
    "diff": "\n".join(["--- a/f", "+++ b/f", "@@ -1 +1 @@"]
                      + [" ctx %d" % i for i in range(60)] + ["-x", "+y"]),
    "tests": "\n".join("tests/t%d.py::x PASSED" % i for i in range(60)),
    "ansi": "\n".join(["\x1b[32mok\x1b[0m build step"] * 40),
    "mixed": "head\n" + "\n\n\n" + "tail\t \n" + '{"a": 1}',
    "hexdump": "\n".join("%08x  %s  |%s|" % (i * 16, "41 42 " * 8, "AB..")
                         for i in range(12)),
    "paths": "\n".join(
        "/home/user/projects/app/src/components/forms/LoginForm%d.tsx(%d,%d): "
        "error TS2322: Type 'string' is not assignable" % (i, i, 1)
        for i in range(6)),
    "xml": ("<root><!-- note --><item id='1'>a</item>"
            + "<item id='2'>b</item>" * 30 + "<!-- tail --></root>"),
    "csv_tbl": "Name,Qty,Note\nAlice, 30,\nBob,  4,\nCarol,155,\n",
    "sql": "\n".join(
        "2026-01-01 00:00:0%d INFO SELECT * FROM users WHERE id = %d "
        "AND name = 'x%d'" % (i % 10, i, i) for i in range(40)),
    "datauri": ("see data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAoAAAAK"
                "CAIAAAACUFjqAAAAEUlEQVR4nGP8z8DwnwEEDIID5R5y6AAAAABJRU5ErkJggg=="),
    "blobish": "payload: " + "q" * 4000,
    "crlf": "a\r\nb\r\nc\r\nd\r\ne\r\na\r\nb\r\nc\r\nd\r\ne\r\n",
    # pre-existing marker-shaped text must never be folded again
    "markerhostile": "[ctxtrim dup x9]\n[ctxtrim elided 5000 chars (head/tail kept)]\n"
                     "[ctxtrim repeat x5 (lines 2-7)]\n" * 3 + "real line\n",
    "empty": "",
}

# every corpus family: json_compact is marker-aware on re-read (G1/G2
# closed), so its output is a fixed point like the rest
CORPUS_STABLE = tuple(CORPUS)
PROFILES_ALL = ("safe", "balanced", "tight", "auto")

# single-line and inline markers ctxtrim emits (xml markers are comments)
MARKER_RE = re.compile(r"\[ctxtrim [^\]\n]{0,120}\]|<!--\s*ctxtrim[^>]*-->")

# samples that make each strategy fire, for P4 (double application)
STRATEGY_SAMPLES: dict = {
    "ansi_strip": ("\x1b[31merr\x1b[0m boom\n" * 10, {}),
    "image_meta": ("see " + CORPUS["datauri"], {}),
    "blob_placeholder": (CORPUS["blobish"], {}),
    "json_compact": ('{"a": 1, "b": [1, 2, 3], "c": null, "d": "'
                     + "word " * 500 + '"}', {}),
    "xml_compact": (CORPUS["xml"], {}),
    "csv_trim": (CORPUS["csv_tbl"], {}),
    "url_trim": ("go http://example.com/a?utm_source=x&id=1 and "
                 "http://example.com/b?utm_source=x&id=2", {}),
    "json_budget": ('{"items": ' + json.dumps(list(range(200)))
                    + ', "body": "' + "word " * 200 + '"}', {"budget": 400}),
    "head_tail": ("head " + "x" * 6000 + " tail", {"budget": 500}),
    "log_dedupe": (CORPUS["duplog"], {}),
    "ws_normalize": ("a  b\n\n\nc\t d\n", {}),
    "prefix_trim": ("\n".join("/very/long/prefix/cmd %d" % i
                              for i in range(30)), {}),
    "stack_collapse": ("\n".join('File "/a/b/c.py", line %d, in f%d'
                                 % (i, i) for i in range(20)), {}),
    "test_collapse": (CORPUS["tests"], {}),
    "diff_collapse": (CORPUS["diff"], {}),
    "path_fold": (CORPUS["paths"], {}),
    "hexdump_fold": (CORPUS["hexdump"], {}),
    "shape_dedupe": (CORPUS["sql"], {}),
}
# every known strategy must have a sample that makes it fire
assert set(STRATEGY_SAMPLES) == set(STRATEGY_NAMES), "sample table out of date"


def _marker_values(text: str):
    """The {"ctxtrim_elided": N} counts of a (possibly compacted) document."""
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    out = []

    def walk(node):
        if isinstance(node, list):
            for item in node:
                if (isinstance(item, dict) and len(item) == 1
                        and "ctxtrim_elided" in item):
                    out.append(item["ctxtrim_elided"])
                else:
                    walk(item)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v)
    walk(doc)
    return out


def _string_marker_shas(text: str):
    """sha256 fields of [ctxtrim string +N chars sha256=H] markers, in order."""
    return re.findall(r"\[ctxtrim string \+\d+ chars sha256=([0-9a-f]{16})\]",
                      text)


class TestFixedPoint(unittest.TestCase):
    """P1: compress^2 == compress^1 (no budget)."""

    def test_fixed_point_all_profiles(self):
        for name in CORPUS_STABLE:
            text = CORPUS[name]
            for profile in PROFILES_ALL:
                once = compress(text, profile=profile).text
                twice = compress(once, profile=profile).text
                self.assertEqual(twice, once, "%s/%s" % (name, profile))

    def test_length_converges_by_third_pass(self):
        # holds even for the json corpus: the known gap churns bytes, not size
        for name in CORPUS:
            text = CORPUS[name]
            for profile in PROFILES_ALL:
                second = compress(compress(text, profile=profile).text,
                                  profile=profile).text
                third = compress(second, profile=profile).text
                self.assertEqual(len(third), len(second),
                                 "%s/%s" % (name, profile))

    def test_crlf_input_is_byte_stable(self):
        text = CORPUS["crlf"]
        once = compress(text, profile="balanced").text
        twice = compress(once, profile="balanced").text
        self.assertEqual(once, twice)
        self.assertIn("\r\n", once)            # CRLF in, CRLF out
        self.assertNotIn("\r\r\n", once)

    def test_skip_all_returns_input_verbatim(self):
        every = sorted({n for members in PROFILES.values() for n in members},
                       key=STRATEGY_NAMES.index)
        self.assertEqual(set(every), set(STRATEGY_NAMES))
        for name in ("duplog", "json", "xml", "markerhostile", "empty"):
            r = compress(CORPUS[name], profile="tight", skip=tuple(every))
            self.assertEqual(r.text, CORPUS[name], name)
            self.assertEqual(r.steps, [])


class TestBudget(unittest.TestCase):
    """P2: monotone + converged after one extra pass."""

    def test_budget_monotone_and_converged(self):
        for name in CORPUS:
            text = CORPUS[name]
            for profile in ("safe", "balanced", "tight", "auto"):
                for budget in (5000, 800, 200):
                    first = compress(text, budget=budget, profile=profile).text
                    second = compress(first, budget=budget,
                                      profile=profile).text
                    third = compress(second, budget=budget,
                                     profile=profile).text
                    self.assertLessEqual(
                        len(second), len(first),
                        "%s/%s/%d grew" % (name, profile, budget))
                    self.assertEqual(
                        len(third), len(second),
                        "%s/%s/%d not converged (length)" %
                        (name, profile, budget))
                    if name in CORPUS_STABLE:
                        self.assertEqual(
                            third, second,
                            "%s/%s/%d not converged" % (name, profile, budget))

    def test_token_budget_monotone_and_converged(self):
        for name in CORPUS:
            text = CORPUS[name]
            for tokens in (4000, 500, 120):
                first = compress_to_token_budget(text, tokens).text
                second = compress_to_token_budget(first, tokens).text
                third = compress_to_token_budget(second, tokens).text
                self.assertLessEqual(
                    len(second), len(first),
                    "%s/%d grew" % (name, tokens))
                self.assertEqual(
                    len(third), len(second),
                    "%s/%d not converged (length)" % (name, tokens))
                if name in CORPUS_STABLE:
                    self.assertEqual(
                        third, second,
                        "%s/%d not converged (bytes)" % (name, tokens))


class TestPerStrategy(unittest.TestCase):
    """P4: f(f(x)) == f(x) for every strategy on a triggering sample."""

    def test_double_application_is_noop(self):
        for name, (sample, ctx) in STRATEGY_SAMPLES.items():
            table = TEXT_STRATEGIES if name in TEXT_STRATEGIES \
                else LINE_STRATEGIES
            fn = table[name]
            if name in LINE_STRATEGIES:
                lines = sample.split("\n")
                once, note1 = fn(lines, dict(ctx))
                twice, note2 = fn(once, dict(ctx))
                self.assertEqual(twice, once, "%s (%r -> %r)" %
                                 (name, note1, note2))
            else:
                once, note1 = fn(sample, dict(ctx))
                twice, note2 = fn(once[0], dict(ctx))
                self.assertEqual(twice[0], once[0], "%s (%r -> %r)" %
                                 (name, note1, note2))


class TestMarkers(unittest.TestCase):
    """P5: markers emitted in pass 1 survive pass 2 verbatim; marker-shaped
    lines are never folded again."""

    MARKER_SOURCES = ("duplog", "ndjson", "diff", "tests", "ansi", "hexdump",
                      "paths", "xml", "sql", "datauri", "blobish")

    def test_markers_survive_second_pass(self):
        for name in self.MARKER_SOURCES:
            text = CORPUS[name]
            for profile in ("balanced", "tight"):
                once = compress(text, profile=profile).text
                marks = MARKER_RE.findall(once)
                self.assertTrue(
                    marks, "%s/%s produced no marker to protect" %
                    (name, profile))
                twice = compress(once, profile=profile).text
                for m in marks:
                    self.assertIn(m, twice, "%s/%s lost marker %r" %
                                  (name, profile, m))

    def test_marker_shaped_text_is_never_refolded(self):
        text = CORPUS["markerhostile"]
        distinct = ["[ctxtrim dup x9]",
                    "[ctxtrim elided 5000 chars (head/tail kept)]",
                    "[ctxtrim repeat x5 (lines 2-7)]"]
        for profile in PROFILES_ALL:
            once = compress(text, profile=profile).text
            self.assertEqual(compress(once, profile=profile).text, once,
                             profile)
            # every distinct marker line survives verbatim.  Identical
            # marker-bearing LINES may still be folded, but only by a
            # content-preserving run fold (one representative + a repeat
            # marker with the count) — a silent drop is what is forbidden.
            for m in distinct:
                self.assertIn(m, once, "%s dropped %r" % (profile, m))

    def test_mixed_document_is_fixed_point(self):
        # the block-folding-only regression lives in
        # test_b5_stage3.TestShapeDedupeKeepsUnprofitableBlocks; this pins
        # idempotency of a mixed document across the whole pipeline
        mixed = "\n".join([
            CORPUS["duplog"][:200],
            json.dumps({"step": 1, "event": "deploy", "ok": True}),
            CORPUS["paths"],
            CORPUS["hexdump"],
            "plain tail line",
        ])
        for profile in PROFILES_ALL:
            once = compress(mixed, profile=profile).text
            self.assertEqual(compress(once, profile=profile).text, once,
                             profile)


class TestDegenerate(unittest.TestCase):
    def test_empty_and_hostile_inputs(self):
        cases = ["", "\n", "\x00\x01\x02 binary-ish \xff\xfe",
                 "{" * 3000 + "1" + "}" * 3000, "x" * 500000,
                 "\n" * 10000, "[ctxtrim]", "[ctxtrim ]"]
        for text in cases:
            for profile in ("safe", "tight"):
                once = compress(text, profile=profile).text
                twice = compress(once, profile=profile).text
                self.assertEqual(twice, once, "%r..." % text[:20])
                r = compress_to_token_budget(text, 300)
                self.assertEqual(
                    compress_to_token_budget(r.text, 300).text, r.text)


class TestMarkerRoundTrip(unittest.TestCase):
    """G1/G2, as hard assertions: json_compact's output is a fixed point,
    the elision marker's count survives byte-for-byte, and a trim marker's
    sha is stable from the pass that created it."""

    def _passes(self, profile):
        once = compress(CORPUS["json"], profile=profile).text
        return once, compress(once, profile=profile).text

    def test_json_compress_squared_is_fixed_point(self):
        for profile in PROFILES_ALL:
            once, twice = self._passes(profile)
            self.assertEqual(twice, once, profile)      # P1

    def test_json_elision_marker_count_is_preserved(self):
        # G1: pass 2 must not rewrite {"ctxtrim_elided": 180}
        once, twice = self._passes("safe")
        self.assertEqual(_marker_values(twice), _marker_values(once))

    def test_json_string_marker_sha_is_stable(self):
        # G2: the sha names the original payload and never changes again
        once, twice = self._passes("safe")
        self.assertTrue(_string_marker_shas(once), "expected a string marker")
        third = compress(twice, profile="safe").text
        self.assertEqual(_string_marker_shas(third), _string_marker_shas(twice))
        self.assertEqual(_string_marker_shas(third), _string_marker_shas(once))

    def test_marker_lookalike_content_is_preserved_not_refolded(self):
        # documented limit: user content that happens to end with exactly
        # the emitted marker shape is treated as already-marked — its bytes
        # stay verbatim (one missed compaction, never a lying marker).
        # (the filler keeps spaces so blob_placeholder does not claim it;
        # the sha is 16 hex — exactly the shape json_compact emits)
        tail = "[ctxtrim string +9 chars sha256=0123456789abcdef]"
        lookalike = json.dumps({"body": "lorem ipsum " * 160 + tail})
        once = compress(lookalike, profile="safe").text
        self.assertEqual(json.loads(once)["body"], "lorem ipsum " * 160 + tail)
        self.assertEqual(compress(once, profile="safe").text, once)


if __name__ == "__main__":
    unittest.main()
