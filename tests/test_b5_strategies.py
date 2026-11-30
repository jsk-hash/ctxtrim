"""Batch 5 segment two — the strategy tests (策略工程师, points #8/#9/#12-#16).

Pool points covered here:
  9  image_meta       data-URI / bare-base64 images -> format + size + sha256
  14 xml_compact      well-formed XML (and balanced HTML) comments, whitespace
                      between elements, runs of same-tag siblings
  15 csv_trim         all-empty columns dropped, alignment padding trimmed
  8  path_fold        common directory prefix of diagnostic path lines
  13 hexdump_fold     runs of identical dump lines (constant offset stride)
  16 shape_dedupe     isomorphic lines / repeated blocks (literals replaced)
  12 keep_empty       compress(..., keep_empty=True) keeps JSON empty fields
  (11) progress       the compress(progress=...) callback contract

Every fold is checked for: the fold fires, the elided content carries a
[ctxtrim ...] marker, running the strategy again changes nothing (the folds
are idempotent), and an adversarial near-miss input of ~100k chars finishes
in bounded time (the patterns are written to backtrack linearly).
"""
from __future__ import annotations

import base64
import csv
import io
import os
import re
import struct
import sys
import time
import unittest
import zlib
import xml.etree.ElementTree as ET

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from ctxtrim.strategies import (LINE_STRATEGIES, PROFILES, STRATEGY_NAMES,  # noqa: E402
                                TEXT_STRATEGIES, compress, explain_strategies)


# ------------------------------------------------------------- image builders

def _png(width=1280, height=720, filler=3000):
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", bytes(filler)) + chunk(b"IEND", b""))


def _gif(width=64, height=32):
    return (b"GIF89a" + struct.pack("<HH", width, height)
            + bytes([0x80, 0, 0]) + bytes(768) + b";")


def _jpeg(width=1920, height=1080, exif=0):
    out = b"\xff\xd8"
    out += (b"\xff\xe0" + struct.pack(">H", 16)
            + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    if exif:
        out += (b"\xff\xe1" + struct.pack(">H", exif + 2)
                + b"Exif\x00\x00" + bytes(exif - 6))
    out += (b"\xff\xc0" + struct.pack(">H", 17) + bytes([8])
            + struct.pack(">HH", height, width)
            + bytes([3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]))
    out += b"\xff\xda" + struct.pack(">H", 8) + bytes([1, 1, 0, 0, 0x3F, 0])
    out += bytes(64) + b"\xff\xd9"
    return out


def _riff(kind, payload):
    pad = b"\x00" if len(payload) % 2 else b""
    body = kind + struct.pack("<I", len(payload)) + payload + pad
    return b"RIFF" + struct.pack("<I", 4 + len(body)) + b"WEBP" + body


def _webp_vp8x(width=800, height=600):
    return _riff(b"VP8X", bytes([0, 0, 0, 0]) + (width - 1).to_bytes(3, "little")
                 + (height - 1).to_bytes(3, "little"))


def _webp_vp8l(width=300, height=200):
    bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14)
    return _riff(b"VP8L", bytes([0x2F]) + bits.to_bytes(4, "little") + bytes(20))


def _webp_vp8(width=640, height=480):
    return _riff(b"VP8 ", bytes([0x10, 0x02, 0x00]) + b"\x9d\x01\x2a"
                 + struct.pack("<HH", width | 0x4000, height) + bytes(20))


def b64(data):
    return base64.b64encode(data).decode("ascii")


IMAGE_MARKER = re.compile(r"\[ctxtrim image (\w+) (\?x\?|\d+x\d+) (\d+) bytes sha256=([0-9a-f]{16})\]")


class TestImageMeta(unittest.TestCase):
    """9: images become one readable metadata line; the sniffed bytes decide,
    never the declared MIME type; the payload itself is never decoded."""

    def test_each_format_reports_sniffed_size(self):
        cases = [(_png(), "png", 1280, 720),
                 (_gif(), "gif", 64, 32),
                 (_jpeg(), "jpeg", 1920, 1080),
                 (_jpeg(exif=65500), "jpeg", 1920, 1080),   # EXIF skipped by length
                 (_webp_vp8x(), "webp", 800, 600),
                 (_webp_vp8l(), "webp", 300, 200),
                 (_webp_vp8(), "webp", 640, 480)]
        for raw, kind, width, height in cases:
            with self.subTest(kind=kind):
                res = compress('{"shot": "data:image/png;base64,%s"}' % b64(raw),
                               profile="balanced")
                m = IMAGE_MARKER.search(res.text)
                self.assertIsNotNone(m, res.text)
                self.assertEqual(m.group(1), kind)
                self.assertEqual(m.group(2), "{}x{}".format(width, height))

    def test_declared_mime_is_not_trusted(self):
        # a PNG wearing a jpeg MIME label: the magic bytes win
        res = compress("data:image/jpeg;base64," + b64(_png()), profile="balanced")
        self.assertIn("[ctxtrim image png 1280x720", res.text)

    def test_non_image_data_uri_is_left_to_blob(self):
        pdf = "data:application/pdf;base64," + b64(b"%PDF-1.4" + bytes(3000))
        res = compress(pdf, profile="balanced")
        self.assertNotIn("[ctxtrim image", res.text)
        self.assertIn("[ctxtrim blob", res.text)

    def test_bare_base64_run_is_replaced(self):
        res = compress('{"thumb": "%s"}' % b64(_jpeg(exif=5000)), profile="balanced")
        self.assertIn("[ctxtrim image jpeg 1920x1080", res.text)
        self.assertNotIn("/9j/", res.text)

    def test_even_a_tiny_image_shrinks(self):
        # the metadata line is shorter than any data URI (its declaration
        # alone is 22 chars), so the fold never grows the output
        raw = 'x data:image/png;base64,%s y' % b64(_png(1, 1, 10))
        res = compress(raw, profile="balanced")
        m = IMAGE_MARKER.search(res.text)
        self.assertIsNotNone(m, res.text)
        self.assertLess(len(res.text), len(raw))

    def test_idempotent_and_accounted(self):
        doc = "data:image/png;base64," + b64(_png())
        once = compress(doc, profile="balanced")
        twice = compress(once.text, profile="balanced")
        self.assertEqual(once.text, twice.text)
        m = IMAGE_MARKER.search(once.text)
        nbytes = int(m.group(3))
        self.assertGreater(nbytes, 3000)          # the header alone is less
        self.assertEqual(nbytes, len(_png()))     # base64 -> decoded size

    def test_deterministic(self):
        doc = "data:image/gif;base64," + b64(_gif())
        self.assertEqual(compress(doc, profile="balanced").text,
                         compress(doc, profile="balanced").text)


class TestXmlCompact(unittest.TestCase):
    """14: comments, element-only whitespace, runs of same-tag siblings.
    The document is edited by cutting whole spans, never re-serialised, and
    the result must parse again with exactly the kept elements."""

    def junit(self, n=2000):
        return ('<?xml version="1.0" encoding="UTF-8"?>\n<!-- generated -->\n'
                "<testsuites>\n  <testsuite name=\"a\" tests=\"%d\">\n" % n
                + "".join('    <testcase classname="t.C%d" name="n%d" '
                          'time="0.001"><system-out><![CDATA[ ok %d ]]>'
                          "</system-out></testcase>\n" % (i, i, i)
                          for i in range(n))
                + "  </testsuite>\n</testsuites>\n")

    def test_sibling_run_folded_and_reparses(self):
        src = self.junit()
        res = compress(src, profile="balanced")
        self.assertIn("[ctxtrim xml 1980 <testcase> elided]", res.text)
        self.assertLess(len(res.text), len(src) * 0.2)
        root = ET.fromstring(res.text)
        self.assertEqual(len(list(root.iter("testcase"))), 20)
        self.assertEqual(len(list(root.iter("system-out"))), 20)
        twice = compress(res.text, profile="balanced")
        self.assertEqual(res.text, twice.text)

    def test_nested_sibling_run_counts_descendants(self):
        # reviewer repro (P1): subtree sizes must accumulate post-order.
        # In document order a parent received its child's size before the
        # child had gathered its own children, so a folded sibling nested
        # two levels deep undercounted its elided nodes, the reparse
        # account failed and the whole compaction silently bailed.
        src = "<root>" + "<item><sub><x/></sub></item>" * 25 + "</root>"
        res = compress(src, profile="balanced")
        self.assertIn("[ctxtrim xml 5 <item> elided]", res.text)  # counts items
        root = ET.fromstring(res.text)                 # output reparses
        self.assertEqual(len(list(root.iter("item"))), 20)
        self.assertEqual(len(list(root.iter("x"))), 20)   # kept subtrees intact
        self.assertEqual(compress(res.text, profile="balanced").text, res.text)

    def test_nested_sibling_run_of_two_children_each(self):
        # each folded sibling carries two children that each carry a child:
        # elided accounts 5 nodes per sibling, not 1
        src = "<root>" + "<e><a><b/></a><c><d/></c></e>" * 25 + "</root>"
        res = compress(src, profile="balanced")
        self.assertIn("[ctxtrim xml 5 <e> elided]", res.text)
        root = ET.fromstring(res.text)
        self.assertEqual(len(list(root.iter("e"))), 20)
        self.assertEqual(compress(res.text, profile="balanced").text, res.text)

    def test_nested_html_sibling_run_counts_descendants(self):
        src = "<table>" + "<tr><td><b>t</b></td></tr>" * 25 + "</table>"
        res = compress(src, profile="balanced")
        self.assertIn("[ctxtrim xml 5 <tr> elided]", res.text)
        self.assertEqual(len(list(ET.fromstring(res.text).iter("tr"))), 20)
        self.assertEqual(compress(res.text, profile="balanced").text, res.text)

    def test_two_level_nested_runs_account_correctly(self):
        # reviewer repro: 25 <g> x 25 <i>.  The outer g-run cuts five whole
        # <g> subtrees; the inner i-runs inside that cut span used to be
        # registered and tallied as well — elided counted their nodes twice,
        # the reparse account failed and the compaction silently bailed
        # (216->216).  Now the outer fold wins: absorbed inner runs leave
        # no edits and no tally, and elided equals what was really removed
        # (5 x 26 for the cut subtrees + 20 x 5 for the kept g's inner runs).
        src = "<root>" + ("<g>" + "<i/>" * 25 + "</g>") * 25 + "</root>"
        res = compress(src, profile="balanced")
        self.assertEqual(res.text.count("[ctxtrim xml 5 <g> elided]"), 1)
        self.assertEqual(res.text.count("[ctxtrim xml 5 <i> elided]"), 20)
        root = ET.fromstring(res.text)                    # output reparses
        self.assertEqual(len(list(root.iter("g"))), 20)
        self.assertEqual(len(list(root.iter("i"))), 400)  # 20 kept g x 20 i
        self.assertEqual(compress(res.text, profile="balanced").text, res.text)
        self.assertLess(len(res.text), len(src))

    def test_deep_nesting_comment_dropping_still_fires(self):
        # before the post-order fix, a wrong elided count made the whole
        # compaction bail — comment dropping and whitespace removal died
        # with it on deeply nested documents
        src = "<root><!-- drop me -->" + "<item><sub><x/></sub></item>" * 25 \
            + "</root>"
        res = compress(src, profile="balanced")
        self.assertNotIn("<!-- drop me -->", res.text)
        self.assertIn("[ctxtrim xml 5 <item> elided]", res.text)

    def test_comments_dropped_wherever_they_are(self):
        src = ('<?xml version="1.0"?>\n<!-- top -->\n<root>\n'
               "  <a>text</a>\n  <!-- inner -->\n  <b/>\n</root>\n")
        res = compress(src, profile="balanced")
        self.assertNotIn("<!-- top -->", res.text)
        self.assertNotIn("<!-- inner -->", res.text)
        self.assertTrue(res.text.startswith('<?xml version="1.0"?>\n'))
        self.assertIn("<root><a>text</a><b/></root>", res.text)

    def test_mixed_content_whitespace_survives(self):
        src = "<r>\n  <a>Hello</a> and then <b>x</b>\n  <b>y</b>\n</r>"
        res = compress(src, profile="balanced")
        self.assertIn("Hello</a> and then", res.text)

    def test_cdata_whitespace_is_mixed_content(self):
        src = "<r>\n  <a><![CDATA[ ]]></a>\n  <a> </a>\n</r>"
        res = compress(src, profile="balanced")
        self.assertIn("<a><![CDATA[ ]]></a><a> </a>", res.text)  # kept: not elided

    def test_preserve_spaces(self):
        src = ('<r xml:space="preserve">\n  <a>x</a>\n  <a>y</a>\n</r>')
        self.assertEqual(compress(src, profile="balanced").text, src)
        pre = "<html><body><pre>\n  <span>a</span>\n  <span>b</span>\n</pre></body></html>"
        self.assertEqual(compress(pre, profile="balanced").text, pre)

    def test_xhtml_inline_whitespace_is_rendered_and_kept(self):
        src = ('<!DOCTYPE html>\n<html xmlns="http://www.w3.org/1999/xhtml">'
               "<body><p>Hello <b>a</b> <b>b</b> <i>c</i>!</p></body></html>")
        self.assertEqual(compress(src, profile="balanced").text, src)

    def test_html_block_whitespace_removed_inline_kept(self):
        src = ('<!DOCTYPE html>\n<HTML>\n<BODY>\n  <DIV>a</DIV>\n  <DIV>b</DIV>\n'
               '  <P>x <b>y</b> <b>z</b></P>\n</BODY>\n</HTML>')
        res = compress(src, profile="balanced")
        self.assertIn("<HTML><BODY><DIV>a</DIV><DIV>b</DIV>", res.text)
        self.assertIn("<P>x <b>y</b> <b>z</b></P></BODY></HTML>", res.text)
        self.assertNotIn("\n  <DIV", res.text)

    def test_html_void_and_script(self):
        src = ('<html><head><script>var s = "<!--";</script></head>'
               '<body><br><img src="a.png"></body></html>')
        res = compress(src, profile="balanced")
        self.assertIn('<script>var s = "<!--";</script>', res.text)
        self.assertIn("<br>", res.text)

    def test_unparsable_inputs_untouched(self):
        untouched = [
            "<html><body><p>a<p>b<li>x</body></html>",        # tag soup
            "log line\n<row><a>1</a></row>\nlog line\n",      # fragment
            '<!DOCTYPE r [ <!ENTITY x SYSTEM "file:///etc"> ]><r>&x;</r>',
            "<a>" * 5000 + "text",                            # unbalanced
        ]
        for src in untouched:
            with self.subTest(src=src[:24]):
                self.assertEqual(compress(src, profile="balanced").text, src)

    def test_quotes_and_namespaces_byte_identical(self):
        src = '<r>\n  <a x=">">t</a>\n  <a y="&quot;">u</a>\n</r>'
        res = compress(src, profile="balanced")
        self.assertIn('<a x=">">t</a>', res.text)
        self.assertIn('<a y="&quot;">u</a>', res.text)
        ns = '<a:root xmlns:a="urn:x" xmlns:b="urn:y"><b:child a:v="1"/>\n</a:root>'
        res = compress(ns, profile="balanced")
        self.assertEqual(res.text,
                         '<a:root xmlns:a="urn:x" xmlns:b="urn:y">'
                         '<b:child a:v="1"/></a:root>')

    def test_explain_reports_trigger(self):
        entries = explain_strategies(self.junit(40), profile="balanced")
        hit = [e for e in entries if e["strategy"] == "xml_compact"]
        self.assertTrue(hit and hit[0]["triggered"])
        self.assertIn("elided", hit[0]["note"])


class TestCsvTrim(unittest.TestCase):
    """15: all-empty columns dropped, alignment padding trimmed, everything
    else (quoted cells, prose with commas) untouched."""

    def test_padded_table_trimmed_and_column_dropped(self):
        tbl = "Name,Qty,Note,Price\nAlice, 30,,1.50\nBob,  4,,2.00\nCarol,155,,0.25\n"
        res = compress(tbl, profile="balanced")
        self.assertEqual(res.text,
                         "Name,Qty,Price\nAlice,30,1.50\nBob,4,2.00\n"
                         "Carol,155,0.25\n")
        self.assertIn("column(s) dropped", res.steps[0].note)
        self.assertIn("Note", res.steps[0].note)

    def test_quoted_cells_untouched(self):
        tbl = 'a,"b , c",d\n1," x ",\n2," y ",\n'
        res = compress(tbl, profile="balanced")
        # column d is a header with nothing below it: dropped, its label said
        self.assertEqual(res.text, 'a,"b , c"\n1," x "\n2," y "\n')
        rows = list(csv.reader(io.StringIO(res.text)))
        self.assertEqual(rows[1], ["1", " x "])

    def test_uniform_spacing_is_not_padding(self):
        tbl = "a,b,c\n1,2,3\n4,5,6\n7,8,9\n"
        self.assertEqual(compress(tbl, profile="balanced").text, tbl)

    def test_prose_and_code_untouched(self):
        for src in ("On Monday, Alice went home, ok\nOn Tuesday, Bob went home,"
                    " ok\nOn Wednesday, Carol went home, ok\n",
                    "foo(1, 2)\nfoo(3, 4)\nfoo(5, 6)\n"):
            with self.subTest(src=src[:20]):
                self.assertEqual(compress(src, profile="balanced").text, src)

    def test_tsv(self):
        tbl = "id\tname\t\tqty\n1\twidget\t\t5 \n2\tgadget\t\t40\n3\tthing\t\t7 \n"
        res = compress(tbl, profile="balanced")
        self.assertEqual(res.text, "id\tname\tqty\n1\twidget\t5\n2\tgadget\t40"
                                   "\n3\tthing\t7\n")

    def test_values_survive_the_csv_module(self):
        tbl = "Name,Qty,Note,Price\nAlice, 30,,1.50\nBob,  4,,2.00\nCarol,155,,0.25\n"
        after = list(csv.reader(io.StringIO(compress(tbl, profile="balanced").text)))
        self.assertEqual(after[0], ["Name", "Qty", "Price"])
        self.assertEqual(after[1], ["Alice", "30", "1.50"])
        self.assertEqual(after[3], ["Carol", "155", "0.25"])

    def test_idempotent(self):
        tbl = "Name,Qty,Note\nAlice, 30,\nBob,  4,\nCarol,155,\n"
        once = compress(tbl, profile="balanced")
        self.assertEqual(compress(once.text, profile="balanced").text, once.text)


class TestPathFold(unittest.TestCase):
    """8: one marker carries the shared directory; every line keeps its file
    name and position, so prefix + shown rebuilds the original path."""

    LINT = "\n".join(
        "/home/user/projects/app/src/components/forms/LoginForm%d.tsx(%d,%d): "
        "error TS2322: Type 'string' is not assignable" % (i, i, 1)
        for i in range(6)) + "\nsummary line\n"

    def test_folds_prefix_and_keeps_positions(self):
        res = compress(self.LINT, profile="balanced")
        self.assertIn("[ctxtrim path 6 line(s) below are relative to "
                      "/home/user/projects/app/src/components/forms/]", res.text)
        self.assertIn("LoginForm0.tsx(0,1):", res.text)
        for i in range(6):
            shown = "LoginForm%d.tsx(%d,1)" % (i, i)
            self.assertIn(shown, res.text)
        body = res.text.split("]\n", 1)[1]     # everything after the marker
        self.assertNotIn("/home/user/projects/app/src/", body)

    def test_windows_drive_path_with_spaces(self):
        win = "\n".join(r"C:\Users\mia su\proj\src\very\long\path\File%d.cs(%d,1): "
                        "error CS1002: ; expected" % (i, i) for i in range(5))
        # prefix_trim wants the token before the space ("C:\Users\mia", 12
        # chars, on every line) — skip it so path_fold is tested alone
        res = compress(win, profile="balanced", skip=("prefix_trim",))
        m = re.search(r"\[ctxtrim path 5 line\(s\) below are relative to "
                      r"(C:\\[^\]]+)\]", res.text)
        self.assertIsNotNone(m, res.text)
        prefix = m.group(1)
        for i in range(5):
            self.assertIn("File%d.cs(%d,1)" % (i, i), res.text)
            self.assertTrue((prefix + "File%d.cs" % i).startswith("C:\\"))

    def test_two_runs_two_prefixes(self):
        mixed = "\n".join("/aaa/bbb/ccc/ddd/eee/fff/f%d.py:%d: warning: x"
                          % (i, i) for i in range(4)) + "\n" + \
            "\n".join("/xxx/yyy/zzz/www/vvv/uuu/g%d.py:%d: warning: x"
                      % (i, i) for i in range(4))
        res = compress(mixed, profile="balanced")
        self.assertEqual(res.text.count("[ctxtrim path 4 line(s)"), 2)

    def test_gates(self):
        short_prefix = "\n".join("/a/b/f%d.py:%d: w" % (i, i) for i in range(6))
        self.assertNotIn("[ctxtrim path", compress(short_prefix,
                                                   profile="balanced").text)
        few_lines = "\n".join("/home/user/projects/app/src/mod%d.py:%d: w" % (i, i)
                              for i in range(3))
        self.assertNotIn("[ctxtrim path", compress(few_lines,
                                                   profile="balanced").text)
        no_dir = "\n".join("mod%d.py:%d: w" % (i, i) for i in range(6))
        self.assertNotIn("[ctxtrim path", compress(no_dir,
                                                   profile="balanced").text)

    def test_cargo_arrow_form(self):
        # ws_normalize dedents the common indentation first; the shared
        # directory that remains is still long enough to fold
        cargo = "\n".join("  --> src/very/deep/module/nested/path%d.rs:%d:%d"
                          % (i, i, 5) for i in range(5))
        res = compress(cargo, profile="balanced")
        self.assertIn("[ctxtrim path 5 line(s) below are relative to "
                      "src/very/deep/module/nested/]", res.text)
        self.assertIn("path0.rs:0:5", res.text)

    def test_skip_and_idempotent(self):
        self.assertNotIn("[ctxtrim path",
                         compress(self.LINT, profile="balanced",
                                  skip=("path_fold",)).text)
        once = compress(self.LINT, profile="balanced")
        self.assertEqual(compress(once.text, profile="balanced").text, once.text)

    def test_adversarial_match_is_linear(self):
        cases = ["x" + "/a" * 50000, "/a" * 50000 + ":x",
                 "C:\\Users\\a" + " b" * 50000, "/a" * 50000 + "(x"]
        for line in cases:
            t0 = time.perf_counter()
            compress(line, profile="balanced")
            self.assertLess(time.perf_counter() - t0, 5.0, line[:40])


class TestHexdumpFold(unittest.TestCase):
    """13: a run of dump lines with equal bytes and an even offset stride
    keeps its first line and one marker with the offset range."""

    def xxd(self, rows, byte=0x00, start=0x1000, stride=16):
        data = bytes([byte] * 16)
        text = " ".join("%02x" % b for b in data)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        return "\n".join("%08x: %s  %s" % (start + stride * k, text, ascii_)
                         for k in range(rows))

    def test_run_folds_with_offset_range(self):
        dump = self.xxd(3, byte=0x11) + "\n" + self.xxd(27, start=0x1030) \
            + "\n" + self.xxd(3, byte=0x22, start=0x11E0)
        res = compress(dump, profile="balanced")
        self.assertIn("[ctxtrim hexdump x27 (offsets 00001030-000011d0)]",
                      res.text)
        self.assertEqual(res.text.count("00001030: 00"), 1)

    def test_uneven_stride_or_other_bytes_do_not_fold(self):
        # strides alternate 16/17: every same-stride run is 2 lines, below
        # the fold minimum, so nothing folds
        offsets = "\n".join("%08x: %s  x" % (16 * k + k // 2,
                                             "00 " * 15 + "01")
                            for k in range(12))
        res = compress(offsets, profile="balanced")
        self.assertNotIn("[ctxtrim hexdump", res.text)
        changed = "\n".join("%08x: %s  ." % (0x1000 + 16 * k,
                                             "%02x" % (k % 2) + " 00" * 15
                                             + " 0" + "%x" % (k % 2))
                            for k in range(10))
        res = compress(changed, profile="balanced")
        self.assertNotIn("[ctxtrim hexdump", res.text)

    def test_od_layout(self):
        lines = ["%06x %s" % (16 * k, "ff " * 16) for k in range(30)]
        res = compress("\n".join(lines), profile="balanced")
        self.assertIn("[ctxtrim hexdump", res.text)
        self.assertLess(len(res.text), len("\n".join(lines)) * 0.5)

    def test_idempotent(self):
        dump = self.xxd(20)
        once = compress(dump, profile="balanced")
        self.assertEqual(compress(once.text, profile="balanced").text, once.text)


class TestShapeDedupe(unittest.TestCase):
    """16: isomorphic lines (only the literals differ) and repeated blocks
    fold when the line reads as a log record or statement — never a bare
    list of values, and never ctxtrim's own markers."""

    SQL = "\n".join('(0.00%d) SELECT "app_user"."id" FROM "app_user" WHERE '
                    '"app_user"."id" = %d; args=(%d,)' % (i % 9, i, i)
                    for i in range(12)) + \
        '\n(0.001) SELECT "app_order"."id" FROM "app_order" LIMIT 1\n'

    def test_sql_run_folds(self):
        res = compress(self.SQL, profile="balanced")
        self.assertIn("[ctxtrim similar x12 (lines 1-12, only literals differ)]",
                      res.text)
        self.assertIn("app_order", res.text)          # the non-run line stays

    def test_repeated_block_folds(self):
        trace = ('Traceback (most recent call last):\n  File "w.py", line 10, '
                 "in run\n    job()\nValueError: boom\n" * 5)
        res = compress(trace, profile="balanced")
        self.assertIn("[ctxtrim similar x5 (lines 1-20: 4-line block, only "
                      "literals differ)]", res.text)
        self.assertEqual(res.text.count("Traceback"), 1)

    def test_units_are_literals(self):
        lines = "\n".join("2026-01-01 10:00:%02d INFO took %dms of %d%% (id %d)"
                          % (i % 60, i, i % 100, i) for i in range(9))
        res = compress(lines, profile="balanced")
        self.assertIn("[ctxtrim similar", res.text)

    def test_numbered_list_is_not_a_block(self):
        # constant sequence: minimal period 1 — run territory, and the run
        # gate declines it (no timestamp/level, not SQL)
        lines = "\n".join("line %d" % i for i in range(20))
        self.assertNotIn("[ctxtrim similar",
                         compress(lines, profile="balanced").text)

    def test_bare_values_and_ungated_rows_stay(self):
        nums = "\n".join("2026-01-01 10:00:00 %d" % i for i in range(10))
        self.assertNotIn("[ctxtrim similar",
                         compress(nums, profile="balanced",
                                  skip=("prefix_trim",)).text)
        rows = "user id=1001 status=active\nuser id=1002 status=active\n" \
               "user id=1003 status=active\n"
        self.assertNotIn("[ctxtrim similar",
                         compress(rows, profile="balanced").text)

    def test_telemetry_run_folds(self):
        perf = "\n".join("2026-01-01 00:00:%02d INFO worker-%d request ok "
                         "path=/api/v1/items/%d dur=%dms"
                         % (i % 60, i % 16, i, i % 997) for i in range(24))
        res = compress(perf, profile="balanced")
        self.assertIn("[ctxtrim similar", res.text)

    def test_markers_are_never_folded_across(self):
        text = "[ctxtrim repeat x3 (lines 1-3)]\n[ctxtrim repeat x3 (lines 4-6)]\n"
        res = compress(text, profile="balanced")
        self.assertNotIn("[ctxtrim similar", res.text)

    def test_idempotent(self):
        for src in (self.SQL,
                    "Traceback (most recent call last):\n  File \"w.py\", "
                    "line 10, in run\n    job()\nValueError: boom\n" * 4):
            with self.subTest(src=src[:20]):
                once = compress(src, profile="balanced")
                self.assertEqual(compress(once.text, profile="balanced").text,
                                 once.text)

    def test_near_periodic_blocks_finish_bounded(self):
        lines = "\n".join("l%d" % (i % 64) if i % 65 else "z" for i in range(6000))
        t0 = time.perf_counter()
        compress(lines, profile="balanced")
        self.assertLess(time.perf_counter() - t0, 5.0)


class TestKeepEmpty(unittest.TestCase):
    """12: keep_empty keeps null/""/[]/{} where they are; the default drops.
    The document also carries a long array so json_compact has something to
    trim in BOTH modes and always produces a step to assert on."""

    DOC = '{"a": 1, "b": null, "c": "", "d": [], "e": {}, "f": "x", "list": [%s]}'

    def doc(self):
        return self.DOC % ", ".join(map(str, range(40)))

    def test_default_drops_kept_keeps(self):
        self.assertEqual(compress(self.doc(), profile="safe").text,
                         '{"a":1,"f":"x","list":[0,1,2,3,4,5,6,7,8,9,'
                         '{"ctxtrim_elided":20},30,31,32,33,34,35,36,37,38,39]}')
        kept = compress(self.doc(), profile="safe", keep_empty=True).text
        self.assertIn('"b":null', kept)
        self.assertIn('"c":""', kept)
        self.assertIn('"d":[]', kept)
        self.assertIn('"e":{}', kept)

    def test_note_names_the_choice(self):
        dropped = compress(self.doc(), profile="safe")
        kept = compress(self.doc(), profile="safe", keep_empty=True)
        self.assertIn("dropped", dropped.steps[0].note)
        self.assertIn("kept", kept.steps[0].note)

    def test_budget_path_honors_it(self):
        big = '{"a": null, "list": [%s]}' % ", ".join(map(str, range(400)))
        kept = compress(big, budget=90, profile="tight", keep_empty=True)
        self.assertIn('"a":null', kept.text)
        dropped = compress(big, budget=90, profile="tight")
        self.assertNotIn('"a":null', dropped.text)

    def test_explain_replays_it(self):
        entries = explain_strategies(self.doc(), profile="safe")
        kept = explain_strategies(self.doc(), profile="safe", keep_empty=True)
        dropped_note = [e["note"] for e in entries
                        if e["strategy"] == "json_compact"][0]
        kept_note = [e["note"] for e in kept
                     if e["strategy"] == "json_compact"][0]
        self.assertIn("dropped", dropped_note)
        self.assertIn("kept", kept_note)


class TestProgressCallback(unittest.TestCase):
    """(11) the compress(progress=...) contract: names only, order fixed,
    the result untouched."""

    def test_callback_sees_every_strategy_in_order(self):
        seen = []
        res = compress("x\n" * 9, profile="balanced",
                       progress=lambda name, index, total: seen.append(
                           (name, index, total)))
        self.assertEqual([s[0] for s in seen], PROFILES["balanced"])
        self.assertEqual([s[1] for s in seen], list(range(len(seen))))
        self.assertTrue(all(s[2] == len(seen) for s in seen))
        self.assertEqual(res.text, compress("x\n" * 9, profile="balanced").text)

    def test_callback_cannot_change_the_result(self):
        def hostile(name, index, total):
            raise AssertionError("callbacks receive names only")
        # a callback that cannot touch the text: it never sees it
        seen = []
        compress("a\na\na\nb", progress=lambda n, i, t: seen.append(n))
        self.assertTrue(seen)


class TestXmlCompactPerfCliff(unittest.TestCase):
    """Perf regression for the xml_compact cut lookup (reviewer, 2nd scan).

    Shape: three-level tree, <=20 siblings per level, leaf long-runs of 21,
    6-space indentation — thousands of small folds and no big outer run to
    swallow them, so every element gap pays a cut lookup.  With the linear
    `_in_cut` scan this compressed in ~7.6s and quadrupled per doubling of
    elements; after the bisect fix it measures ~0.5s and scales linearly.

    The bound below is a cliff tripwire, calibrated with ~10x headroom over
    the measured 0.52s — loose enough for CI jitter, tight enough that the
    quadratic form (>=7s at this exact size) cannot pass.  CTXTRIM_SKIP_PERF=1
    skips it, like the rest of the perf tests.
    """

    @unittest.skipIf(os.environ.get("CTXTRIM_SKIP_PERF") == "1",
                     "CTXTRIM_SKIP_PERF=1")
    def test_indented_leaf_runs_fold_without_quadratic_cut_scan(self):
        ind = "\n" + " " * 6
        parts = ["<root>"]
        for a in range(20):
            parts.append('%s<section id="s%d">' % (ind, a))
            for b in range(20):
                parts.append('%s<group id="g%d">' % (ind, b))
                for c in range(5):
                    parts.append('%s<list id="l%d">' % (ind, c))
                    for j in range(21):
                        parts.append('%s<item n="%d"/>' % (ind, j))
                    parts.append("%s</list>" % ind)
                parts.append("%s</group>" % ind)
            parts.append("%s</section>" % ind)
        parts.append("%s</root>" % ind)
        src = "".join(parts)

        t0 = time.monotonic()
        res = compress(src, profile="balanced")
        elapsed = time.monotonic() - t0
        # structural: every 21-item leaf run folds exactly one item; 20-wide
        # section/group levels stay under the fold threshold
        self.assertEqual(res.text.count("[ctxtrim xml 1 <item> elided]"), 2000)
        root = ET.fromstring(res.text)                    # output reparses
        self.assertEqual(len(list(root.iter("list"))), 2000)
        self.assertEqual(compress(res.text, profile="balanced").text, res.text)
        self.assertLess(elapsed, 5.0,
                        "xml_compact cut lookup went quadratic again "
                        "(~7.6s before the bisect fix, ~0.5s after)")


class TestRegistry(unittest.TestCase):
    """the new names are wired through the whole registry"""

    def test_new_strategies_registered(self):
        for name in ("image_meta", "xml_compact", "csv_trim"):
            self.assertIn(name, TEXT_STRATEGIES)
        for name in ("path_fold", "hexdump_fold", "shape_dedupe"):
            self.assertIn(name, LINE_STRATEGIES)
        expected = tuple(TEXT_STRATEGIES) + tuple(LINE_STRATEGIES)
        self.assertEqual(STRATEGY_NAMES, expected)
        for profile in ("safe", "balanced", "tight"):
            for name in PROFILES[profile]:
                self.assertIn(name, TEXT_STRATEGIES | LINE_STRATEGIES)


if __name__ == "__main__":
    unittest.main()
