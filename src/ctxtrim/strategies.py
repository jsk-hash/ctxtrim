"""ctxtrim.strategies — deterministic, auditable context-shrinking pipeline.

Every strategy is a pure function: same input -> same output. No LLM calls,
no network, no global state. Each strategy reports the characters it saved
so callers can show an exact, per-rule trail.

Strategies come in two kinds:

* text-level: regex/parse over the whole text (ansi, image, blob, json, xml,
  csv, url, head_tail)
* line-level: share ONE split("\\n")/join per compress() run (dedupe, ws,
  prefix, stack, test, diff, path, hexdump, shape) — the pipeline never
  re-splits between them.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
from bisect import bisect_right, insort
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import (Any, Callable, Dict, Iterable, Iterator, List, Optional,
                    Pattern, Sequence, Tuple, Union)
from xml.parsers import expat

# ---------------------------------------------------------------- data types


@dataclass
class Step:
    """One applied strategy and what it saved."""

    strategy: str
    before: int
    after: int
    note: str = ""

    def as_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable view of this step."""
        return {"strategy": self.strategy, "before": self.before,
                "after": self.after, "note": self.note}


@dataclass
class CompressResult:
    """Result of a compress() run.

    Every size (original_chars, final_chars, both token estimates, the
    per-step trail) is counted on the same basis: the text as returned.
    CRLF input gets its CRLF line endings back, and when no strategy fires
    the input's own bytes come back unchanged — so an untouched input has
    original_chars == final_chars and ratio == 0.0."""

    text: str
    original_chars: int
    steps: List[Step] = field(default_factory=list)
    est_tokens_in: int = 0
    est_tokens_out: int = 0

    @property
    def final_chars(self) -> int:
        """Character count of the compressed output, line endings included."""
        return len(self.text)

    @property
    def ratio(self) -> float:
        """Fraction of characters saved: 0.0 means nothing saved, 0.9 means
        90% saved. Exactly 0.0 whenever no strategy fired."""
        if self.original_chars == 0:
            return 0.0
        return 1.0 - self.final_chars / self.original_chars

    def trail(self) -> List[Dict[str, Any]]:
        """Return every applied step as a JSON-serializable dict."""
        return [s.as_dict() for s in self.steps]

    def summary(self) -> str:
        """One-line human summary: chars, ratio, tokens, strategy count."""
        return ("{} -> {} chars ({:.1%} saved, ~{} -> {} tokens, "
                "{} strategies)".format(
                    self.original_chars, self.final_chars, self.ratio,
                    self.est_tokens_in, self.est_tokens_out, len(self.steps)))


Mark = str  # elision marker template


def _marker(kind: str, detail: str) -> str:
    return "[ctxtrim {} {}]".format(kind, detail)


def _short_sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()[:16]


# ------------------------------------------------------------- text strategies
# signature: f(text, ctx) -> (text, note).  "" note means "did not apply".


# --- ansi/osc escape stripping: color codes are the #1 reason identical log
# lines fail to dedupe. Lossless (presentation-only). Skipped entirely when
# the text has no ESC byte.
_CSI_RE = re.compile(r"\x1b\[[0-9;:?]*[ -/]*[@-~]")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ESC2_RE = re.compile(r"\x1b[@-Z\\-_]")

# combined ANSI escape matcher (public: shared with the CLI's display
# sanitation so the two never drift apart)
ANSI_RE = re.compile(r"\x1b\[[0-9;:?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
                     r"|\x1b[@-Z\\-_]")

# C0 control characters and DEL, except tab (kept for alignment)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

# invisible/bidi Unicode (same set the hidden-unicode audit rule covers),
# plus C1 controls and the soft hyphen — replaced with visible \uXXXX text,
# never silently deleted
_HIDDEN_UNICODE_RE = re.compile(u"[\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\ufeff\u0080-\u009f\u00ad]")


def _reveal_hidden(match: "re.Match[str]") -> str:  # type: ignore[name-defined]
    return "\\u%04x" % ord(match.group(0))


def sanitize_text(text: str) -> str:
    """Strip ANSI escape sequences; drop all C0 control characters (except
    tab) and DEL; replace invisible/bidi Unicode, C1 controls and the soft
    hyphen with their visible ``\\uXXXX`` form so hostile text can neither
    fake display output nor vanish silently. Deterministic."""
    text = _CONTROL_RE.sub("", ANSI_RE.sub("", text))
    return _HIDDEN_UNICODE_RE.sub(_reveal_hidden, text)


def sniff_jsonish(text: str) -> bool:
    """True when the text is a JSON document or NDJSON-ish (>=80% parseable).
    Public wrapper over the auto-profile sniffing used by compress()."""
    return _sniff_jsonish(text)


def _ansi_strip(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    if "\x1b" not in text:
        return text, ""
    # legacy sequential order (CSI -> OSC -> ESC2), repeated to a fixed
    # point: this is a strictly stronger cleaner than a single pass —
    # sequences that only become complete after an earlier removal (e.g.
    # ESC ESC[0m]0;title BEL hides an OSC) are also removed. Equal to the
    # legacy output on well-formed input; never longer, never leaves a
    # complete escape sequence behind.
    out = text
    hits = 0
    while True:
        prev = out
        hits += (len(_CSI_RE.findall(out)) + len(_OSC_RE.findall(out))
                 + len(_ESC2_RE.findall(out)))
        out = _ESC2_RE.sub("", _OSC_RE.sub("", _CSI_RE.sub("", out)))
        if out == prev:
            break
    if out == text:
        return text, ""
    return out, "stripped {} ANSI escape sequence(s)".format(hits)


# --- image meta: base64 images (data URIs, or a bare run of base64) become
# one line of metadata. An inline screenshot is the largest thing a tool
# output can carry, and its bytes are unusable to a text model either way —
# what can be *read* is kept instead: the real format (sniffed from the
# magic bytes; the declared MIME type is not trusted), the pixel size and an
# identity digest of the payload.
#
# Only header windows are ever decoded, in pure Python and bounded (a few
# dozen bytes per image, plus a walk over JPEG segment headers): the payload
# itself is hashed as text and never decoded, which is why the package
# carries no general base64 decoder.
_B64_VALUES = {ch: i for i, ch in enumerate(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}

# base64 spelling of each format's first bytes: the PNG signature, JPEG's
# SOI + first marker byte, the GIF header, and RIFF (WebP is confirmed at
# byte 8). A bare run of base64 must start with one of these to count.
_IMAGE_B64_PREFIXES = ("iVBORw0KGgo", "/9j/", "R0lGOD", "UklGR")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/=]{1200,}")
_JPEG_SOF = frozenset((0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                       0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF))
_JPEG_WALK_MAX = 147456     # bytes of segment headers to walk before giving up
_JPEG_SEGMENTS_MAX = 256    # ... or this many segments

_Window = Callable[[int, int], bytes]
_ImageInfo = Tuple[str, Optional[int], Optional[int]]


def _b64_window(payload: str, start: int, stop: int) -> bytes:
    """Bytes [start, stop) of a base64 *payload*, decoded from the few 4-char
    groups that cover them — so a window costs the same whatever the
    payload's size. Shorter than asked for at the payload's end or at the
    first character outside the alphabet (padding included)."""
    first = start // 3
    out = bytearray()
    for group in range(first, -(-stop // 3)):
        chars = payload[group * 4:group * 4 + 4]
        if len(chars) < 4:
            break
        try:
            packed = (_B64_VALUES[chars[0]] << 18) | (_B64_VALUES[chars[1]] << 12) \
                | (_B64_VALUES[chars[2]] << 6) | _B64_VALUES[chars[3]]
        except KeyError:
            break
        out += packed.to_bytes(3, "big")
    skip = start - first * 3
    return bytes(out[skip:skip + stop - start])


def _jpeg_dims(window: _Window) -> Tuple[Optional[int], Optional[int]]:
    """Walk JPEG segment headers up to SOF (the frame header that carries
    the size); EXIF thumbnails and ICC profiles are skipped by length, never
    decoded."""
    pos = 2
    for _ in range(_JPEG_SEGMENTS_MAX):
        seg = window(pos, pos + 4)
        if len(seg) < 2:
            break
        if seg[0] != 0xFF:
            break
        kind = seg[1]
        if kind == 0xFF:                       # fill byte
            pos += 1
            continue
        if kind == 0xD9 or kind == 0xDA:       # end of image / start of scan
            break
        if kind in (0xD8, 0x01) or 0xD0 <= kind <= 0xD7:   # standalone markers
            pos += 2
            continue
        if len(seg) < 4:
            break
        seglen = (seg[2] << 8) | seg[3]
        if seglen < 2:
            break
        if kind in _JPEG_SOF:
            frame = window(pos + 4, pos + 9)   # precision, height, width
            if len(frame) < 5:
                break
            return (int.from_bytes(frame[3:5], "big"),
                    int.from_bytes(frame[1:3], "big"))
        pos += 2 + seglen
        if pos > _JPEG_WALK_MAX:
            break
    return None, None


def _webp_dims(window: _Window) -> Tuple[Optional[int], Optional[int]]:
    chunk = window(12, 16)
    if chunk == b"VP8X":                       # extended: the canvas size
        size = window(24, 30)
        if len(size) == 6:
            return (int.from_bytes(size[:3], "little") + 1,
                    int.from_bytes(size[3:], "little") + 1)
    elif chunk == b"VP8L":                     # lossless: 14-bit size - 1
        bits = window(21, 25)
        if len(bits) == 4:
            value = int.from_bytes(bits, "little")
            return ((value & 0x3FFF) + 1, ((value >> 14) & 0x3FFF) + 1)
    elif chunk == b"VP8 ":                     # lossy: the frame header
        frame = window(23, 30)
        if len(frame) == 7 and frame[:3] == b"\x9d\x01\x2a":
            return (int.from_bytes(frame[3:5], "little") & 0x3FFF,
                    int.from_bytes(frame[5:7], "little") & 0x3FFF)
    return None, None


def _image_info(payload: str) -> Optional[_ImageInfo]:
    """(format, width, height) read from the header of a base64 image, the
    sizes None when the header does not carry them; None when the payload
    does not start with a known image signature. The declared type of a data
    URI is never consulted — the bytes decide."""
    def window(start: int, stop: int) -> bytes:
        return _b64_window(payload, start, stop)

    head = window(0, 12)
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        size = window(16, 24)                  # IHDR: width then height, 32-bit
        if len(size) == 8:
            width = int.from_bytes(size[:4], "big")
            height = int.from_bytes(size[4:], "big")
            return ("png", width or None, height or None)
        return ("png", None, None)
    if head[:6] in (b"GIF87a", b"GIF89a"):
        size = window(6, 10)                   # logical screen descriptor
        if len(size) == 4:
            return ("gif", int.from_bytes(size[:2], "little") or None,
                    int.from_bytes(size[2:], "little") or None)
        return ("gif", None, None)
    if head[:4] == b"RIFF" and window(8, 12) == b"WEBP":
        width, height = _webp_dims(window)
        return ("webp", width, height)
    if head[:2] == b"\xff\xd8":
        return ("jpeg",) + _jpeg_dims(window)
    return None


def _image_marker(info: _ImageInfo, payload: str) -> str:
    kind, width, height = info
    size = "{}x{}".format(width, height) if width and height else "?x?"
    padded = len(payload) - len(payload.rstrip("="))
    nbytes = len(payload) // 4 * 3 - padded
    return _marker("image", "{} {} {} bytes sha256={}".format(
        kind, size, nbytes, _short_sha(payload)))


def _image_meta(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    hits = 0
    kinds: Counter = Counter()

    def replace(payload: str, whole: str) -> str:
        nonlocal hits
        info = _image_info(payload)
        if info is None:
            return whole
        marker = _image_marker(info, payload)
        if len(marker) >= len(whole):
            return whole                    # a tiny image: the marker would grow
        hits += 1
        kinds[info[0]] += 1
        return marker

    out = text
    if "data:" in out:
        out = _DATAURI_RE.sub(
            lambda m: replace(m.group(1), m.group(0)), out)
    if len(out) >= 1200 and any(prefix in out for prefix in _IMAGE_B64_PREFIXES):
        out = _B64_RUN_RE.sub(
            lambda m: replace(m.group(0), m.group(0)) if m.group(0).startswith(
                _IMAGE_B64_PREFIXES) else m.group(0), out)
    if hits == 0:
        return text, ""
    return out, "replaced {} image(s) with format/size/digest ({})".format(
        hits, ", ".join("{} x{}".format(kind, n)
                        for kind, n in sorted(kinds.items())))


# --- blob placeholders: giant base64/hex/data-URI payloads -> digest line
# threshold kept deliberately high (1200+) to avoid false positives on long
# URLs / paths / repeated words; data URIs are distinctive at any length.
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{1200,}|[a-fA-F0-9]{1200,}")
_DATAURI_RE = re.compile(
    r"data:[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+;base64,([A-Za-z0-9+/=]+)")


def _blob_placeholder(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    hits = 0

    def sub(m: "re.Match[str]") -> str:  # type: ignore[name-defined]
        nonlocal hits
        hits += 1
        payload = m.group(0)
        return _marker("blob", "{} chars sha256={}".format(len(payload), _short_sha(payload)))

    text2 = text
    if "data:" in text:
        text2 = _DATAURI_RE.sub(sub, text2)
    if len(text2) >= 1200:  # shorter texts cannot match either blob pattern
        text2 = _BLOB_RE.sub(sub, text2)
    if hits == 0:
        return text, ""
    return text2, "{} blob(s) replaced by sha256 digest".format(hits)


# --- JSON compaction: drop empty fields, shrink long values/arrays.
# Handles one full document, or NDJSON (one JSON value per line) as a
# fallback for streaming tool output.
_ARRAY_KEEP = 10          # keep first/last N items of long arrays
_VALUE_TRUNCATE = 1600    # max chars kept of any single string value
_DUP_VALUE_MIN = 24       # repeated string values must be at least this long
_DUP_VALUE_COUNT = 4      # ... and occur at least this often in one array


def _dup_value_counts(items: List[Any]) -> Counter:
    """Frequency of long string values across the direct fields of the dicts
    in a list (log-like arrays repeat span ids / urls / messages)."""
    counter: Counter = Counter()
    for item in items:
        if isinstance(item, dict):
            for v in item.values():
                if isinstance(v, str) and len(v) >= _DUP_VALUE_MIN:
                    counter[v] += 1
    return counter


# A string value that ENDS with exactly the trim marker json_compact emits
# is pass-N output re-read: the marker names the original payload's sha,
# and re-truncating would hash text that already contains a marker — the
# sha would stop naming the payload (G2). Detection is deliberately
# conservative: the full marker shape with a parseable hex digest, anchored
# at the very end of the value, nothing looser.
_STRING_MARKER_TAIL_RE = re.compile(
    r"\[ctxtrim string \+\d{1,10} chars sha256=[0-9a-f]{16}\]\Z")


def _has_elision_marker(items: List[Any]) -> bool:
    """Does this list already carry an array-elision marker (a dict with
    exactly the one key "ctxtrim_elided" mapped to an integer)? Such a list
    is pass-N output re-read: re-eliding it would rewrite the count the
    marker states (G1), so the caller leaves the list exactly as it is."""
    for item in items:
        if isinstance(item, dict) and len(item) == 1 \
                and isinstance(item.get("ctxtrim_elided"), int) \
                and not isinstance(item.get("ctxtrim_elided"), bool):
            return True
    return False


def _compact_json(node: Any,
                  dup_counts: Optional[Counter] = None,
                  dup_seen: Optional[Dict[str, int]] = None,
                  array_keep: Optional[int] = None,
                  value_truncate: Optional[int] = None,
                  keep_empty: bool = False) -> Tuple[Any, int]:
    """Return (new_node, chars_saved). Deterministic; order preserved.

    array_keep / value_truncate override the default limits (used by the
    budget-aware json_budget strategy to shrink progressively harder).
    keep_empty keeps null / "" / [] / {} fields where they are (for
    consumers that read the document against a fixed schema).

    json_compact's own output is a fixed point: a value that already ends
    with the trim marker is never re-truncated or re-hashed (G2), and a
    list that already carries an elision marker is never re-elided (G1) —
    a marker's bytes and count stay exactly as they were written."""
    keep = _ARRAY_KEEP if array_keep is None else array_keep
    trunc = _VALUE_TRUNCATE if value_truncate is None else value_truncate
    saved = 0
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if not keep_empty and (v is None or v == "" or v == [] or v == {}):
                saved += len(json.dumps({k: v}, ensure_ascii=False)) - 2
                continue
            nv, s = _compact_json(v, dup_counts, dup_seen, array_keep,
                                  value_truncate, keep_empty)
            saved += s
            out[k] = nv
        return out, saved
    if isinstance(node, list):
        if len(node) > keep * 2 and not _has_elision_marker(node):
            counts = _dup_value_counts(node)
            head = node[:keep]
            tail = node[-keep:]
            elided = len(node) - keep * 2
            seen: Dict[str, int] = {}
            kept_head, s1 = _compact_json(head, counts, seen, array_keep,
                                          value_truncate, keep_empty)
            kept_tail, s2 = _compact_json(tail, counts, seen, array_keep,
                                          value_truncate, keep_empty)
            saved += s1 + s2
            dropped = json.dumps(node, ensure_ascii=False)
            marker_list = [{"ctxtrim_elided": elided}]
            saved += len(dropped) - len(json.dumps(kept_head + marker_list + kept_tail,
                                                   ensure_ascii=False))
            return kept_head + marker_list + kept_tail, saved
        counts = _dup_value_counts(node)
        seen: Dict[str, int] = {}
        out_items = []
        for item in node:
            ni, s = _compact_json(item, counts, seen, array_keep,
                                  value_truncate, keep_empty)
            saved += s
            out_items.append(ni)
        return out_items, saved
    if isinstance(node, str):
        if _STRING_MARKER_TAIL_RE.search(node):
            # pass-N output re-read: the marker names the ORIGINAL payload's
            # sha — re-truncating would re-hash already-marked text and the
            # marker would stop telling the truth (G2).  Its bytes are
            # stable from the pass that created them.
            return node, saved
        if dup_counts is not None and dup_seen is not None \
                and len(node) >= _DUP_VALUE_MIN \
                and dup_counts.get(node, 0) >= _DUP_VALUE_COUNT:
            seen_n = dup_seen.get(node, 0)
            dup_seen[node] = seen_n + 1
            if seen_n > 0:
                marker = _marker("dup", "sha256={} repeat {} of {}".format(
                    _short_sha(node), seen_n + 1, dup_counts[node]))
                saved += len(node) - len(marker)
                return marker, saved
            return node, saved  # first occurrence stays verbatim
        if len(node) > trunc:
            kept = node[:trunc]
            saved += len(node) - len(kept)
            return kept + _marker("string", "+{} chars sha256={}".format(
                len(node) - trunc, _short_sha(node))), saved
        return node, saved
    return node, saved


def _parse_maybe(v: str) -> Optional[Any]:
    s = v.strip()
    if s[:1] not in ("{", "["):
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None
    except RecursionError:
        return None  # absurdly deep nesting: treat as not JSON


def _compact_ndjson(text: str, keep_empty: bool = False) -> Optional[Tuple[str, int, int]]:
    """Compact NDJSON (one JSON value per line). Returns
    (out_text, lines_compacted, total_lines) or None when the text is not
    NDJSON-ish (>=3 non-blank lines, >=80% parse as JSON)."""
    lines = [ln for ln in text.split("\n")]
    nonblank = [ln for ln in lines if ln.strip()]
    if len(nonblank) < 3:
        return None
    parsed = [(i, _parse_maybe(ln)) for i, ln in enumerate(lines)]
    good = [p for p in parsed if p[1] is not None]
    if len(good) < 0.8 * len(nonblank):
        return None
    # repeated long values (span/trace ids, urls) are counted ACROSS lines
    counts = _dup_value_counts([node for _, node in good])
    seen: Dict[str, int] = {}
    out_lines: List[str] = []
    compacted = 0
    for i, node in parsed:
        if node is None:
            out_lines.append(lines[i])
            continue
        compact, saved = _compact_json(node, counts, seen, keep_empty=keep_empty)
        if saved <= 0:
            out_lines.append(lines[i])
            continue
        compacted += 1
        out_lines.append(json.dumps(compact, ensure_ascii=False,
                                    separators=(",", ":")))
    if compacted == 0:
        return None
    return "\n".join(out_lines), compacted, len(good)


_JSON_COMPACT_NOTE = "JSON compacted (empty fields dropped, arrays/values trimmed)"
_JSON_COMPACT_KEPT_NOTE = "JSON compacted (empty fields kept, arrays/values trimmed)"


def _json_compact(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    keep_empty = bool(ctx.get("keep_empty"))
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            node = json.loads(text)
        except ValueError:
            node = None
        except RecursionError:
            return text, ""  # absurdly deep nesting: leave it alone
        if node is not None:
            try:
                compact, saved = _compact_json(node, keep_empty=keep_empty)
            except RecursionError:
                return text, ""
            if saved > 0:
                out = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
                return out, _JSON_COMPACT_KEPT_NOTE if keep_empty else _JSON_COMPACT_NOTE
            return text, ""
    try:
        nd = _compact_ndjson(text, keep_empty=keep_empty)
    except RecursionError:
        return text, ""
    if nd is not None:
        out, compacted, total = nd
        return out, "NDJSON compacted ({}/{} JSON lines)".format(compacted, total)
    return text, ""


# --- budget-aware JSON shrink: progressive structure-aware compaction so a
# hard budget produces *still-parseable* JSON whenever possible; only when
# even the most aggressive level does not fit does head_tail cut the bytes.
_JSON_BUDGET_LEVELS = (
    (3, 400),   # arrays keep 3 head+3 tail, string values capped at 400
    (1, 120),   # most aggressive: 1+1 items, 120-char values
)


def _json_budget(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    budget = ctx.get("budget")
    if not budget or len(text) <= budget:
        return text, ""
    if text.strip()[:1] not in ("{", "["):
        return text, ""
    try:
        node = json.loads(text)
    except (ValueError, RecursionError):
        return text, ""
    for keep, trunc in _JSON_BUDGET_LEVELS:
        try:
            compact, _saved = _compact_json(node, array_keep=keep,
                                            value_truncate=trunc,
                                            keep_empty=bool(ctx.get("keep_empty")))
            out = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
        except RecursionError:
            return text, ""
        if len(out) <= budget:
            return out, ("JSON shrunk to budget structure-aware "
                         "(still valid JSON, arrays {}+{}, values {} chars)".format(
                             keep, keep, trunc))
    return text, ""  # head_tail remains the last-resort byte cut


# --- XML / HTML compaction. For a document that parses — well-formed XML
# (expat), or HTML whose tags are balanced, void elements aside
# (html.parser) — three transforms:
#   * comments are dropped (ctxtrim's own marker comments stay);
#   * whitespace-only text between elements is removed where the parent
#     holds elements only: never in mixed content, never under
#     xml:space="preserve" or inside <pre>-like elements, and in (X)HTML
#     never around inline elements, where that space is rendered;
#   * a run of same-tag siblings longer than 2*KEEP keeps its first and
#     last KEEP elements; the middle gives way to one marker comment.
# Everything else is the input, byte for byte: the document is edited by
# cutting out whole spans and never re-serialised, so namespace prefixes,
# attribute quoting, entity and CDATA spelling all survive. The result is
# parsed again before it is returned; on any doubt the input comes back.
_XML_SIBLING_KEEP = 10
_XML_MAX_CHARS = 8 * 1024 * 1024
_XML_MAX_ELEMENTS = 300000     # more, and the per-element bookkeeping costs more than it saves
_XML_PRESERVE_TAGS = frozenset(("pre", "textarea", "listing", "xmp", "plaintext"))
# (X)HTML phrasing content: whitespace next to it is rendered, and a run of
# it is prose, not records — neither is touched
_HTML_INLINE = frozenset((
    "a", "abbr", "audio", "b", "bdi", "bdo", "button", "cite", "code",
    "data", "dfn", "em", "embed", "i", "iframe", "img", "input", "kbd",
    "label", "map", "mark", "math", "meter", "noscript", "object", "output",
    "picture", "progress", "q", "rp", "rt", "ruby", "s", "samp", "select",
    "small", "span", "strong", "sub", "sup", "svg", "template", "time", "u",
    "var", "video"))
_HTML_VOID = frozenset((
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame",
    "hr", "img", "input", "keygen", "link", "meta", "param", "source",
    "track", "wbr"))
_XML_ENTITY_DECL = "<!ENTITY"      # a document that defines entities is left alone


def _is_inline(name: str, inline_aware: bool) -> bool:
    """Is *name* a phrasing element whose neighbouring whitespace is
    rendered? Only asked of (X)HTML."""
    return inline_aware and name.rsplit(":", 1)[-1].lower() in _HTML_INLINE
_XML_MARKER_PREFIX = "[ctxtrim "
_HTML_COMMENT_CLOSE = re.compile(r"--\s*>")   # html.parser's comment terminator
_XML_END_TAG_OK = (">", " ", "\t", "\r", "\n")

_Markup = Tuple[Any, List["_XmlNode"], List["_XmlNode"], List[Tuple[int, int]]]


class _XmlNode:
    """One element located in the source: where its tags are, its element
    children and the comments between them (document order), whether
    whitespace is preserved inside it, and how many elements its subtree
    holds (filled in before editing)."""

    __slots__ = ("name", "open_start", "open_end", "close_start", "close_end",
                 "empty", "parent", "children", "comments", "preserve", "size")

    def __init__(self, name: str, open_start: int, open_end: int,
                 parent: Optional["_XmlNode"], preserve: bool) -> None:
        self.name = name
        self.open_start = open_start
        self.open_end = open_end
        self.close_start = -1        # set when the end tag is located
        self.close_end = -1
        self.empty = False
        self.parent = parent
        self.children: List["_XmlNode"] = []
        self.comments: List[Tuple[int, int]] = []
        self.preserve = preserve
        self.size = 1


class _MarkupAbort(Exception):
    """A sanity check on a reported position or on the tag balance failed:
    leave the document exactly as it is."""


def _markup_like(text: str) -> bool:
    """Cheap gate: does the text begin like a markup document — an XML
    declaration or processing instruction, a <!DOCTYPE / <!--, or a tag?"""
    head = text[:64].lstrip("\ufeff \t\r\n")
    return head[:1] == "<" and (head[1:2].isalpha() or head[1:2] in "!?")


def _node_preserve(name: str, attrs: Dict[str, Any],
                   parent: Optional[_XmlNode]) -> bool:
    """Whether whitespace inside the element must survive: inherited, set
    by <pre>-like tags, or decided by xml:space on this very element."""
    preserve = parent.preserve if parent is not None else False
    if name.lower() in _XML_PRESERVE_TAGS:
        preserve = True
    if "xml:space" in attrs:
        preserve = attrs["xml:space"] == "preserve"
    return preserve


def _open_node(name: str, start: int, end: int, empty: bool,
               attrs: Dict[str, Any], stack: List[_XmlNode],
               roots: List[_XmlNode], elements: List[_XmlNode]) -> None:
    """Register an element whose start tag spans [start, end) and open it
    (an empty element never opens: it has no end tag to wait for). Too many
    elements abort the collection: the document is left as it is."""
    if len(elements) >= _XML_MAX_ELEMENTS:
        raise _MarkupAbort()
    parent = stack[-1] if stack else None
    node = _XmlNode(name, start, end, parent,
                    _node_preserve(name, attrs, parent))
    node.empty = empty
    if empty:                      # <a/> has no end tag of its own
        node.close_start = node.close_end = end
    elements.append(node)
    (parent.children if parent is not None else roots).append(node)
    if not empty:
        stack.append(node)


def _xml_tag_end(data: bytes, start: int) -> int:
    """Index just past the '>' closing the tag that begins at *start*
    (quote-aware: a '>' inside an attribute value does not close it)."""
    quote = 0
    i = start + 1
    n = len(data)
    while i < n:
        c = data[i]
        if quote:
            if c == quote:
                quote = 0
        elif c == 0x22 or c == 0x27:       # " or '
            quote = c
        elif c == 0x3E:                    # >
            return i + 1
        i += 1
    return -1


def _collect_xml(text: str) -> Optional[_Markup]:
    """Parse *text* as XML with expat and locate every element and comment
    in its UTF-8 bytes. None unless the text is one well-formed document
    and every reported position passes its sanity check. External DTDs are
    never fetched: the document is only cut up, in memory."""
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        return None
    parser = expat.ParserCreate()
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    elements: List[_XmlNode] = []
    roots: List[_XmlNode] = []
    comments: List[Tuple[int, int]] = []
    stack: List[_XmlNode] = []

    def start(name: str, attrs: Dict[str, str]) -> None:
        i = parser.CurrentByteIndex
        if not 0 <= i < len(data) or data[i] != 0x3C:        # <
            raise _MarkupAbort()
        end = _xml_tag_end(data, i)
        if end < 0:
            raise _MarkupAbort()
        _open_node(name, i, end, data[end - 2:end] == b"/>", attrs,
                   stack, roots, elements)

    def end(name: str) -> None:
        node = stack[-1] if stack else None
        if node is None or node.name != name:
            # expat reports an end for self-closed elements too, with its
            # byte index after the tag; the start handler closed it already
            # (empty=True) — ignore when that is the element just registered
            recent = elements[-1] if elements else None
            if recent is not None and recent.empty and recent.name == name:
                return
            raise _MarkupAbort()       # a close without its open: tag soup
        stack.pop()
        i = parser.CurrentByteIndex
        raw = name.encode("utf-8")
        after = i + 2 + len(raw)
        # the end tag expat reports must be this element's, where it says
        if data[i:after] != b"</" + raw \
                or data[after:after + 1] not in (b">", b" ", b"\t", b"\r", b"\n"):
            raise _MarkupAbort()
        close = data.find(b">", i)
        if close < 0:
            raise _MarkupAbort()
        node.close_start, node.close_end = i, close + 1

    def comment(_body: str) -> None:
        i = parser.CurrentByteIndex
        if data[i:i + 4] != b"<!--":
            raise _MarkupAbort()
        close = data.find(b"-->", i + 4)
        if close < 0:
            raise _MarkupAbort()
        (stack[-1].comments if stack else comments).append((i, close + 3))

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CommentHandler = comment
    try:
        parser.Parse(text, True)
    except Exception:            # not well-formed, or a sanity check failed
        return None
    return (data, roots, elements, comments) if not stack else None


class _HtmlCollector(HTMLParser):
    """Locate the elements and comments of an HTML document. html.parser
    accepts any tag soup, so balance is checked here: an end tag must close
    the innermost open element and nothing may stay open at the end (void
    elements never open). A document that fails — one with omitted </p>,
    </li>, ... end tags — is not touched at all."""

    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=False)
        self.text = text
        self.elements: List[_XmlNode] = []
        self.roots: List[_XmlNode] = []
        self.comments: List[Tuple[int, int]] = []
        self.stack: List[_XmlNode] = []
        self._line_starts: Optional[List[int]] = None

    def _offset(self) -> int:
        """Absolute index of the construct being reported (getpos() counts
        lines and characters within a line)."""
        line, column = self.getpos()
        if self._line_starts is None:
            self._line_starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        return self._line_starts[line - 1] + column

    def _start(self, tag: str, attrs: List[Tuple[str, Optional[str]]],
               empty: bool) -> None:
        start = self._offset()
        raw = self.get_starttag_text() or ""
        if not self.text.startswith(raw, start):
            raise _MarkupAbort()
        _open_node(tag, start, start + len(raw), empty, dict(attrs),
                   self.stack, self.roots, self.elements)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._start(tag, attrs, tag in _HTML_VOID)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._start(tag, attrs, True)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1].name != tag:
            raise _MarkupAbort()
        node = self.stack.pop()
        start = self._offset()
        close = self.text.find(">", start)
        if close < 0 or not re.match(r"</\s*" + re.escape(tag) + r"\s*>",
                                     self.text[start:close + 1]):
            raise _MarkupAbort()
        node.close_start, node.close_end = start, close + 1

    def handle_comment(self, data: str) -> None:
        start = self._offset()
        close = _HTML_COMMENT_CLOSE.search(self.text, start + 4)
        if not self.text.startswith("<!--", start) or close is None:
            raise _MarkupAbort()     # a bogus comment (<!foo>, <?foo?>): not ours to cut
        strict = self.text.find("-->", start + 4)
        if strict < 0 or strict + 3 != close.end():
            # html.parser also ends a comment at "-- >", but HTML5 and every
            # browser end it at the first "-->" only. Where the two differ,
            # text the browser hides inside the comment would survive the
            # cut as visible content — leave the document alone.
            raise _MarkupAbort()
        (self.stack[-1].comments if self.stack else self.comments).append(
            (start, close.end()))


def _collect_html(text: str) -> Optional[_Markup]:
    """Locate every element and comment of a tag-balanced HTML document
    (see _HtmlCollector); None when the tags do not balance."""
    collector = _HtmlCollector(text)
    try:
        collector.feed(text)
        collector.close()
    except Exception:            # tags do not balance, or a sanity check failed
        return None
    return (text, collector.roots, collector.elements, collector.comments) \
        if not collector.stack else None


def _all_comments(elements: List[_XmlNode],
                  top: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Every comment of the document — the ones outside the root plus the
    ones inside elements (each element holds its own) — in document order."""
    return sorted(top + [c for node in elements for c in node.comments])


def _elision_marker(seq: Any, count: int, tag: str) -> Any:
    """The one marker standing in for *count* elided <tag> siblings, in the
    document's own encoding (bytes or str). A tag written with "--" cannot
    live inside a comment; its runs of dashes are folded."""
    text = "<!-- [ctxtrim xml {} <{}> elided] -->".format(
        count, re.sub(r"-{2,}", "-", tag))
    return text.encode("utf-8") if isinstance(seq, bytes) else text


def _compact_markup(seq: Any, roots: List[_XmlNode], elements: List[_XmlNode],
                    comments: List[Tuple[int, int]], inline_aware: bool
                    ) -> Optional[Tuple[Any, Dict[str, Any]]]:
    """Cut the edits out of *seq* (UTF-8 bytes for XML, str for HTML) and
    return (new_seq, what was done), or None when there is nothing to do.
    *comments* are the comments outside the root; the rest hang off their
    elements."""
    edits: List[Tuple[int, int, Any]] = []     # (start, end, replacement; None = cut)
    marker_prefix = _XML_MARKER_PREFIX.encode("utf-8") \
        if isinstance(seq, bytes) else _XML_MARKER_PREFIX
    dropped = 0
    for s, e in _all_comments(elements, comments):   # wherever they are
        if not seq[s + 4:e].strip().startswith(marker_prefix):
            edits.append((s, e, None))
            dropped += 1

    # Subtree sizes: reversed document order is post-order — every
    # descendant is in `elements` after its ancestor, so reversed, a node's
    # own subtree is final before its size reaches the parent.  In plain
    # document order a parent received the child's size before the child
    # had accumulated its own children, and any folded sibling nested two
    # or more levels deep undercounted its elided nodes — the reparse
    # account then failed and the whole compaction silently bailed.
    for node in reversed(elements):
        if node.parent is not None:
            node.parent.size += node.size
    keep = _XML_SIBLING_KEEP
    elided = runs = gaps = 0
    tags: Counter = Counter()
    # fold spans, kept sorted by start (parallel ends).  They are pairwise
    # disjoint — an inner run inside an outer cut is absorbed and never
    # registered — so the candidate for *pos* is the last one whose start
    # is <= pos, found by bisect: O(log n) on documents with thousands of
    # folds (a linear scan made wide shallow trees quadratic).
    cuts_starts: List[int] = []
    cuts_ends: List[int] = []

    def _in_cut(pos: int) -> bool:
        """Is *pos* inside a span an outer fold already removes?  Edits
        there are absorbed by the bigger cut — registering and tallying
        them would count their nodes and markers twice and break the
        reparse account (two-level nested runs used to bail whole)."""
        i = bisect_right(cuts_starts, pos) - 1
        return i >= 0 and pos < cuts_ends[i]

    for node in elements:
        kids = node.children
        if not kids:
            continue
        # Element-only content = nothing but whitespace (comments aside)
        # between the child elements, from the open tag to the close tag.
        # Each span is (start, end, inline?): None for a comment.
        spans = sorted([(k.open_start, k.close_end, _is_inline(k.name, inline_aware))
                        for k in kids]
                       + [(s, e, None) for s, e in node.comments])
        pos = node.open_end
        elements_only = True
        for s, e, _inline in spans:
            if seq[pos:s].strip():
                elements_only = False
                break
            pos = e
        if not elements_only or node.preserve or seq[pos:node.close_start].strip():
            continue             # mixed content or preserve: nothing is touched
        # In (X)HTML the whitespace between two inline elements is rendered
        # (a space); everywhere else in element-only content it is not. So a
        # gap is dropped unless the elements on BOTH of its sides are inline
        # — comments do not count, they are on their way out. The same rule
        # guards the edges of the content: the gaps before the first and
        # after the last child stay when that child is inline, because a
        # renderer can show them too.
        element_spans = [(s, e, inline) for s, e, inline in spans
                         if inline is not None]
        first_inline = bool(element_spans[0][2]) if element_spans else False
        last_inline = bool(element_spans[-1][2]) if element_spans else False
        pos = node.open_end
        prev_inline = False
        for idx, (s, e, is_inline) in enumerate(spans):
            if s > pos:
                gap_keep = (prev_inline and is_inline is True) \
                    or (idx == 0 and first_inline)   # the gap before the first child
                if not gap_keep and not (_in_cut(pos) or _in_cut(s - 1)):
                    edits.append((pos, s, None))
                    gaps += 1
            pos = e
            if is_inline is not None:
                prev_inline = bool(is_inline)
        if node.close_start > pos and not last_inline \
                and not (_in_cut(pos) or _in_cut(node.close_start - 1)):
            edits.append((pos, node.close_start, None))
            gaps += 1
        i = 0
        while i < len(kids):     # runs of same-tag siblings keep head and tail
            j = i + 1
            while j < len(kids) and kids[j].name == kids[i].name:
                j += 1
            tag = kids[i].name
            if j - i > 2 * keep and not _is_inline(tag, inline_aware):
                first, last = kids[i + keep], kids[j - keep - 1]
                if not (_in_cut(first.open_start)
                        or _in_cut(last.close_end - 1)):
                    insort(cuts_starts, first.open_start)
                    insort(cuts_ends, last.close_end)
                    edits.append((first.open_start, last.close_end, None))
                    edits.append((first.open_start, first.open_start,
                                  _elision_marker(seq, j - i - 2 * keep, tag)))
                    elided += sum(k.size for k in kids[i + keep:j - keep])
                    runs += 1
                    tags[tag] += j - i - 2 * keep
                # a run inside an outer cut is absorbed by it: no edits of
                # its own, nothing tallied — the cut removes it wholesale
            i = j
    if not edits:
        return None
    # at one start, an insertion goes first so its marker lands ahead of the
    # cut it belongs to; anything inside a cut already taken is gone with it
    edits.sort(key=lambda e: (e[0], e[1] - e[0]))
    out: List[Any] = []
    pos = cut_end = 0
    for s, e, repl in edits:
        if s < cut_end:
            if e <= cut_end:
                continue
            return None          # partially overlapping spans: refuse
        out.append(seq[pos:s])
        if repl is not None:
            out.append(repl)
        pos = cut_end = e
    out.append(seq[pos:])
    return seq[:0].join(out), {"dropped": dropped, "elided": elided,
                               "runs": runs, "gaps": gaps, "tags": tags}


def _xml_compact(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    """Compact a whole XML document, or HTML whose tags balance; anything
    else (a fragment, a log with markup in it, tag soup, a document that
    defines entities) comes back unchanged."""
    if len(text) > _XML_MAX_CHARS or _XML_ENTITY_DECL in text \
            or not _markup_like(text):
        return text, ""
    markup = _collect_xml(text)
    is_html = False
    if markup is None:
        markup = _collect_html(text)
        if markup is None:
            return text, ""
        is_html = True
    seq, roots, elements, comments = markup
    # (X)HTML renders the whitespace next to inline elements
    inline_aware = is_html or any(
        r.name.rsplit(":", 1)[-1].lower() == "html" for r in roots)
    done = _compact_markup(seq, roots, elements, comments, inline_aware)
    if done is None:
        return text, ""
    new, info = done
    new_text = new.decode("utf-8") if isinstance(new, bytes) else new
    if new_text == text:
        return text, ""
    # the compacted document must parse again, with exactly the elements
    # that were not elided and no comment left but ctxtrim's markers
    check = _collect_html(new_text) if is_html else _collect_xml(new_text)
    if check is None \
            or [r.name for r in check[1]] != [r.name for r in roots] \
            or len(check[2]) != len(elements) - info["elided"] \
            or len(_all_comments(check[2], check[3])) \
            != len(_all_comments(elements, comments)) - info["dropped"] + info["runs"]:
        return text, ""
    parts = []
    if info["dropped"]:
        parts.append("{} comment(s) dropped".format(info["dropped"]))
    if info["elided"]:
        tags = info["tags"]
        if len(tags) == 1:
            tag, count = next(iter(tags.items()))
            parts.append("{} <{}> element(s) elided".format(count, tag))
        else:
            # the count is whole nodes (descendants included), and "folded"
            # because a run absorbed inside an outer cut is not counted
            parts.append("{} element(s) elided in {} folded run(s)".format(
                info["elided"], info["runs"]))
    if info["gaps"]:
        parts.append("whitespace between elements removed")
    return new_text, "{} compacted ({})".format(
        "HTML" if is_html else "XML", ", ".join(parts))


# --- CSV / TSV column trim. A table whose rows all have the same number of
# fields loses two things a reader never needed: columns that are empty in
# every row, and the space padding of pretty-printed output — but only
# padding that really aligns (cells of equal width, or flush-left cells with
# ragged ends): prose with commas has neither, so it is left alone. Quoted
# cells are kept exactly as written, and the result is parsed again with
# the csv module against the input before it is accepted.
_CSV_MIN_ROWS = 3
_CSV_MAX_FIELD = 512          # a longer cell means this is not a table
_CSV_DELIMS = ("\t", ",")     # TSV wins when both would parse
_CSV_PAD = " \t"
_CsvField = Tuple[str, bool]  # (raw field text, was quoted)


def _csv_split(line: str, delim: str) -> Optional[List[_CsvField]]:
    """The raw fields of one record, each with a quote-aware "was quoted"
    flag. None when a quoted field is still open at the end of the line (the
    record continues on the next line: not a single-line table)."""
    fields: List[_CsvField] = []
    i = 0
    while True:
        quoted = line.startswith('"', i)
        j = i
        if quoted:
            k = i + 1
            while True:
                k = line.find('"', k)
                if k < 0:
                    return None
                if line.startswith('""', k):     # an escaped quote
                    k += 2
                    continue
                break
            j = k + 1
        k = line.find(delim, j)
        fields.append((line[i:k if k >= 0 else len(line)], quoted))
        if k < 0:
            return fields
        i = k + 1


def _csv_trim(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    lines = text.split("\n")
    first, last = 0, len(lines) - 1
    while first <= last and not lines[first].strip():
        first += 1
    while last >= first and not lines[last].strip():
        last -= 1
    if last - first + 1 < _CSV_MIN_ROWS:
        return text, ""
    rows = lines[first:last + 1]
    if any(not row.strip() for row in rows):
        return text, ""           # a blank line inside: not one plain table
    for delim in _CSV_DELIMS:
        if any(delim not in row for row in rows):
            continue
        # quote-aware: a comma inside quotes is not a separator (a raw
        # comma count would give the rows of a quoted table unequal counts)
        splits = [_csv_split(row, delim) for row in rows]
        if None in splits:
            continue               # a quoted field spans lines: not this delimiter
        counts = {len(s) for s in splits}
        if len(counts) == 1 and counts != {1}:
            break
    else:
        return text, ""
    fields = splits                # the quote-aware split is already done
    ncols = len(fields[0])
    if ncols < 2 or any(len(f) != ncols for f in fields):
        return text, ""
    if any(max(len(f) for f, _ in split) > _CSV_MAX_FIELD for split in fields):
        return text, ""
    try:
        values = list(csv.reader(rows, delimiter=delim))
    except csv.Error:
        return text, ""
    if len(values) != len(rows) or any(len(v) != ncols for v in values):
        return text, ""
    # a column is droppable when every cell below the first row is empty:
    # fully empty columns, and header-only leftovers of pretty-printed
    # tables. What was dropped is said in the note, so nothing is silent.
    dropped_labels: List[str] = []
    empty = []
    for c in range(ncols):
        if all(not values[r][c].strip() for r in range(1, len(values))):
            empty.append(True)
            if values[0][c].strip():
                dropped_labels.append(values[0][c].strip()[:24])
        else:
            empty.append(False)
    if all(empty):
        return text, ""
    trim = [_csv_column_padded([f[c] for f in fields]) for c in range(ncols)]
    keep = [c for c in range(ncols) if not empty[c]]
    out_rows = [delim.join(
        f[c][0].strip(_CSV_PAD) if trim[c] and not f[c][1] else f[c][0]
        for c in keep) for f in fields]
    # the promise: every non-empty value still parses to what it was (minus
    # the padding of unquoted cells in a padded column)
    try:
        check = list(csv.reader(out_rows, delimiter=delim))
    except csv.Error:
        return text, ""
    for r, got in enumerate(check):
        if len(got) != len(keep):
            return text, ""
        for k, c in enumerate(keep):
            want = values[r][c]
            if got[k] != want and not (
                    trim[c] and not fields[r][c][1]
                    and got[k] == want.strip(_CSV_PAD)):
                return text, ""
    out = "\n".join(lines[:first] + out_rows + lines[last + 1:])
    if out == text:
        return text, ""
    done = []
    if len(keep) < ncols:
        done.append("{} column(s) dropped".format(ncols - len(keep)))
        if dropped_labels:
            shown = ", ".join(dropped_labels[:3])
            if len(dropped_labels) > 3:
                shown += ", …"
            done.append("({})".format(shown))
    if any(trim):
        done.append("padding trimmed in {} column(s)".format(sum(trim)))
    return out, "{} table trimmed ({})".format(
        "TSV" if delim == "\t" else "CSV", ", ".join(done))


def _csv_column_padded(cells: List[_CsvField]) -> bool:
    """Do the unquoted, non-empty cells of one column line up — equal total
    width, or flush-left with ragged ends — with contents of different
    lengths? That is alignment padding (right-aligned tables pad to equal
    width, so the equal-width rule catches them too). A uniform leading
    space of uneven widths is the "one space after the comma" style — prose
    has it — so it is kept as well."""
    live = [raw for raw, quoted in cells
            if not quoted and raw.strip(_CSV_PAD)]
    if len(live) < 2:
        return False
    contents = {len(raw.strip(_CSV_PAD)) for raw in live}
    if len(contents) == 1:
        return False
    widths = {len(raw) for raw in live}
    leads = {len(raw) - len(raw.lstrip(_CSV_PAD)) for raw in live}
    trails = {len(raw) - len(raw.rstrip(_CSV_PAD)) for raw in live}
    return len(widths) == 1 or (leads == {0} and len(trails) > 1)


# --- URL tracking-parameter strip: only long URLs (>=80 chars) that carry
# known tracking params are touched; short/functional URLs stay byte-identical.
_URL_RE = re.compile(r"https?://[^\s\"'<>\\]+")
_TRACKING_PARAMS = frozenset({
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "dclid",
    "twclid", "igshid", "mc_cid", "mc_eid", "yclid", "spm", "_hsenc", "_hsmi",
    "vero_id", "ref", "ref_src", "ref_url", "irclickid", "si", "trk",
})


def _clean_url(url: str) -> str:
    if len(url) < 80:
        return url
    idx = url.find("?")
    if idx < 0:
        return url
    frag = url.find("#", idx)
    end = frag if frag >= 0 else len(url)
    head, query, tail = url[:idx + 1], url[idx + 1:end], url[end:]
    params = [p for p in query.split("&") if p]
    kept = [p for p in params if p.split("=", 1)[0].lower() not in _TRACKING_PARAMS]
    if len(kept) == len(params):
        return url
    if not kept:
        return url[:idx] + tail
    return head + "&".join(kept) + tail


def _url_trim(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    if "://" not in text or "?" not in text:
        return text, ""
    hits = 0

    def sub(m: "re.Match[str]") -> str:  # type: ignore[name-defined]
        nonlocal hits
        url = m.group(0)
        cleaned = _clean_url(url)
        if cleaned != url:
            hits += 1
        return cleaned

    out = _URL_RE.sub(sub, text)
    if hits == 0:
        return text, ""
    return out, "stripped tracking params from {} URL(s)".format(hits)


# --- head/tail truncate (lossy; only when a budget is set and still over)
def _head_tail(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    budget = ctx.get("budget")
    if not budget or len(text) <= budget:
        return text, ""
    keep = max(budget - 64, 0)  # room for the marker line
    head = int(keep * 0.7)
    tail = keep - head
    elided = len(text) - keep
    out = (text[:head] + "\n" + _marker("elided", "{} chars (head/tail kept)".format(elided))
           + "\n" + (text[-tail:] if tail else ""))
    return out, "truncated to budget ({} -> {})".format(len(text), len(out))


# ------------------------------------------------------------- line strategies
# signature: f(lines, ctx) -> (lines, note).  Must return the SAME list object
# when nothing changed (the pipeline uses identity to detect no-ops).


# --- log dedupe: collapse consecutive identical lines
def _log_dedupe(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    if len(lines) < 3:
        return lines, ""
    out: List[str] = []
    saved_lines = 0
    i = 0
    n = len(lines)
    while i < n:
        j = i
        while j < n and lines[j] == lines[i]:
            j += 1
        run = j - i
        if run >= 3:
            out.append(lines[i])
            out.append(_marker("repeat", "x{} (lines {}-{})".format(run, i + 1, j)))
            saved_lines += run - 1
        else:
            out.extend(lines[i:j])
        i = j
    if saved_lines == 0:
        return lines, ""
    return out, "collapsed {} duplicated line(s)".format(saved_lines)


# --- whitespace normalize: trailing spaces, blank runs, common indent
_BLANK_RUN = re.compile(r"\n{4,}")


def _ws_normalize(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    if not lines:
        return lines, ""
    work = lines
    if work[0].startswith("\ufeff"):
        work = list(work)
        work[0] = work[0][1:]
    # trailing spaces
    changed_ws = False
    rstripped = [ln.rstrip() for ln in work]
    if rstripped != work:
        changed_ws = True
        work = rstripped
    # dedent common indentation (only when every non-blank line shares it)
    indents = [len(ln) - len(ln.lstrip(" ")) for ln in work if ln.strip()]
    if len(indents) >= 4 and min(indents) > 0:
        common = min(indents)
        work = [ln[common:] if ln.strip() else ln for ln in work]
        changed_ws = True
    # collapse blank-line runs (works on the joined text for exact parity
    # with the old single-regex behavior, then re-splits)
    joined = "\n".join(work)
    out = _BLANK_RUN.sub("\n\n\n", joined)
    if out == joined and not changed_ws:
        return lines, ""
    final = out.split("\n")
    if final == lines:
        return lines, ""
    saved = sum(len(ln) for ln in lines) + len(lines) - 1 - (sum(len(ln) for ln in final)
                                                             + len(final) - 1)
    if saved <= 0:
        return lines, ""
    return final, "normalized whitespace ({} chars)".format(saved)


# --- prefix trim: strip a long identical leading token-prefix (timestamps,
# logger names) repeated on >=80% of non-blank lines. The removed prefix is
# recorded once in a marker line, so nothing is silently lost.
def _prefix_trim(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    nonblank = [ln for ln in lines if ln.strip()]
    n = len(nonblank)
    if n < 4:
        return lines, ""
    chosen_k = 0
    chosen_val = ""
    import_floor = -(-n * 4 // 5)  # ceil(0.8 * n), integer-exact
    for k in (1, 2, 3):
        counter: Counter = Counter()
        ok = True
        for ln in nonblank:
            toks = ln.split()
            if len(toks) < k:
                ok = False
                break
            counter[" ".join(toks[:k])] += 1
        if not ok or not counter:
            continue
        val, cnt = counter.most_common(1)[0]
        if cnt >= import_floor and len(val) >= 12:
            chosen_k, chosen_val = k, val
    if chosen_k == 0:
        return lines, ""
    plen = len(chosen_val) + 1
    val_toks = chosen_val.split()
    hits = 0
    out: List[str] = []
    for ln in lines:
        if ln.strip() and ln.split()[:chosen_k] == val_toks:
            if ln.startswith(chosen_val + " "):
                out.append(ln[plen:])
                hits += 1
                continue
            if ln == chosen_val:
                out.append("")
                hits += 1
                continue
        out.append(ln)
    if hits < import_floor:
        return lines, ""
    shown = chosen_val[:40]
    out.insert(0, _marker("prefix", "stripped {!r} from {} lines".format(shown, hits)))
    return out, "stripped repeated prefix {!r} from {} line(s)".format(shown, hits)


# --- stack collapse: deep tracebacks keep their first/last frames only
_FRAME_RE = re.compile(r'^\s+File "[^"]+", line \d+|^\s+at\s+\S|^\s+\d+:\s|\t+at\s')


def _stack_collapse(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    if len(lines) < 10:
        return lines, ""
    out: List[str] = []
    saved = 0
    run: List[str] = []

    def flush() -> None:
        nonlocal saved
        if len(run) >= 10:
            out.extend(run[:3])
            out.append(_marker("stack", "{} frame(s) elided".format(len(run) - 6)))
            out.extend(run[-3:])
            saved += len(run) - 6
        else:
            out.extend(run)
        del run[:]

    for ln in lines:
        if _FRAME_RE.match(ln):
            run.append(ln)
        else:
            flush()
            out.append(ln)
    flush()
    if saved == 0:
        return lines, ""
    return out, "collapsed {} deep stack frame(s)".format(saved)


# --- test-runner collapse: dense passing-test streams keep shape, lose bulk.
# FAIL/ERROR lines are never collapsed (they are what you came for).
_PASSISH_RE = re.compile(
    r"^(?:=== RUN |--- PASS: |PASS\s|PASS:|PASS\b|\[?PASS\]?\s|ok\s{1,4}\S|✓|✔)"
    r"|\bPASSED\b|\.\.\. ok$|^\d+\.\d+s\s+ok\b|\[\s*\d+%\]\s*$")
_FAILISH_RE = re.compile(r"--- FAIL: |\bFAIL(?:ED|URE)?\b|\bERROR\b|✗|✘|panic:")


def _is_passish(ln: str) -> bool:
    if _FAILISH_RE.search(ln):
        return False
    return bool(_PASSISH_RE.search(ln))


def _test_collapse(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    if len(lines) < 12:
        return lines, ""
    out: List[str] = []
    run: List[str] = []
    saved_runs = 0
    saved_lines = 0

    def flush() -> None:
        nonlocal saved_runs, saved_lines
        if len(run) >= 10:
            passing = sum(1 for ln in run if _is_passish(ln))
            failing = sum(1 for ln in run if _FAILISH_RE.search(ln))
            if failing == 0 and passing >= 0.6 * len(run):
                out.extend(run[:2])
                out.append(_marker("test-run", "{} test line(s) elided, {} passing".format(
                    len(run) - 3, passing)))
                out.append(run[-1])
                saved_runs += 1
                saved_lines += len(run) - 3
                del run[:]
                return
        out.extend(run)
        del run[:]

    for ln in lines:
        if not ln.strip():
            flush()
            out.append(ln)
        elif _FAILISH_RE.search(ln):
            flush()          # a failure line ends a passing run — and survives
            out.append(ln)
        else:
            run.append(ln)
    flush()
    if saved_runs == 0:
        return lines, ""
    return out, "collapsed {} passing test run(s) ({} lines)".format(saved_runs, saved_lines)


# --- diff context collapse: long runs of unchanged diff lines
def _diff_collapse(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    if not any(ln.startswith(("--- ", "+++ ", "@@")) for ln in lines[:80]):
        return lines, ""
    out: List[str] = []
    saved = 0
    run: List[str] = []

    def flush() -> None:
        nonlocal saved
        if len(run) > 8:
            keep = 3
            elided = len(run) - keep * 2
            out.extend(run[:keep])
            out.append(_marker("diff", "unchanged context, {} lines".format(elided)))
            out.extend(run[-keep:])
            saved += elided
        else:
            out.extend(run)
        del run[:]

    for ln in lines:
        if ln.startswith(" "):
            run.append(ln)
        else:
            flush()
            out.append(ln)
    flush()
    if saved == 0:
        return lines, ""
    return out, "collapsed {} unchanged diff context line(s)".format(saved)


# --- path fold: a run of diagnostic lines that each begin with a file path
# and a position — "path:line:col" (gcc, pylint, mypy, go), "path(line,col)"
# (tsc, dotnet), optionally indented or behind cargo's "--> " — gives up
# their common directory, which is written once. Every line keeps its file
# name and position, so each "file:line" is the prefix plus what the line
# still shows.
_PATH_FOLD_MIN_PREFIX = 24
_PATH_FOLD_MIN_LINES = 4
# A path is either free of whitespace (the common case: it fails at the
# first space, so an ordinary line costs a handful of steps) or a Windows
# drive path, where spaces in user and project directories are everyday.
# Either way it must hold a separator — a path without one folds nothing.
# Written to backtrack linearly: what precedes the separator cannot contain
# one, so there is a single way to reach it (a pattern like "a/a/a/…" must
# not cost quadratic time).
# The punctuation a file path never carries, as a literal — the classes
# below are built with re.escape so they always close cleanly, and they also
# exclude the separators themselves, so each segment ends at exactly one
# separator (which is what makes the pattern backtrack linearly).
_PATH_BAD_PUNCT = '][(){}<>"\'`|,;=:'
_PATH_CHARS = "[^" + re.escape(_PATH_BAD_PUNCT) + r"\s/\\]"
_PATH_REST = "[^" + re.escape(_PATH_BAD_PUNCT) + r"\s/]"
_PATH_LINE_RE = re.compile(
    r"^(?P<lead>[ \t]*(?:-{1,2}>[ \t]*)?)"                  # indentation, "--> "
    # a path is separator-separated segments (a leading separator = a
    # segment with nothing before it); what precedes a separator cannot
    # contain one, so each segment has one way to match and the whole
    # thing backtracks linearly
    r"(?P<path>(?:" + _PATH_CHARS + r"*[\\/])+" + _PATH_CHARS + r"*"
    r"|[A-Za-z]:\\(?:" + _PATH_REST + "| (?! ))*?)"
    r"(?::(?P<line>\d{1,7})(?::(?P<col>\d{1,6}))?"          # :line[:col]
    r"|\((?P<line2>\d{1,7})(?:,(?P<col2>\d{1,6}))?\))"      # (line,col)
    r"(?=$|[:;)\s])")


def _dir_prefix(a: str, b: str) -> str:
    """The directory paths *a* and *b* share: their common prefix cut back
    to (and keeping) its last separator — "" when that is shorter than a
    separator."""
    n = 0
    limit = min(len(a), len(b))
    while n < limit and a[n] == b[n]:
        n += 1
    cut = max(a.rfind("/", 0, n), a.rfind("\\", 0, n))
    return a[:cut + 1]


def _path_fold(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    found = list(map(_PATH_LINE_RE.match, lines))
    if not any(found):
        return lines, ""
    out: List[str] = []
    saved = folded = runs = 0
    i, n = 0, len(lines)
    while i < n:
        m = found[i]
        if m is None:
            out.append(lines[i])
            i += 1
            continue
        prefix, start = m.group("path"), i
        j = i + 1
        while j < n:               # extend while the shared directory holds
            nxt = found[j]
            if nxt is None:
                break
            shared = _dir_prefix(prefix, nxt.group("path"))
            if len(shared) < _PATH_FOLD_MIN_PREFIX:
                break
            prefix = shared
            j += 1
        count = j - start
        marker = _marker("path", "{} line(s) below are relative to {}"
                         .format(count, prefix))
        if count >= _PATH_FOLD_MIN_LINES \
                and len(prefix) * count > len(marker) + 1:
            out.append(marker)
            for k in range(start, j):
                at = found[k].start("path")
                out.append(lines[k][:at] + lines[k][at + len(prefix):])
            saved += len(prefix) * count - len(marker) - 1
            folded += count
            runs += 1
            i = j
        else:
            out.append(lines[i])
            i += 1
    if saved == 0:
        return lines, ""
    return out, "folded a common path prefix from {} line(s) in {} run(s)".format(
        folded, runs)


# --- hexdump fold: the lines of a hex dump differ only in their offset, so
# log_dedupe (identical lines) never sees a run of them. Here a run of
# consecutive dump lines with the same bytes — and offsets advancing by a
# constant stride — keeps its first line and one marker carrying the count
# and the offset range. xxd, hexdump -C and od -tx1 layouts all fit.
_HEXDUMP_MIN_BYTES = 8          # groups of hex digits on a dump line, at least
_HEXDUMP_RE = re.compile(
    r"^[ \t]*(?P<off>(?:0x)?[0-9a-fA-F]{4,16}):?[ \t]+"
    r"(?P<data>(?:[0-9a-fA-F]{2}(?:[0-9a-fA-F]{2})?[ \t]+){%d,}"
    r"[0-9a-fA-F]{2}(?:[0-9a-fA-F]{2})?(?P<rest>[ \t].*)?)$"
    % (_HEXDUMP_MIN_BYTES - 1))
_HEXDUMP_WS_RE = re.compile(r"[ \t]+")

_HexdumpLine = Tuple[str, int, str]   # (bytes key, offset value, offset text)


def _hexdump_parts(line: str) -> Optional[_HexdumpLine]:
    """(bytes key, offset value, offset text) of a hex dump line, or None
    for any other line. The offset is left out of the bytes key so equal
    bytes compare equal whatever the dump's spacing."""
    m = _HEXDUMP_RE.match(line)
    if m is None:
        return None
    return (_HEXDUMP_WS_RE.sub(" ", m.group("data") + (m.group("rest") or "")),
            int(m.group("off"), 16), m.group("off"))


def _hexdump_fold(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    parts = [_hexdump_parts(ln) for ln in lines]
    if not any(parts):
        return lines, ""
    out: List[str] = []
    saved = folded = runs = 0
    i, n = 0, len(lines)
    while i < n:
        p = parts[i]
        if p is None:
            out.append(lines[i])
            i += 1
            continue
        key, _value, off_text = p
        stride = None
        j = i + 1
        while j < n:
            q = parts[j]
            if q is None or q[0] != key:
                break
            step = q[1] - parts[j - 1][1]
            if step <= 0 or (stride is not None and step != stride):
                break          # offsets must advance evenly: the range is honest
            stride = step
            j += 1
        count = j - i
        marker = _marker("hexdump", "x{} (offsets {}-{})".format(
            count, off_text, parts[j - 1][2]))
        if count >= 3 and (count - 1) * len(lines[i]) > len(marker) + 1:
            out.append(lines[i])
            out.append(marker)
            saved += (count - 1) * (len(lines[i]) + 1) - len(marker) - 1
            folded += count - 1
            runs += 1
            i = j
        else:
            out.extend(lines[i:j])     # a run not worth folding is kept whole
            i = j
    if saved == 0:
        return lines, ""
    return out, "folded {} identical hex dump line(s) in {} run(s)".format(
        folded, runs)


# --- shape dedupe: what log_dedupe cannot see — consecutive lines that are
# the same statement or record with other literals (SQL with other bind
# values, access-log and trace lines with other ids and durations), and
# whole blocks that repeat (a traceback logged again for every retry).
# A line's *shape* is the line with its literals replaced: numbers, hex ids,
# UUIDs -> "#"; for SQL also 'string literals' -> "?". Runs of same-shape
# lines fold only when the line reads as a log record or a statement (a
# timestamp, a log level or SQL) and has enough wording to be a template —
# never a bare list of values. Repeated blocks need no such evidence: p
# lines followed by p lines of the same shapes *are* repetition.
_SHAPE_RUN_MIN = 3
_SHAPE_BLOCK_MAX = 64          # longest block (lines) considered
_SHAPE_BLOCK_SAVED_MIN = 3     # lines a block fold must save
_SHAPE_GAIN = 4                # the marker may cost at most a quarter of the run
_SHAPE_BUDGET = 64             # shape comparisons per line before giving up
_SHAPE_TEMPLATE_WORDS = 3      # distinct words a foldable template needs
_SHAPE_LITERAL_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"      # UUID
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-f]{16,64}"                                       # hex id / digest
    r"|0[xX][0-9a-fA-F]+"
    r"|\d+(?:\.\d+)?(?:ms|µs|us|ns|s|px|%|kB|KB|KiB|MB|MiB|GB)?\b"
    r")\b")                                              # number (+ unit)
_SHAPE_SQL_RE = re.compile(
    r"(?i)\binsert\s+into\b|\bupdate\s+\S+\s+set\b"
    r"|\bdelete\s+from\b|\bunion\s+(?:all\s+)?select\b")
_SHAPE_QUOTED_RE = re.compile(r"'(?:[^']|'')*'")              # SQL string literal


def _is_sql(shape: str) -> bool:
    """Does the line read as an SQL statement? "select … from" is two word
    lookups on purpose: a pattern spanning from one to the other would
    backtrack once per "select" on a line full of them. Case-insensitive:
    log lines shout their SQL."""
    low = shape.lower()
    return ("select" in low and "from" in low) \
        or _SHAPE_SQL_RE.search(shape) is not None
_SHAPE_GATE_RE = re.compile(
    r"(?i)^\s*\[?(?:\d{4}-\d{2}-\d{2}[T ]|\d{2}:\d{2}:\d{2}"  # a timestamp first
    r"|\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"           # asctime
    r"|\d{1,2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2})"                # common log format
    r"|\b(?:TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|NOTICE|CRIT(?:ICAL)?|FATAL)\b"
    r"|\[(?:trace|debug|info|warn(?:ing)?|error)\]")
_SHAPE_WORD_RE = re.compile(r"[A-Za-z]{2,}")
_Shape = Union[str, Tuple[str, str]]   # a line's shape; a marker's is its own


def _line_shape(line: str) -> _Shape:
    """The line with its literals replaced. ctxtrim's own markers get a
    shape of their own that nothing else shares, so a fold never reaches
    across an earlier one."""
    if line.startswith("[ctxtrim "):
        return ("marker", line)
    shape = _SHAPE_LITERAL_RE.sub("#", line)
    if "'" in shape and _is_sql(shape):
        shape = _SHAPE_QUOTED_RE.sub("?", shape)      # 'string' is a bind value
    return shape


def _may_fold_run(line: str, shape: str) -> bool:
    """May a run of lines of this shape fold? Only when the line reads as a
    record or a statement — a timestamp, a log level, SQL — and carries
    enough wording to be a template; never a bare list of values. Called
    once per run that has formed, not per line."""
    if not _is_sql(shape) and _SHAPE_GATE_RE.search(line) is None:
        return False
    return len(set(_SHAPE_WORD_RE.findall(shape))) >= _SHAPE_TEMPLATE_WORDS


def _fold_shape_runs(lines: List[str], shapes: List[_Shape]
                     ) -> Tuple[List[str], List[_Shape], int, int, int]:
    """Consecutive lines of one shape that may fold -> first line + marker.
    Returns (lines, their shapes, chars saved, folded lines, runs)."""
    out: List[str] = []
    out_shapes: List[_Shape] = []
    saved = folded = runs = 0
    i, n = 0, len(lines)
    while i < n:
        shape = shapes[i]
        j = i + 1
        if isinstance(shape, str):
            while j < n and shapes[j] == shape:
                j += 1
        count = j - i
        marker = _marker("similar", "x{} (lines {}-{}, only literals differ)"
                         .format(count, i + 1, j))
        run = sum(len(ln) + 1 for ln in lines[i:j])
        gain = run - len(lines[i]) - 1 - len(marker) - 1
        if count >= _SHAPE_RUN_MIN and _SHAPE_GAIN * gain >= run \
                and _may_fold_run(lines[i], shape):
            out.append(lines[i])
            out.append(marker)
            out_shapes.append(shape)
            out_shapes.append(("marker", marker))
            saved += gain
            folded += count - 1
            runs += 1
        else:
            out.extend(lines[i:j])   # a run not worth folding is skipped whole
            out_shapes.extend(shapes[i:j])
        i = j
    return out, out_shapes, saved, folded, runs


def _block_period_is_minimal(shapes: List[_Shape], i: int, p: int) -> bool:
    """True when *p* is the smallest period of the p shapes starting at i.
    A constant sequence (period 1) also repeats at any larger p, and a
    pattern that repeats inside itself (AABB… at p = 4) at p = 2 — such a
    candidate is really a run (left to the run folder and its gate) or a
    finer block, never folded at this p."""
    unit = shapes[i:i + p]
    for q in range(1, p):
        if p % q == 0 and unit[:q] * (p // q) == unit:
            return False
    return True


def _fold_shape_blocks(lines: List[str], shapes: List[_Shape]
                       ) -> Tuple[List[str], int, int, int]:
    """A block of p >= 2 lines followed by the same shapes again -> first
    copy + marker. Returns (lines, chars saved, folded lines, folds). A
    fixed comparison budget bounds the work on text whose shapes repeat
    everywhere without ever repeating in sequence."""
    n = len(lines)
    if len(set(shapes)) == n:
        return lines, 0, 0, 0     # nothing repeats: no block can
    nxt = [n] * n                 # nxt[i]: the next line of the same shape
    seen: Dict[_Shape, int] = {}
    for i in range(n - 1, -1, -1):
        nxt[i] = seen.get(shapes[i], n)
        seen[shapes[i]] = i
    out: List[str] = []
    saved = folded = folds = 0
    budget = _SHAPE_BUDGET * n
    i = 0
    while i < n:
        hit = None
        j = nxt[i]
        while j < n and j - i <= _SHAPE_BLOCK_MAX and budget > 0:
            p = j - i
            reps = 0
            if p >= 2:             # one line is a run, not a block (see above)
                reps = 1
                while budget > 0 and i + (reps + 1) * p <= n \
                        and shapes[i + reps * p:i + (reps + 1) * p] == shapes[i:i + p]:
                    budget -= p
                    reps += 1
            budget -= 1
            if reps >= 2 and (reps - 1) * p >= _SHAPE_BLOCK_SAVED_MIN \
                    and _block_period_is_minimal(shapes, i, p):
                hit = (p, reps)
                break
            j = nxt[j]
        if hit is None:
            out.append(lines[i])
            i += 1
            continue
        p, reps = hit
        end = i + p * reps
        marker = _marker("similar", "x{} (lines {}-{}: {}-line block, only "
                         "literals differ)".format(reps, i + 1, end, p))
        removed = sum(len(ln) + 1 for ln in lines[i + p:end])
        gain = removed - len(marker) - 1
        if _SHAPE_GAIN * gain >= removed:
            out.extend(lines[i:i + p])
            out.append(marker)
            saved += gain
            folded += end - i - p
            folds += 1
        else:
            # the marker would cost too much: keep the whole run — dropping
            # the later copies without it would be silent data loss
            out.extend(lines[i:end])
        i = end
    return out, saved, folded, folds


def _shape_dedupe(lines: List[str], ctx: Dict[str, Any]) -> Tuple[List[str], str]:
    shapes = [_line_shape(ln) for ln in lines]
    # runs first, blocks on what remains: a run left inside a kept block
    # would be found again by the next pass
    out, out_shapes, saved, folded, runs = _fold_shape_runs(lines, shapes)
    out, saved_blocks, folded_blocks, folds = _fold_shape_blocks(out, out_shapes)
    saved += saved_blocks
    if saved == 0:
        return lines, ""
    done = []
    if runs:
        done.append("{} isomorphic line(s) in {} run(s)".format(folded, runs))
    if folds:
        done.append("{} line(s) of {} repeated block(s)".format(folded_blocks, folds))
    return out, "folded " + ", ".join(done)


# ---------------------------------------------------------------- profiles

TEXT_STRATEGIES = {
    "ansi_strip": _ansi_strip,
    "image_meta": _image_meta,
    "blob_placeholder": _blob_placeholder,
    "json_compact": _json_compact,
    "xml_compact": _xml_compact,
    "csv_trim": _csv_trim,
    "url_trim": _url_trim,
    "json_budget": _json_budget,
    "head_tail": _head_tail,
}

LINE_STRATEGIES = {
    "log_dedupe": _log_dedupe,
    "ws_normalize": _ws_normalize,
    "prefix_trim": _prefix_trim,
    "stack_collapse": _stack_collapse,
    "test_collapse": _test_collapse,
    "diff_collapse": _diff_collapse,
    "path_fold": _path_fold,
    "hexdump_fold": _hexdump_fold,
    "shape_dedupe": _shape_dedupe,
}

# "safe": lossless-ish only. "balanced": + content-aware collapse.
# "tight": + budget cut. "auto": resolved by content sniffing (see compress).
# The Batch 5 strategies sit behind the ones they follow: image_meta ahead
# of blob_placeholder (it knows what a payload is), the markup/table/line
# strategies after everything that ran before them — so what an older
# strategy sees, and does, is exactly what it used to be.
PROFILES: Dict[str, List[str]] = {
    "safe": ["ansi_strip", "image_meta", "blob_placeholder", "json_compact",
             "log_dedupe", "ws_normalize"],
    "balanced": ["ansi_strip", "image_meta", "blob_placeholder", "json_compact",
                 "xml_compact", "csv_trim", "url_trim",
                 "log_dedupe", "ws_normalize", "prefix_trim", "stack_collapse",
                 "test_collapse", "diff_collapse",
                 "path_fold", "hexdump_fold", "shape_dedupe"],
    "tight": ["ansi_strip", "image_meta", "blob_placeholder", "json_compact",
              "xml_compact", "csv_trim", "url_trim",
              "log_dedupe", "ws_normalize", "prefix_trim", "stack_collapse",
              "test_collapse", "diff_collapse",
              "path_fold", "hexdump_fold", "shape_dedupe",
              "json_budget", "head_tail"],
}

# strategies that compress_stream() applies (bounded memory, chunk-local)
STREAM_STRATEGIES = ("ansi_strip", "log_dedupe", "ws_normalize")

_STREAM_BATCH_LINES = 2000

# every valid strategy name, canonical order (text first, then line-local)
STRATEGY_NAMES: Tuple[str, ...] = tuple(TEXT_STRATEGIES) + tuple(LINE_STRATEGIES)


def _validated_skip(skip: Iterable[str]) -> set:
    """Validate a --skip style iterable; return it as a set (deterministic)."""
    names = list(skip)
    known = set(STRATEGY_NAMES)
    unknown = [n for n in names if n not in known]
    if unknown:
        raise ValueError(
            "unknown strategy: {} (valid: {})".format(
                ", ".join(sorted(unknown)), ", ".join(STRATEGY_NAMES)))
    return set(names)


def resolve_profile(text: str, budget: Optional[int] = None) -> str:
    """Resolve the "auto" profile for *text* — the exact logic compress()
    uses, shared with `ctxtrim why`."""
    return _resolve_auto(text, budget)


def explain_strategies(text: str, profile: str = "auto",
                       budget: Optional[int] = None,
                       mode: str = "pipeline",
                       skip: Sequence[str] = (),
                       keep_empty: bool = False) -> List[Dict[str, Any]]:
    """Explain what each strategy does to *text*.

    mode="pipeline" (default): simulate the real compress() pipeline in
    order — each strategy acts on the previous strategy's output — so the
    numbers and triggered flags match what shrink actually did (for the
    triggered entries: strategy, before, after are identical to
    CompressResult.steps).

    mode="independent": judge every strategy separately against the
    pristine original text (what --all shows; explicitly labelled as such
    by the CLI). profile="all" means every known strategy.

    keep_empty replays the pipeline the way compress(..., keep_empty=True)
    runs it. Each entry: strategy, kind (text|line), profiles it belongs
    to, triggered, before/after char counts, note. Deterministic.
    """
    if mode not in ("pipeline", "independent"):
        raise ValueError("unknown mode: {} (pipeline|independent)".format(mode))
    profile_of: Dict[str, List[str]] = {}
    for pname, members in PROFILES.items():
        for m in members:
            profile_of.setdefault(m, []).append(pname)

    if mode == "pipeline":
        if profile == "all":
            raise ValueError("pipeline mode needs a concrete profile")
        result, entries = _run_pipeline(text, profile, budget, skip=skip,
                                        keep_empty=keep_empty)
        for e in entries:
            e["profiles"] = profile_of.get(e["strategy"], [])
        return entries

    if profile == "all":
        names: List[str] = list(STRATEGY_NAMES)
    else:
        if profile == "auto":
            profile = _resolve_auto(text, budget)
        if profile not in PROFILES:
            raise ValueError("unknown profile: {}".format(profile))
        names = list(PROFILES[profile])

    # Judge in LF space and report in the output space, exactly like the
    # pipeline does: otherwise every line of a CRLF text ends with a CR that
    # ws_normalize would "strip", and the sizes would not match shrink.
    had_crlf = "\r\n" in text
    if had_crlf:
        text = text.replace("\r\n", "\n")

    def size(lf_len: int, newlines: int) -> int:
        return lf_len + newlines if had_crlf else lf_len

    base = size(len(text), text.count("\n"))
    entries = []
    for name in names:
        kind = "line" if name in LINE_STRATEGIES else "text"
        fn = LINE_STRATEGIES.get(name) or TEXT_STRATEGIES[name]
        ctx: Dict[str, Any] = {"budget": budget, "keep_empty": keep_empty}
        if kind == "line":
            source = text.split("\n")
            new_lines, note = fn(source, ctx)
            new_text = "\n".join(new_lines) if new_lines is not source else text
        else:
            new_text, note = fn(text, ctx)
        triggered = new_text != text
        entries.append({
            "strategy": name,
            "kind": kind,
            "profiles": profile_of.get(name, []),
            "triggered": triggered,
            "before": base,
            "after": size(len(new_text), new_text.count("\n")) if triggered else base,
            "note": note if triggered else "",
        })
    return entries


def _sniff_jsonish(text: str) -> bool:
    """True when the text is a JSON document or NDJSON-ish (>=80% parseable)."""
    s = text.strip()
    if s[:1] in ("{", "["):
        try:
            json.loads(text)
            return True
        except ValueError:
            pass
        except RecursionError:
            pass  # absurdly deep nesting: not JSON we can shrink
    nonblank = [ln for ln in text.split("\n") if ln.strip()]
    if len(nonblank) < 3:
        return False
    good = sum(1 for ln in nonblank if _parse_maybe(ln) is not None)
    return good >= 0.8 * len(nonblank)


def _resolve_auto(text: str, budget: Optional[int]) -> str:
    """auto profile: JSON input -> safe (or tight when a budget must bite);
    anything else -> balanced (or tight)."""
    if budget:
        return "tight"
    if _sniff_jsonish(text):
        return "safe"
    return "balanced"


# ---------------------------------------------------------------- public API

# token estimation, zero-dependency: CJK ideographs/kana/hangul count ~1
# token per character, everything else ~4 characters per token. It is a
# deterministic heuristic (±30%), not a tokenizer — good enough for budgets.
_CJK_RE = re.compile("[\u2e80-\u9fff\uac00-\ud7af\uf900-\ufaff]")


def estimate_tokens(text: str) -> int:
    """Estimate model-token count for *text* without any tokenizer library."""
    if not text:
        return 0
    cjk = len(_CJK_RE.findall(text))
    rest = len(text) - cjk
    return cjk + (rest + 3) // 4


# Progress reporting for compress(): called with (strategy name, index of
# the strategy in the profile, number of strategies) right before each one
# runs. It never sees the text and cannot change the result.
ProgressCallback = Callable[[str, int, int], None]


def compress(text: str, budget: Optional[int] = None,
             profile: str = "auto", skip: Sequence[str] = (),
             keep_empty: bool = False,
             progress: Optional[ProgressCallback] = None) -> CompressResult:
    """Shrink *text* deterministically.

    budget      : soft character budget; only the final (lossy) strategy may
                  cut content, and only if earlier strategies were not enough.
    profile     : "auto" (default — sniffs content) | "safe" | "balanced"
                  | "tight" (see PROFILES).
    skip        : strategy names to exclude from the profile's pipeline
                  (validated against TEXT_STRATEGIES / LINE_STRATEGIES).
                  Unknown names raise ValueError. Skipping every strategy in
                  the profile returns the text unchanged with no steps.
    keep_empty  : keep JSON null / "" / [] / {} fields where they are (the
                  default drops them) — for consumers that read the document
                  against a fixed schema.
    progress    : optional callback(strategy, index, total), invoked before
                  each strategy runs. It never receives the text.
    """
    if budget is not None and budget <= 0:
        raise ValueError("budget must be a positive int")
    result, _entries = _run_pipeline(text, profile, budget, skip,
                                     keep_empty=keep_empty, progress=progress)
    return result


def _run_pipeline(text: str, profile: str, budget: Optional[int],
                  skip: Sequence[str] = (), keep_empty: bool = False,
                  progress: Optional[ProgressCallback] = None
                  ) -> Tuple[CompressResult, List[Dict[str, Any]]]:
    """The single compression pipeline shared by compress() and the `why`
    report — one implementation, so `why` can never drift from what shrink
    actually does. Returns the result plus per-strategy records (when
    skipping, records are emitted with triggered=False and unchanged size)."""
    skip_set = _validated_skip(skip)
    if profile == "auto":
        profile = _resolve_auto(text, budget)
    if profile not in PROFILES:
        raise ValueError("unknown profile: {} (expected one of {}, auto)".format(
            profile, ", ".join(sorted(PROFILES))))

    # CRLF-awareness: process in LF space, restore consistent CRLF at exit
    # so marker lines never mix line endings.
    #
    # Every reported size is in the *output* space (CRLF restored):
    # original_chars, final_chars, both token estimates and the per-step
    # trail all count the same bytes the caller receives. (They used to mix
    # bases — original_chars counted the LF-normalized text, final_chars the
    # CRLF one — so an untouched CRLF file reported a negative saving.)
    raw = text
    had_crlf = "\r\n" in text
    if had_crlf:
        text = text.replace("\r\n", "\n")

    def size(lf_len: int, newlines: int) -> int:
        """Length of an LF-space state as the caller will receive it."""
        return lf_len + newlines if had_crlf else lf_len

    ctx: Dict[str, Any] = {"budget": budget, "keep_empty": keep_empty}
    result = CompressResult(text=text, original_chars=len(raw),
                            est_tokens_in=estimate_tokens(raw))
    entries: List[Dict[str, Any]] = []
    lines: Optional[List[str]] = None
    # the state as the caller will receive it: the input's own bytes until a
    # strategy fires, the consistent-CRLF form afterwards
    cur_size = len(raw)

    names = PROFILES[profile]
    for index, name in enumerate(names):
        if progress is not None:
            progress(name, index, len(names))
        kind = "line" if name in LINE_STRATEGIES else "text"
        rec: Dict[str, Any] = {"strategy": name, "kind": kind,
                               "triggered": False, "before": cur_size,
                               "after": cur_size, "note": ""}
        if name not in skip_set:
            new_len = new_nl = 0
            note = ""
            changed = False
            if kind == "line":
                if lines is None:
                    lines = result.text.split("\n")
                    result.text = ""
                fn = LINE_STRATEGIES[name]
                new_lines, note = fn(lines, ctx)
                if new_lines is not lines and note:
                    changed = True
                    new_len = sum(len(ln) for ln in new_lines) + len(new_lines) - 1
                    new_nl = len(new_lines) - 1
                    lines = new_lines
            else:
                if lines is not None:
                    result.text = "\n".join(lines)
                    lines = None
                fn = TEXT_STRATEGIES[name]
                current = result.text
                new_text, note = fn(current, ctx)
                if new_text != current:
                    changed = True
                    result.text = new_text
                    new_len, new_nl = len(new_text), new_text.count("\n")
            if changed:
                cur_size = size(new_len, new_nl)
                result.steps.append(Step(strategy=name, before=rec["before"],
                                         after=cur_size, note=note))
                rec.update(triggered=True, after=cur_size, note=note)
        entries.append(rec)
    if lines is not None:
        result.text = "\n".join(lines)
    if not result.steps:
        # nothing fired: hand back the caller's own bytes (a text mixing LF
        # and CRLF is not "normalized" either — untouched means untouched)
        result.text = raw
    elif had_crlf and result.text:
        result.text = result.text.replace("\n", "\r\n")
    result.est_tokens_out = estimate_tokens(result.text)
    return result, entries


def _token_budget_plan(text: str, token_budget: int, profile: str = "auto",
                       keep_empty: bool = False
                       ) -> Tuple[str, Optional[int], CompressResult]:
    """The pass whose result compress_to_token_budget returns: the plain
    pass with *profile* when it already fits the token estimate, else the
    tight-profile pass at the scale that fit (or the last one tried).
    ``why`` replays the same plan, so its per-strategy numbers match
    ``shrink``'s whenever a token budget is configured. Returns (profile,
    character budget or None, result); the caller validates token_budget.
    """
    res = compress(text, profile=profile, keep_empty=keep_empty)
    if res.est_tokens_out <= token_budget:
        return profile, None, res
    density = len(text) / max(res.est_tokens_in, 1)  # chars per token
    attempt = res
    for scale in (1.0, 0.7, 0.45):
        char_budget = max(64, int(token_budget * density * scale))
        attempt = compress(text, budget=char_budget, profile="tight",
                           keep_empty=keep_empty)
        if attempt.est_tokens_out <= token_budget:
            return "tight", char_budget, attempt
    return "tight", char_budget, attempt


def compress_to_token_budget(text: str, token_budget: int,
                             profile: str = "auto",
                             keep_empty: bool = False) -> CompressResult:
    """Compress *text* until its estimated token count fits *token_budget*.

    Deterministic escalation: first a plain compress with the chosen
    profile; if still over, tight-profile passes with shrinking character
    budgets derived from the observed chars-per-token density. Best effort
    is returned honestly (check est_tokens_out). keep_empty is honored on
    every pass. The escalation parameters are decided by _token_budget_plan
    — the same plan ``ctxtrim why`` replays, so an explanation always
    describes what this function produced.
    """
    if token_budget <= 0:
        raise ValueError("token_budget must be a positive int")
    return _token_budget_plan(text, token_budget, profile, keep_empty)[2]


def compress_stream(lines: Iterable[str],
                    profile: str = "auto",
                    skip: Sequence[str] = ()) -> Iterator[CompressResult]:
    """Stream-compress an iterable of lines (no trailing newlines), yielding
    one :class:`CompressResult` per chunk with bounded memory.

    Only line-local strategies apply (ansi_strip, log_dedupe with run-aware
    chunk carry, ws_normalize). JSON parsing, prefix/stack/test/diff runs and
    budget cuts need the whole text — use compress() for those. ``auto``
    resolves to ``balanced`` here (chunk-local sniffing is meaningless).
    ``skip`` excludes stream-capable strategies by name (validated).
    """
    if profile == "auto":
        profile = "balanced"
    if profile not in PROFILES:
        raise ValueError("unknown profile: {} (expected one of {})".format(
            profile, ", ".join(sorted(PROFILES))))
    state = {"line": None, "count": 0}  # type: Dict[str, Any]

    def emit_run(out: List[str]) -> None:
        line, count = state["line"], state["count"]
        if line is None:
            return
        if count >= 3:
            out.append(line)
            out.append(_marker("repeat", "x{} (streamed)".format(count)))
        else:
            out.extend([line] * count)
        state["line"], state["count"] = None, 0

    batch: List[str] = []
    for ln in lines:
        for piece in ln.split("\n"):
            if state["line"] is not None and piece == state["line"]:
                state["count"] += 1
            else:
                emit_run(batch)
                state["line"], state["count"] = piece, 1
            if len(batch) >= _STREAM_BATCH_LINES:
                yield _finish_stream_batch(batch, profile, skip)
                batch = []
    emit_run(batch)
    if batch:
        yield _finish_stream_batch(batch, profile, skip)


def _finish_stream_batch(batch: List[str], profile: str,
                         skip: Sequence[str] = ()) -> CompressResult:
    text = "\n".join(batch)
    ctx: Dict[str, Any] = {"budget": None}
    result = CompressResult(text=text, original_chars=len(text))
    active = [s for s in STREAM_STRATEGIES if s not in set(skip)]
    if "ansi_strip" in active and "\x1b" in text:
        new_text, note = _ansi_strip(text, ctx)
        if new_text != text:
            result.text = new_text
            result.steps.append(Step(strategy="ansi_strip", before=len(text),
                                     after=len(new_text), note=note))
    if "log_dedupe" in active:
        cur = result.text
        lines = cur.split("\n")
        new_lines, note = _log_dedupe(lines, ctx)
        if new_lines is not lines and note:
            result.text = "\n".join(new_lines)
            result.steps.append(Step(strategy="log_dedupe", before=len(cur),
                                     after=len(result.text), note=note))
    if "ws_normalize" in active:
        cur = result.text
        lines = cur.split("\n")
        new_lines, note = _ws_normalize(lines, ctx)
        if new_lines is not lines and note:
            result.text = "\n".join(new_lines)
            result.steps.append(Step(strategy="ws_normalize", before=len(cur),
                                     after=len(result.text), note=note))
    result.est_tokens_in = estimate_tokens(text)
    result.est_tokens_out = estimate_tokens(result.text)
    return result
