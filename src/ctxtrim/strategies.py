"""ctxtrim.strategies — deterministic, auditable context-shrinking pipeline.

Every strategy is a pure function: same input -> same output. No LLM calls,
no network, no global state. Each strategy reports the characters it saved
so callers can show an exact, per-rule trail.

Strategies come in two kinds:

* text-level: regex/parse over the whole text (ansi, blob, json, url, head_tail)
* line-level: share ONE split("\\n")/join per compress() run (dedupe, ws,
  prefix, stack, test, diff) — the pipeline never re-splits between them.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Iterator, List, Optional, Pattern, Sequence, Tuple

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
    """Result of a compress() run."""

    text: str
    original_chars: int
    steps: List[Step] = field(default_factory=list)
    est_tokens_in: int = 0
    est_tokens_out: int = 0

    @property
    def final_chars(self) -> int:
        """Character count of the compressed output."""
        return len(self.text)

    @property
    def ratio(self) -> float:
        """0.0 means nothing saved, 0.9 means 90% saved."""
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


# --- blob placeholders: giant base64/hex/data-URI payloads -> digest line
# threshold kept deliberately high (1200+) to avoid false positives on long
# URLs / paths / repeated words; data URIs are distinctive at any length.
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{1200,}|[a-fA-F0-9]{1200,}")
_DATAURI_RE = re.compile(r"data:[a-zA-Z0-9.+-]+/[a-zA-Z0-9.+-]+;base64,[A-Za-z0-9+/=]+")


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


def _compact_json(node: Any,
                  dup_counts: Optional[Counter] = None,
                  dup_seen: Optional[Dict[str, int]] = None,
                  array_keep: Optional[int] = None,
                  value_truncate: Optional[int] = None) -> Tuple[Any, int]:
    """Return (new_node, chars_saved). Deterministic; order preserved.

    array_keep / value_truncate override the default limits (used by the
    budget-aware json_budget strategy to shrink progressively harder)."""
    keep = _ARRAY_KEEP if array_keep is None else array_keep
    trunc = _VALUE_TRUNCATE if value_truncate is None else value_truncate
    saved = 0
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if v is None or v == "" or v == [] or v == {}:
                saved += len(json.dumps({k: v}, ensure_ascii=False)) - 2
                continue
            nv, s = _compact_json(v, dup_counts, dup_seen, array_keep, value_truncate)
            saved += s
            out[k] = nv
        return out, saved
    if isinstance(node, list):
        counts = _dup_value_counts(node)
        if len(node) > keep * 2:
            head = node[:keep]
            tail = node[-keep:]
            elided = len(node) - keep * 2
            seen: Dict[str, int] = {}
            kept_head, s1 = _compact_json(head, counts, seen, array_keep, value_truncate)
            kept_tail, s2 = _compact_json(tail, counts, seen, array_keep, value_truncate)
            saved += s1 + s2
            dropped = json.dumps(node, ensure_ascii=False)
            marker_list = [{"ctxtrim_elided": elided}]
            saved += len(dropped) - len(json.dumps(kept_head + marker_list + kept_tail,
                                                   ensure_ascii=False))
            return kept_head + marker_list + kept_tail, saved
        seen: Dict[str, int] = {}
        out_items = []
        for item in node:
            ni, s = _compact_json(item, counts, seen, array_keep, value_truncate)
            saved += s
            out_items.append(ni)
        return out_items, saved
    if isinstance(node, str):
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


def _compact_ndjson(text: str) -> Optional[Tuple[str, int, int]]:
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
        compact, saved = _compact_json(node, counts, seen)
        if saved <= 0:
            out_lines.append(lines[i])
            continue
        compacted += 1
        out_lines.append(json.dumps(compact, ensure_ascii=False,
                                    separators=(",", ":")))
    if compacted == 0:
        return None
    return "\n".join(out_lines), compacted, len(good)


def _json_compact(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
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
                compact, saved = _compact_json(node)
            except RecursionError:
                return text, ""
            if saved > 0:
                out = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
                return out, "JSON compacted (empty fields dropped, arrays/values trimmed)"
            return text, ""
    try:
        nd = _compact_ndjson(text)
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
                                            value_truncate=trunc)
            out = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
        except RecursionError:
            return text, ""
        if len(out) <= budget:
            return out, ("JSON shrunk to budget structure-aware "
                         "(still valid JSON, arrays {}+{}, values {} chars)".format(
                             keep, keep, trunc))
    return text, ""  # head_tail remains the last-resort byte cut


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


# ---------------------------------------------------------------- profiles

TEXT_STRATEGIES = {
    "ansi_strip": _ansi_strip,
    "blob_placeholder": _blob_placeholder,
    "json_compact": _json_compact,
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
}

# "safe": lossless-ish only. "balanced": + content-aware collapse.
# "tight": + budget cut. "auto": resolved by content sniffing (see compress).
PROFILES: Dict[str, List[str]] = {
    "safe": ["ansi_strip", "blob_placeholder", "json_compact",
             "log_dedupe", "ws_normalize"],
    "balanced": ["ansi_strip", "blob_placeholder", "json_compact", "url_trim",
                 "log_dedupe", "ws_normalize", "prefix_trim", "stack_collapse",
                 "test_collapse", "diff_collapse"],
    "tight": ["ansi_strip", "blob_placeholder", "json_compact", "url_trim",
              "log_dedupe", "ws_normalize", "prefix_trim", "stack_collapse",
              "test_collapse", "diff_collapse", "json_budget", "head_tail"],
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
                       skip: Sequence[str] = ()) -> List[Dict[str, Any]]:
    """Explain what each strategy does to *text*.

    mode="pipeline" (default): simulate the real compress() pipeline in
    order — each strategy acts on the previous strategy's output — so the
    numbers and triggered flags match what shrink actually did (for the
    triggered entries: strategy, before, after are identical to
    CompressResult.steps).

    mode="independent": judge every strategy separately against the
    pristine original text (what --all shows; explicitly labelled as such
    by the CLI). profile="all" means every known strategy.

    Each entry: strategy, kind (text|line), profiles it belongs to,
    triggered, before/after char counts, note. Deterministic.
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
        result, entries = _run_pipeline(text, profile, budget, skip=skip)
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
    entries = []
    for name in names:
        kind = "line" if name in LINE_STRATEGIES else "text"
        fn = LINE_STRATEGIES.get(name) or TEXT_STRATEGIES[name]
        ctx: Dict[str, Any] = {"budget": budget}
        if kind == "line":
            lines = text.split("\n")
            new_lines, note = fn(lines, ctx)
            after = (sum(len(ln) for ln in new_lines) + len(new_lines) - 1
                     if new_lines is not lines else len(text))
            new_text = "\n".join(new_lines) if new_lines is not lines else text
        else:
            new_text, note = fn(text, ctx)
            after = len(new_text)
        triggered = new_text != text
        entries.append({
            "strategy": name,
            "kind": kind,
            "profiles": profile_of.get(name, []),
            "triggered": triggered,
            "before": len(text),
            "after": after if triggered else len(text),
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


def compress(text: str, budget: Optional[int] = None,
             profile: str = "auto", skip: Sequence[str] = ()) -> CompressResult:
    """Shrink *text* deterministically.

    budget      : soft character budget; only the final (lossy) strategy may
                  cut content, and only if earlier strategies were not enough.
    profile     : "auto" (default — sniffs content) | "safe" | "balanced"
                  | "tight" (see PROFILES).
    skip        : strategy names to exclude from the profile's pipeline
                  (validated against TEXT_STRATEGIES / LINE_STRATEGIES).
                  Unknown names raise ValueError. Skipping every strategy in
                  the profile returns the text unchanged with no steps.
    """
    if budget is not None and budget <= 0:
        raise ValueError("budget must be a positive int")
    result, _entries = _run_pipeline(text, profile, budget, skip)
    return result


def _run_pipeline(text: str, profile: str, budget: Optional[int],
                  skip: Sequence[str] = ()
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
    had_crlf = "\r\n" in text
    if had_crlf:
        text = text.replace("\r\n", "\n")

    ctx: Dict[str, Any] = {"budget": budget}
    result = CompressResult(text=text, original_chars=len(text),
                            est_tokens_in=estimate_tokens(text))
    entries: List[Dict[str, Any]] = []
    lines: Optional[List[str]] = None
    cur_len = len(text)

    for name in PROFILES[profile]:
        kind = "line" if name in LINE_STRATEGIES else "text"
        rec: Dict[str, Any] = {"strategy": name, "kind": kind,
                               "triggered": False, "before": cur_len,
                               "after": cur_len, "note": ""}
        if name not in skip_set:
            if kind == "line":
                if lines is None:
                    lines = result.text.split("\n")
                    result.text = ""
                fn = LINE_STRATEGIES[name]
                new_lines, note = fn(lines, ctx)
                if new_lines is not lines and note:
                    new_len = sum(len(ln) for ln in new_lines) + len(new_lines) - 1
                    result.steps.append(Step(strategy=name, before=cur_len,
                                             after=new_len, note=note))
                    lines = new_lines
                    cur_len = new_len
                    rec.update(triggered=True, after=new_len, note=note)
            else:
                if lines is not None:
                    result.text = "\n".join(lines)
                    lines = None
                fn = TEXT_STRATEGIES[name]
                current = result.text
                new_text, note = fn(current, ctx)
                if new_text != current:
                    result.text = new_text
                    result.steps.append(Step(strategy=name, before=cur_len,
                                             after=len(new_text), note=note))
                    cur_len = len(new_text)
                    rec.update(triggered=True, after=len(new_text), note=note)
        entries.append(rec)
    if lines is not None:
        result.text = "\n".join(lines)
    if had_crlf and result.text:
        result.text = result.text.replace("\n", "\r\n")
    result.est_tokens_out = estimate_tokens(result.text)
    return result, entries


def compress_to_token_budget(text: str, token_budget: int,
                             profile: str = "auto") -> CompressResult:
    """Compress *text* until its estimated token count fits *token_budget*.

    Deterministic escalation: first a plain compress with the chosen
    profile; if still over, tight-profile passes with shrinking character
    budgets derived from the observed chars-per-token density. Best effort
    is returned honestly (check est_tokens_out).
    """
    if token_budget <= 0:
        raise ValueError("token_budget must be a positive int")
    res = compress(text, profile=profile)
    if res.est_tokens_out <= token_budget:
        return res
    density = len(text) / max(res.est_tokens_in, 1)  # chars per token
    best = res
    for scale in (1.0, 0.7, 0.45):
        char_budget = max(64, int(token_budget * density * scale))
        attempt = compress(text, budget=char_budget, profile="tight")
        best = attempt
        if attempt.est_tokens_out <= token_budget:
            break
    return best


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
