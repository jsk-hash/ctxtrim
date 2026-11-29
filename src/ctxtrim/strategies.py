"""ctxtrim.strategies — deterministic, auditable context-shrinking pipeline.

Every strategy is a pure function: same input -> same output. No LLM calls,
no network, no global state. Each strategy reports the characters it saved
so callers can show an exact, per-rule trail.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern, Tuple

# ---------------------------------------------------------------- data types


@dataclass
class Step:
    """One applied strategy and what it saved."""

    strategy: str
    before: int
    after: int
    note: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"strategy": self.strategy, "before": self.before,
                "after": self.after, "note": self.note}


@dataclass
class CompressResult:
    """Result of a compress() run."""

    text: str
    original_chars: int
    steps: List[Step] = field(default_factory=list)

    @property
    def final_chars(self) -> int:
        return len(self.text)

    @property
    def ratio(self) -> float:
        """0.0 means nothing saved, 0.9 means 90% saved."""
        if self.original_chars == 0:
            return 0.0
        return 1.0 - self.final_chars / self.original_chars

    def trail(self) -> List[Dict[str, Any]]:
        return [s.as_dict() for s in self.steps]

    def summary(self) -> str:
        return ("{} -> {} chars ({:.1%} saved, {} strategies)".format(
            self.original_chars, self.final_chars, self.ratio, len(self.steps)))


Mark = str  # elision marker template


def _marker(kind: str, detail: str) -> str:
    return "[ctxtrim {} {}]".format(kind, detail)


def _short_sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------- strategies
# Each strategy: f(text, ctx) -> (text, note or ""). Applied in order; each
# may inspect ctx["profile"]/ctx["budget"]. All must be deterministic.


# --- 1. blob placeholders: giant base64/hex/data-URI payloads -> digest line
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

    text2 = _DATAURI_RE.sub(sub, text)
    text2 = _BLOB_RE.sub(sub, text2)
    note = "{} blob(s) replaced by sha256 digest".format(hits) if hits else ""
    return text2, note


# --- 2. JSON compaction: drop empty fields, shrink long values/arrays
_ARRAY_KEEP = 10          # keep first/last N items of long arrays
_VALUE_TRUNCATE = 1600    # max chars kept of any single string value


def _compact_json(node: Any) -> Tuple[Any, int]:
    """Return (new_node, chars_saved). Deterministic; order preserved."""
    saved = 0
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if v is None or v == "" or v == [] or v == {}:
                saved += len(json.dumps({k: v}, ensure_ascii=False)) - 2
                continue
            nv, s = _compact_json(v)
            saved += s
            out[k] = nv
        return out, saved
    if isinstance(node, list):
        if len(node) > _ARRAY_KEEP * 2:
            head = node[:_ARRAY_KEEP]
            tail = node[-_ARRAY_KEEP:]
            elided = len(node) - _ARRAY_KEEP * 2
            kept_head, s1 = _compact_json(head)
            kept_tail, s2 = _compact_json(tail)
            saved += s1 + s2
            dropped = json.dumps(node, ensure_ascii=False)
            marker_list = [{"ctxtrim_elided": elided}]
            saved += len(dropped) - len(json.dumps(kept_head + marker_list + kept_tail,
                                                   ensure_ascii=False))
            return kept_head + marker_list + kept_tail, saved
        out_items = []
        for item in node:
            ni, s = _compact_json(item)
            saved += s
            out_items.append(ni)
        return out_items, saved
    if isinstance(node, str) and len(node) > _VALUE_TRUNCATE:
        kept = node[:_VALUE_TRUNCATE]
        saved += len(node) - len(kept)
        return kept + _marker("string", "+{} chars sha256={}".format(
            len(node) - _VALUE_TRUNCATE, _short_sha(node))), saved
    return node, saved


def _json_compact(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    stripped = text.strip()
    if not (stripped.startswith("{") or stripped.startswith("[")):
        return text, ""
    try:
        node = json.loads(text)
    except ValueError:
        return text, ""
    compact, saved = _compact_json(node)
    if saved <= 0:
        return text, ""
    out = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
    return out, "JSON compacted (empty fields dropped, arrays/values trimmed)"


# --- 3. log dedupe: collapse consecutive identical lines
def _log_dedupe(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    lines = text.split("\n")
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
        return text, ""
    note = "collapsed {} duplicated line(s)".format(saved_lines)
    return "\n".join(out), note


# --- 4. whitespace normalize: trailing spaces, blank runs, common indent
_BLANK_RUN = re.compile(r"\n{4,}")


def _ws_normalize(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    before = len(text)
    if text.startswith("﻿"):
        text = text[1:]
    lines = [ln.rstrip() for ln in text.split("\n")]
    # dedent common indentation (only when every non-blank line shares it)
    indents = [len(ln) - len(ln.lstrip(" ")) for ln in lines if ln.strip()]
    if len(indents) >= 4 and min(indents) > 0:
        common = min(indents)
        lines = [ln[common:] if ln.strip() else ln for ln in lines]
    out = "\n".join(lines)
    out = _BLANK_RUN.sub("\n\n\n", out)
    after = len(out)
    if before - after <= 0:
        return text, ""
    return out, "normalized whitespace ({} chars)".format(before - after)


# --- 5. diff context collapse: long runs of unchanged diff lines
def _diff_collapse(text: str, ctx: Dict[str, Any]) -> Tuple[str, str]:
    lines = text.split("\n")
    if not any(ln.startswith(("--- ", "+++ ", "@@")) for ln in lines[:80]):
        return text, ""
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
        run.clear()

    for ln in lines:
        if ln.startswith(" "):
            run.append(ln)
        else:
            flush()
            out.append(ln)
    flush()
    if saved == 0:
        return text, ""
    return "\n".join(out), "collapsed {} unchanged diff context line(s)".format(saved)


# --- 6. head/tail truncate (lossy; only when a budget is set and still over)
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


PROFILES: Dict[str, List[str]] = {
    # "safe": lossless-ish only. "balanced": + diff collapse. "tight": + budget cut.
    "safe": ["blob_placeholder", "json_compact", "log_dedupe", "ws_normalize"],
    "balanced": ["blob_placeholder", "json_compact", "log_dedupe", "ws_normalize",
                 "diff_collapse"],
    "tight": ["blob_placeholder", "json_compact", "log_dedupe", "ws_normalize",
              "diff_collapse", "head_tail"],
}

_FUNCS = {
    "blob_placeholder": _blob_placeholder,
    "json_compact": _json_compact,
    "log_dedupe": _log_dedupe,
    "ws_normalize": _ws_normalize,
    "diff_collapse": _diff_collapse,
    "head_tail": _head_tail,
}


# ---------------------------------------------------------------- public API


def compress(text: str, budget: Optional[int] = None,
             profile: str = "balanced") -> CompressResult:
    """Shrink *text* deterministically.

    budget      : soft character budget; only the final (lossy) strategy may
                  cut content, and only if earlier strategies were not enough.
    profile     : "safe" | "balanced" | "tight" (see PROFILES).
    """
    if profile not in PROFILES:
        raise ValueError("unknown profile: {} (expected one of {})".format(
            profile, ", ".join(sorted(PROFILES))))
    if budget is not None and budget <= 0:
        raise ValueError("budget must be a positive int")
    ctx: Dict[str, Any] = {"budget": budget}
    result = CompressResult(text=text, original_chars=len(text))
    for name in PROFILES[profile]:
        current = result.text
        new_text, note = _FUNCS[name](current, ctx)
        if new_text != current:
            result.text = new_text
            result.steps.append(Step(strategy=name, before=len(current),
                                     after=len(new_text), note=note))
    return result
