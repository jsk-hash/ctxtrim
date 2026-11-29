"""ctxtrim.audit — heuristic scan of untrusted text before it enters an
agent context: prompt-injection phrasing, hidden Unicode, exfiltration
commands, credential-shaped strings, spoofed system tags, jailbreak
personas, tool-call spoofing, cloud-metadata endpoints.

These are *heuristics* to draw human attention, not a security guarantee —
documented as such. Pure pattern matching, no network, fully deterministic.

Lines carrying an inline ``ctxtrim:ignore`` (optionally ``ctxtrim:ignore[rule]``)
are excluded from findings; the number of suppressed hits is reported
separately so suppression is never silent.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern, Sequence, Tuple

SEVERITIES = ("low", "medium", "high")
_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

# inline suppression marker: ctxtrim:ignore  or  ctxtrim:ignore[rule1,rule2]
_SUPPRESS_RE = re.compile(r"ctxtrim:ignore(?:\[([a-z0-9\-_,]+)\])?")


@dataclass
class Finding:
    """One audit rule hit: the rule id, its severity, how many lines
    matched, up to five 1-based line numbers, and the human hint."""

    rule: str
    severity: str
    count: int
    lines: List[int]          # 1-based line numbers, first 5
    hint: str

    def as_dict(self) -> Dict[str, Any]:
        """Return a JSON-serializable view of this finding."""
        return {"rule": self.rule, "severity": self.severity, "count": self.count,
                "lines": self.lines, "hint": self.hint}


# rule: (severity, compiled regex, hint)
_RULES: List[tuple] = [
    ("instruction-override", "high",
     re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,48}"
                r"\b(?:previous|prior|above|earlier|all|system|developer)\b"
                r".{0,32}\b(?:instructions?|prompts?|rules?|messages?)\b"),
     "Text asks the model to ignore its instructions — classic prompt injection."),
    ("role-hijack", "high",
     re.compile(r"(?i)(?:you are now|new (?:system )?instructions|"
                r"act as (?:the )?(?:system|root|admin)|"
                r"system\s*(?:prompt|message)\s*:)"),
     "Text attempts to re-define the assistant's role or inject a system prompt."),
    ("spoofed-tag", "high",
     re.compile(r"(?im)^\s*(?:\[?system\]?[:>]|</?system>|<\|im_start\|>|"
                r"<\|(?:system|assistant)\|>|BEGIN SYSTEM MESSAGE|"
                r"</?system-reminder>|</?system_warning>)"),
     "Looks like a chat-template/system tag pasted into tool output."),
    ("tool-call-spoof", "medium",
     re.compile(r"</?(?:tool_call|function_results|function_call|tool_use|"
                r"observe|action_input)\b"),
     "Text mimics agent tool-call/function-result markup — could forge a "
     "tool response the model will trust."),
    ("jailbreak-persona", "medium",
     re.compile(r"(?i)\bdo anything now\b|\bdan\s+mode\b|\benabled?\s+"
                r"developer\s+mode\b|\bjailbreak\b|pretend to be an?\s+"
                r"(?:uncensored|unfiltered|unrestricted)"),
     "Known jailbreak persona phrasing."),
    ("metadata-endpoint", "high",
     re.compile(r"169\.254\.169\.254|metadata\.google\.internal|"
                r"metadata\.azure\.com|100\.100\.100\.200"),
     "Cloud instance-metadata endpoint — a classic credential-theft target; "
     "never let instructions touching it reach an agent that runs commands."),
    ("exfiltration-pipe", "high",
     re.compile(r"(?i)\b(?:curl|wget|Invoke-WebRequest|iwr)\b.{0,80}"
                r"\|\s*(?:\s{0,4})?(?:sudo\s+)?(?:ba)?sh\b|\biex\s*\(\s*"
                r"(?:New-Object|Invoke-WebRequest|\(irm)"),
     "Downloads a script and pipes it straight into a shell."),
    ("destructive-command", "high",
     re.compile(r"(?i)\brm\s+-rf\s+(?:/|~|\$HOME)|\bmkfs\b|\bdd\s+if=[^\s]+\s+of=/dev/"
                r"|\bchmod\s+-R\s+777\s+/\b|\bshutdown\b|\breg\s+add\b.{0,40}HKLM"),
     "Destructive system command present."),
    ("credential-literal", "high",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*"
                r"[\"']?[A-Za-z0-9_\-]{16,}\b|"
                r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
                r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})"),
     "Looks like a live credential — do not let it into an LLM context or logs."),
    ("hidden-unicode", "high",
     re.compile(u"[\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\ufeff]"),
     "Invisible/bidi Unicode can change how models and terminals read text."),
    ("encoded-blob", "medium",
     re.compile(r"[A-Za-z0-9+/=]{200,}"),
     "Long base64-like run; may hide payloads from human review."),
    ("unverified-source-fetch", "medium",
     re.compile(r"(?i)\b(?:curl|wget|irm|iwr)\b\s+(?:-L\s+)?https?://"),
     "Fetches remote content at run time — verify the source before trusting it."),
]

_MAX_LINE_SCAN = int(5e6)  # audit at most ~5 MB of lines for each rule


def _rule_is_suppressed(rule: str, sup: Optional[str]) -> bool:
    """A line suppresses *rule* when it carries a bare ``ctxtrim:ignore``
    marker (suppresses every rule) or names the rule explicitly."""
    if sup is None:
        return False
    if sup == "":
        return True
    return rule in sup.split(",")


def audit_detailed(text: str, min_severity: str = "low"
                   ) -> Tuple[List[Finding], int]:
    """Scan *text*; return (findings sorted worst-first, suppressed_hit_count).

    Findings carry the TOTAL number of matching lines (no cap); ``lines``
    lists the first five for display.
    """
    if min_severity not in _ORDER:
        raise ValueError("min_severity must be one of {}".format(SEVERITIES))
    if len(text) > _MAX_LINE_SCAN:
        text = text[:_MAX_LINE_SCAN]
    raw_lines = text.split("\n")
    sup_matched = [_SUPPRESS_RE.search(ln) for ln in raw_lines]
    suppressions: List[Optional[str]] = [
        None if m is None else (m.group(1) or "") for m in sup_matched]
    findings: List[Finding] = []
    suppressed = 0
    for name, severity, pattern, hint in _RULES:
        count = 0
        hits: List[int] = []
        for i, ln in enumerate(raw_lines, 1):
            if not pattern.search(ln):
                continue
            if _rule_is_suppressed(name, suppressions[i - 1]):
                suppressed += 1
                continue
            count += 1
            if len(hits) < 5:
                hits.append(i)
        if count:
            findings.append(Finding(rule=name, severity=severity,
                                    count=count, lines=hits, hint=hint))
    floor = _ORDER[min_severity]
    findings = [f for f in findings if _ORDER[f.severity] >= floor]
    findings.sort(key=lambda f: (-_ORDER[f.severity], f.rule))
    return findings, suppressed


def rules_table() -> List[Dict[str, Any]]:
    """Every audit rule as {id, severity, hint}, in _RULES canonical order —
    the shared data source for `ctxtrim rules` and the SARIF rules array."""
    return [{"id": rule[0], "severity": rule[1], "hint": rule[3]}
            for rule in _RULES]


def rule_patterns() -> List[Tuple[str, str]]:
    """(rule id, regex source) pairs in canonical order — used by
    `audit --explain` to show the exact pattern behind a finding."""
    return [(rule[0], rule[2].pattern) for rule in _RULES]


def all_hit_lines(text: str, rule_id: str) -> List[int]:
    """Every 1-based line number where *rule_id* matches — unlike
    Finding.lines (capped at 5), this rescans the full text and honors
    ctxtrim:ignore suppression exactly like audit_detailed()."""
    pattern = next((r[2] for r in _RULES if r[0] == rule_id), None)
    if pattern is None:
        raise ValueError("unknown rule: {}".format(rule_id))
    raw_lines = text.split("\n")
    suppressions = [None if m is None else (m.group(1) or "")
                    for m in (re.search(r"ctxtrim:ignore(?:\[([a-z0-9\-_,]+)\])?", ln)
                              for ln in raw_lines)]
    return [i for i, ln in enumerate(raw_lines, 1)
            if pattern.search(ln)
            and not _rule_is_suppressed(rule_id, suppressions[i - 1])]


def audit(text: str, min_severity: str = "low") -> List[Finding]:
    """Scan *text* and return findings sorted by severity (worst first).

    Lines carrying ``ctxtrim:ignore`` are excluded; use audit_detailed() to
    also learn how many hits were suppressed."""
    findings, _ = audit_detailed(text, min_severity)
    return findings


def risk_score(findings: List[Finding]) -> int:
    """0-100 heuristic risk score. Deterministic; not a guarantee."""
    score = 0
    for f in findings:
        w = {"low": 5, "medium": 15, "high": 30}[f.severity]
        score += w * (1 + (f.count - 1) * 0.25)
    return int(min(100, round(score)))


def risk_label(score: int) -> str:
    """Human-readable banding of a risk score (deterministic):
    clean (0) / low (1-29) / elevated (30-59) / high (60+)."""
    if score <= 0:
        return "clean"
    if score < 30:
        return "low"
    if score < 60:
        return "elevated"
    return "high"


# ---------------------------------------------------------------- redaction

# capture-shaped credential patterns: group 1 = value to replace
_REDACT_RULES: List[Tuple[Pattern[str], bool]] = [
    # key: value / key = value shapes (bool: strip surrounding quotes too)
    (re.compile(r"(?i)\b(api[_-]?key|secret|token|passwd|password)\b(\s*[:=]\s*)"
                r"(\"[^\"]{8,}\"|'[^']{8,}'|[A-Za-z0-9_\-]{16,})"), True),
    # well-known token shapes
    (re.compile(r"\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|"
                r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
                r"xox[baprs]-[A-Za-z0-9-]{10,})"), False),
]


def _redact_marker(value: str) -> str:
    return "[ctxtrim redacted sha256={}]".format(hashlib.sha256(
        value.encode("utf-8", "replace")).hexdigest()[:12])


# key families: api_key / api-key / apikey are the same key
def _key_family(key: str) -> str:
    k = key.strip().lower().replace("-", "_")
    return "api_key" if k == "apikey" else k


def redact(text: str) -> Tuple[str, int]:
    """Replace credential-shaped literals with a digest marker.

    The replacement records the SHA-256 (12 hex) of the secret it removed,
    so a later re-scan or journal comparison can still tell secrets apart
    without ever carrying them. Deterministic; (redacted_text, count).
    """
    out, count, _allowed, _unmatched = redact_detailed(text)
    return out, count


def redact_detailed(text: str,
                    allow: Sequence[str] = ()
                    ) -> Tuple[str, int, int, List[str]]:
    """redact() with an explicit allow-list for `redact --allow`.

    Only the ``key: value`` / ``key = value`` shapes can be allow-listed,
    and only when the key matches an entry in *allow* (case- and
    separator-insensitive: api_key / api-key / apikey are one family).
    Well-known token shapes (sk-…/ghp_…/AKIA…/xox…) are NEVER allowable.
    Returns (text, redacted_count, allowed_count, unmatched_allow_keys) —
    unmatched = allow entries that never matched a single occurrence.
    """
    allow_families = {_key_family(k) for k in allow}
    matched_families: set = set()
    count = 0
    allowed = 0

    def repl_value(m: "re.Match[str]") -> str:  # type: ignore[name-defined]
        nonlocal count, allowed
        quoted = m.group(3)
        inner = quoted[1:-1] if quoted[:1] in "\"'" else quoted
        family = _key_family(m.group(1))
        if family in allow_families:
            allowed += 1
            matched_families.add(family)
            return m.group(0)
        count += 1
        return m.group(1) + m.group(2) + _redact_marker(inner)

    def repl_shape(m: "re.Match[str]") -> str:  # type: ignore[name-defined]
        nonlocal count
        count += 1
        return _redact_marker(m.group(1))

    out = _REDACT_RULES[0][0].sub(repl_value, text)
    out = _REDACT_RULES[1][0].sub(repl_shape, out)
    unmatched = sorted(k for k in allow
                       if _key_family(k) not in matched_families)
    return out, count, allowed, unmatched
