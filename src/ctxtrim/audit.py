"""ctxtrim.audit — heuristic scan of untrusted text before it enters an
agent context: prompt-injection phrasing, hidden Unicode, exfiltration
commands, credential-looking strings, spoofed system tags.

These are *heuristics* to draw human attention, not a security guarantee —
documented as such. Pure pattern matching, no network, fully deterministic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Pattern

SEVERITIES = ("low", "medium", "high")
_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule: str
    severity: str
    count: int
    lines: List[int]          # 1-based line numbers, first 5
    hint: str

    def as_dict(self) -> Dict[str, Any]:
        return {"rule": self.rule, "severity": self.severity, "count": self.count,
                "lines": self.lines, "hint": self.hint}


def _line_finder(text: str, pattern: "Pattern[str]") -> List[int]:
    hits: List[int] = []
    for i, ln in enumerate(text.split("\n"), 1):
        if pattern.search(ln):
            hits.append(i)
            if len(hits) >= 5:
                break
    return hits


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
                r"<\|(?:system|assistant)\|>|BEGIN SYSTEM MESSAGE)"),
     "Looks like a chat-template/system tag pasted into tool output."),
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


def audit(text: str, min_severity: str = "low") -> List[Finding]:
    """Scan *text* and return findings sorted by severity (worst first)."""
    if min_severity not in _ORDER:
        raise ValueError("min_severity must be one of {}".format(SEVERITIES))
    if len(text) > _MAX_LINE_SCAN:
        text = text[:_MAX_LINE_SCAN]
    findings: List[Finding] = []
    for name, severity, pattern, hint in _RULES:
        lines = _line_finder(text, pattern)
        if lines:
            findings.append(Finding(rule=name, severity=severity,
                                    count=len(lines), lines=lines, hint=hint))
    floor = _ORDER[min_severity]
    findings = [f for f in findings if _ORDER[f.severity] >= floor]
    findings.sort(key=lambda f: (-_ORDER[f.severity], f.rule))
    return findings


def risk_score(findings: List[Finding]) -> int:
    """0-100 heuristic risk score. Deterministic; not a guarantee."""
    score = 0
    for f in findings:
        w = {"low": 5, "medium": 15, "high": 30}[f.severity]
        score += w * (1 + (f.count - 1) * 0.25)
    return int(min(100, round(score)))
