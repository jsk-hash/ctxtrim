"""ctxtrim.audit — heuristic scan of untrusted text before it enters an
agent context: prompt-injection phrasing, hidden Unicode, exfiltration
commands, credential-shaped strings, spoofed system tags, jailbreak
personas, tool-call spoofing, cloud-metadata endpoints, private-key
material and high-entropy secrets.

These are *heuristics* to draw human attention, not a security guarantee —
documented as such. Pure pattern matching, no network, fully deterministic.

Lines carrying an inline ``ctxtrim:ignore`` (optionally ``ctxtrim:ignore[rule]``)
are excluded from findings; the number of suppressed hits is reported
separately so suppression is never silent.

Custom rules (``audit --rules FILE`` and the user's own
``~/.ctxtrim-rules.json``) can only *add* rules. A file that redefines a
built-in id, carries a regex outside the complexity budget (ReDoS), or is
malformed in any way is rejected as a whole with a warning — never loaded
partially, never fatal. The current directory is deliberately not searched
for a rules file: a cloned repository must not get to choose which regexes
run when its content is audited (see :func:`load_rules`).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import (Any, Dict, Iterator, List, Optional, Pattern,
                    Sequence, Tuple)

try:  # Python 3.11+ keeps the regex parser under re._*
    from re import _constants as _sre_constants, _parser as _sre_parser
except ImportError:  # pragma: no cover - Python 3.9 / 3.10
    import sre_constants as _sre_constants  # type: ignore[no-redef]
    import sre_parse as _sre_parser  # type: ignore[no-redef]

SEVERITIES = ("low", "medium", "high")
_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

# inline suppression marker: ctxtrim:ignore  or  ctxtrim:ignore[rule1,rule2]
_SUPPRESS_RE = re.compile(r"ctxtrim:ignore(?:\[([a-z0-9\-_,]+)\])?")

# one audit rule: (id, severity, line matcher, hint). The line matcher has
# the ``search(line)`` interface of a compiled regex and a ``pattern``.
Rule = Tuple[str, str, Any, str]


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


# --- entropy-enhanced secret detection
# credential-literal needs a known prefix (sk-, ghp_, AKIA…) or a key: value
# shape; an unprefixed AWS secret access key, a Google API key, a modern
# sk-ant-/sk-proj- token or a JWT slips past it. This rule flags tokens whose
# character mix is too random to be an identifier.
#
# Measured on tests/corpus/secrets (synthetic samples, fixed seed): 0 false
# positives on 262 benign lines, 5 misses on 120 secret samples — the misses
# are a digit-less 40-char value, tokens of at most 32 random characters
# (glpat-, sk_live_, Twilio), or a secret inside a URL path. The composite
# key names and the sk-ant-/sk-proj-/sk_live_ prefixes are caught by
# credential-literal since Batch 5's round three (tools/secret_eval.py
# prints the numbers the corpus test pins). Shapes the rule does not even
# try to judge (hex, UUIDs, base32, anything under 23 characters, runs of
# 200+ characters) are listed in secrets_below_threshold.txt.
#
# * The verdict uses exact integer arithmetic, so it is the same on every
#   platform (no float rounding at the threshold). With c_i the count of each
#   character and n the length, H >= num/den bits per character is
#       n**(den*n) >= 2**(num*n) * prod(c_i**(den*c_i))
# * A token needs >= 4.4 bits/char *and* two digits, or >= 5.0 bits/char.
#   The digit requirement is what separates secrets from long CamelCase
#   identifiers, whose English-letter entropy reaches ~4.4 bits/char.
# * Known non-secret shapes are skipped: data-URI payloads, subresource
#   integrity digests, Go module checksums, public-key blobs, URL and path
#   fragments, armored PEM bodies (private-key-block reports those by their
#   header) and runs of 200+ chars (encoded-blob's territory).
_ENTROPY_MIN_BITS = (22, 5)        # 4.4 bits per character, as a fraction
_ENTROPY_FREE_BITS = (5, 1)        # 5.0 bits/char: random enough to skip the digit test
_ENTROPY_MIN_DISTINCT = 23         # fewer symbols cannot reach 4.4 bits
_ENTROPY_MAX_LEN = 199             # longer runs belong to encoded-blob
_PEM_BODY_MIN = 60                 # a whole line of base64 this long is armored data

_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_\-]{20,}={0,2}")
_PEM_BODY_RE = re.compile(r"^[A-Za-z0-9+/]{60,}={0,2}$")
_DATA_URI_RE = re.compile(
    r"data:[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+"
    r"(?:;[A-Za-z0-9.+-]+(?:=[A-Za-z0-9.+-]+)?)*;base64,[A-Za-z0-9+/=]+")
_TWO_DIGITS_RE = re.compile(r"[0-9][^0-9]*[0-9]")
# what may legitimately sit right before a high-entropy token
_PUBLIC_BEFORE_RE = re.compile(
    r"(?:h[12]:|"                                   # Go module checksums (go.sum)
    r"(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[ \t])\Z")
# token families that are digests or publishable keys by construction
_PUBLIC_TOKEN_RE = re.compile(
    r"(?:sha(?:1|256|384|512)-"                     # subresource integrity
    r"|Qm[1-9A-HJ-NP-Za-km-z]{44}\Z"                # IPFS CIDv0 content address
    r"|pk_(?:live|test)_[A-Za-z0-9]{16,64}\Z)")     # Stripe publishable key
# URL / path shapes: scheme or "//", a lowercase domain before or after,
# readable directory words between the slashes
_DOMAIN_BEFORE_RE = re.compile(r"(?:[a-z0-9-]+\.[a-z0-9-]+\.|://)\Z")
_DOMAIN_AFTER_RE = re.compile(r"\.[a-z]{2,24}(?![\w-])")
_PATH_PART_RE = re.compile(r"^(?:[a-z]{3,}|\d{2,}|[a-z]\d?)$")


def _entropy_at_least(token: str, bits: Tuple[int, int]) -> bool:
    """True when the Shannon entropy of *token* is at least ``bits``
    (numerator, denominator) per character — decided with integers only."""
    n = len(token)
    left = n ** (bits[1] * n)
    right = 1 << (bits[0] * n)
    for count in Counter(token).values():
        right *= count ** (bits[1] * count)
    return left >= right


def _is_high_entropy(token: str) -> bool:
    """The rule's randomness verdict for one candidate token."""
    if len(set(token)) < _ENTROPY_MIN_DISTINCT:
        return False
    if not _entropy_at_least(token, _ENTROPY_MIN_BITS):
        return False
    return _TWO_DIGITS_RE.search(token) is not None \
        or _entropy_at_least(token, _ENTROPY_FREE_BITS)


def entropy_bits(token: str) -> float:
    """Shannon entropy of *token* in bits per character (display and
    analysis only — the rule's verdict is the integer-exact one above)."""
    n = len(token)
    if not n:
        return 0.0
    return sum((count / n) * math.log2(n / count)
               for count in Counter(token).values())


def _looks_like_location(line: str, match: "re.Match[str]") -> bool:  # type: ignore[name-defined]
    """True when the matched token is a piece of a URL or a file path."""
    token = match.group(0)
    before, after = line[:match.start()], line[match.end():]
    parts = token.split("/")
    if token.startswith("//") or _DOMAIN_BEFORE_RE.search(before) \
            or _DOMAIN_AFTER_RE.match(after):
        return True
    # an absolute path has readable directories; a base64 secret starting
    # with "/" has none
    if token.startswith("/") and len(parts) < 3:
        return False
    return "/" in token and any(_PATH_PART_RE.match(p) for p in parts)


def _is_known_public(line: str, match: "re.Match[str]") -> bool:  # type: ignore[name-defined]
    """True when a known non-secret family explains the matched token."""
    return _PUBLIC_BEFORE_RE.search(line[:match.start()]) is not None \
        or _PUBLIC_TOKEN_RE.match(match.group(0)) is not None


class _EntropyMatcher:
    """Line matcher behind high-entropy-secret. It offers the ``search(line)``
    interface of a compiled regex, so it runs through the ordinary rule loop;
    ``pattern`` names the candidate-token regex the decision starts from.
    Deterministic."""

    pattern = (_ENTROPY_TOKEN_RE.pattern
               + "  (then: Shannon entropy >= 4.4 bits/char with >= 2 digits, "
                 "or >= 5.0 bits/char; data URIs, public-key blobs, digests, "
                 "URL/path fragments and 200+ char runs are skipped)")

    def search(self, line: str) -> Optional["re.Match[str]"]:  # type: ignore[name-defined]
        """Return the first high-entropy token of *line* that is neither a
        known public shape nor a piece of a URL/path, else None."""
        if "data:" in line:
            line = _DATA_URI_RE.sub(" ", line)
        stripped = line.strip()
        if len(stripped) >= _PEM_BODY_MIN and _PEM_BODY_RE.match(stripped):
            return None
        for match in _ENTROPY_TOKEN_RE.finditer(line):
            token = match.group(0)
            if len(token) > _ENTROPY_MAX_LEN or not _is_high_entropy(token):
                continue
            if _looks_like_location(line, match) or _is_known_public(line, match):
                continue
            return match
        return None


# the built-in rules, in canonical order (rule id -> (severity, matcher, hint))
_RULES: List[Rule] = [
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
                r"[\"']?[A-Za-z0-9_\-+/]{16,}\b|"
                # composite names that end in a secret word, whatever the
                # prefix: CLIENT_SECRET, DB_PASSWORD, STRIPE_SECRET_KEY
                r"\b[a-z0-9]+(?:[_-][a-z0-9]+)*[_-]"
                r"(?:secret|passwd|password|credential)s?\b\s*[:=]\s*"
                r"[\"']?[A-Za-z0-9_\-+/]{16,}\b|"
                # *_KEY / *_TOKEN names carry a secret-ish word inside them:
                # AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, SESSION_TOKEN.
                # next_token / page_token have none and stay unflagged
                r"\b(?=[a-z0-9_]*(?:secret|passwd|password|credential|"
                r"api[_-]?key|access|auth|session|refresh|private|signing|login)"
                r"[a-z0-9_]*[_-])[a-z0-9]+(?:[_-][a-z0-9]+)*[_-](?:key|token)\b"
                r"\s*[:=]\s*[\"']?[A-Za-z0-9_\-+/]{16,}\b|"
                # well-known token shapes, including the modern prefixes the
                # generic sk- pattern cannot span (their bodies carry - and _)
                r"\b(?:sk-[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|"
                r"sk-proj-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
                r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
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
    ("private-key-block", "high",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?"
                r"(?:PRIVATE KEY(?: BLOCK)?|SECRET KEY BLOCK)-----"
                r"|^\s*Private-Lines: \d+\s*$"),
     "Private key material — the key itself is in this text; never let it "
     "reach an LLM context or a log."),
    ("high-entropy-secret", "medium", _EntropyMatcher(),
     "Long token too random to be an identifier and no known credential "
     "prefix explains it — possibly an unprefixed API key, token or "
     "password (heuristic; hashes, UUIDs, data URIs and public keys are "
     "ignored)."),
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


def audit_detailed(text: str, min_severity: str = "low",
                   rules: Optional[Sequence[Rule]] = None
                   ) -> Tuple[List[Finding], int]:
    """Scan *text*; return (findings sorted worst-first, suppressed_hit_count).

    Findings carry the TOTAL number of matching lines (no cap); ``lines``
    lists the first five for display. ``rules`` defaults to the built-in
    rules; pass ``load_rules(...).rules`` to add custom ones.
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
    for name, severity, pattern, hint in (_RULES if rules is None else rules):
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


def rules_table(rules: Optional[Sequence[Rule]] = None) -> List[Dict[str, Any]]:
    """Every rule as {id, severity, hint}, in canonical order — the shared
    data source for `ctxtrim rules` and the SARIF rules array. ``rules``
    defaults to the built-in rules."""
    return [{"id": rule[0], "severity": rule[1], "hint": rule[3]}
            for rule in (_RULES if rules is None else rules)]


def rule_patterns(rules: Optional[Sequence[Rule]] = None) -> List[Tuple[str, str]]:
    """(rule id, regex source) pairs in canonical order — used by
    `audit --explain` to show the exact pattern behind a finding."""
    return [(rule[0], rule[2].pattern) for rule in (_RULES if rules is None else rules)]


def all_hit_lines(text: str, rule_id: str,
                  rules: Optional[Sequence[Rule]] = None) -> List[int]:
    """Every 1-based line number where *rule_id* matches — unlike
    Finding.lines (capped at 5), this rescans the full text and honors
    ctxtrim:ignore suppression exactly like audit_detailed()."""
    active = _RULES if rules is None else rules
    pattern = next((r[2] for r in active if r[0] == rule_id), None)
    if pattern is None:
        raise ValueError("unknown rule: {}".format(rule_id))
    raw_lines = text.split("\n")
    suppressions = [None if m is None else (m.group(1) or "")
                    for m in (_SUPPRESS_RE.search(ln) for ln in raw_lines)]
    return [i for i, ln in enumerate(raw_lines, 1)
            if pattern.search(ln)
            and not _rule_is_suppressed(rule_id, suppressions[i - 1])]


def audit(text: str, min_severity: str = "low") -> List[Finding]:
    """Scan *text* and return findings sorted by severity (worst first).

    Runs the built-in rules only (library calls never read a rules file on
    their own); use audit_detailed() with ``load_rules(...).rules`` for
    custom rules. Lines carrying ``ctxtrim:ignore`` are excluded; use
    audit_detailed() to also learn how many hits were suppressed."""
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


# ------------------------------------------------------------ custom rules

RULES_FILENAME = ".ctxtrim-rules.json"

_RULES_MAX_PER_FILE = 50
_RULES_MAX_TOTAL = 200
_RULE_ID_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
_RULE_KEYS = frozenset(("id", "severity", "pattern", "hint", "flags"))
_HINT_MAX_LEN = 200
_CONTROL_CHARS_RE = re.compile(
    u"[\x00-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
_FLAG_BITS = (("i", "IGNORECASE"), ("m", "MULTILINE"), ("s", "DOTALL"),
              ("x", "VERBOSE"))

# The complexity budget of a custom regex — the static ReDoS guard. Every
# limit is a fixed number and nothing is timed, so the verdict is the same
# on every machine. CPython's backtracking engine is exponential on nested
# unbounded repetition ((a+)+), on alternation whose branches can start
# alike under a repeat ((a|ab)+) and on a repeat of something that can
# match empty ((a*)*). It is quadratic on two unbounded repeats that can
# consume the same characters (a*a*, \w+\s*\w+), on long runs of adjacent
# bounded repeats (.{0,48}.{0,32}, a?a?a?…) and on an unbounded repeat
# that starts at (almost) every position of the line (\w+x, \w+://\S+ —
# measured here: over 6 s for one 100,000-character line, while the same
# pattern behind \b takes 2 ms). The budget rejects every one of them.
#
# The analysis flattens the parsed pattern into one sequence per path
# (groups are spliced, alternatives are followed on their own copy of the
# path) and keeps a "chain": the variable repeats that can consume each
# other's characters because only skippable or overlapping elements sit
# between them. A chain may hold one unbounded repeat and 128 choices. An
# unbounded repeat must sit behind a start anchor (^, \A, \b), behind a
# mandatory element it cannot match, or at the very end of the pattern
# (nothing follows that could fail after its scan).
#
# Character sets are unions of ranges and of the classes \d, \w, \s; \d and
# \w are exact for ASCII and count every non-ASCII character as a member
# (the real sets grow with Unicode), anything else is "unknown" and treated
# as matching every character. Guessing "disjoint" is never worth the risk:
# an unknown set only makes the budget stricter.
_PATTERN_MAX_LEN = 400       # characters of pattern source
_PATTERN_MAX_DEPTH = 24      # nesting depth of groups
_PATTERN_MAX_NODES = 400     # nodes in the parsed pattern
_REPEAT_MAX_COUNT = 1000     # upper bound of a bounded repeat {m,n}
_WIDE_REPEAT = 64            # a bounded repeat wider than this counts as unbounded
_CHOICE_BUDGET = 128         # choices per position of the variable repeats in one chain
_UNBOUNDED = -1              # the cap of *, +, {m,} and {m,n} with n > _WIDE_REPEAT
_MAX_CODE_POINT = 0x10FFFF
_EMPTY: Tuple[Tuple[str, int, int], ...] = ()    # the empty character set
_DIGIT: Tuple[str] = ("D",)                      # an atom is ("r", lo, hi), ("D",), ("W",) or ("S",)
_WORD: Tuple[str] = ("W",)
_SPACE: Tuple[str] = ("S",)
_ASCII_DIGITS: Tuple[Tuple[int, int], ...] = ((48, 57),)
_ASCII_WORD: Tuple[Tuple[int, int], ...] = ((48, 57), (65, 90), (95, 95), (97, 122))
_SPACE_RANGES: Optional[Tuple[Tuple[int, int], ...]] = None   # cached by _space_ranges()

_SRE_OP = {name: getattr(_sre_constants, name, None) for name in (
    "LITERAL", "NOT_LITERAL", "IN", "ANY", "CATEGORY", "AT", "BRANCH",
    "SUBPATTERN", "MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT", "ASSERT",
    "ASSERT_NOT", "GROUPREF", "GROUPREF_EXISTS", "ATOMIC_GROUP", "RANGE",
    "NEGATE", "CATEGORY_DIGIT", "CATEGORY_WORD", "CATEGORY_SPACE",
    "CATEGORY_NOT_SPACE")}
_LEAF_OPS = frozenset(_SRE_OP[name] for name in
                      ("LITERAL", "NOT_LITERAL", "IN", "ANY", "CATEGORY"))
_REPEAT_OPS = frozenset(_SRE_OP[name] for name in
                        ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"))
# ^, \A and \b: the assertions after which a repeat can only start at a
# bounded number of positions per run of text
_ANCHORING_AT = frozenset(op for op in (
    getattr(_sre_constants, "AT_BEGINNING", None),
    getattr(_sre_constants, "AT_BEGINNING_STRING", None),
    getattr(_sre_constants, "AT_BOUNDARY", None)) if op is not None)


class _BudgetError(ValueError):
    """A custom regex lies outside the complexity budget (the reason is the
    message)."""


def _paren_depth(pattern: str) -> int:
    """Deepest nesting of unescaped groups in the pattern source (character
    classes and escapes are skipped)."""
    depth = deepest = 0
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
            deepest = max(deepest, depth)
        elif ch == ")":
            depth -= 1
        i += 1
    return deepest


def _literal_prefix(items: List[tuple]) -> str:
    """The literal text a regex branch must start with, lowercased ('' as
    soon as anything can vary — anchors, classes, repeats, alternation)."""
    prefix: List[str] = []
    for op, av in items:
        if op is _SRE_OP["LITERAL"]:
            prefix.append(chr(av))
        elif op is _SRE_OP["SUBPATTERN"]:
            inner = _literal_prefix(av[3])
            prefix.append(inner)
            if not inner:
                break
        else:
            break
    return "".join(prefix).lower()


def _ambiguous_pair(prefixes: Sequence[str]) -> str:
    """Why two branches of one alternation can start alike, '' when none can."""
    for i, first in enumerate(prefixes):
        for second in prefixes[i + 1:]:
            if first.startswith(second) or second.startswith(first):
                return "'{}' / '{}'".format(first, second)
    return ""


# ---- character sets: None (unknown), or a tuple of atoms ----

def _merge_ranges(ranges: List[Tuple[int, int]]) -> Tuple[Tuple[int, int], ...]:
    """Sorted, merged (lo, hi) code point ranges."""
    out: List[Tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def _complement(ranges: Tuple[Tuple[int, int], ...]) -> Tuple[Tuple[int, int], ...]:
    """Every code point outside *ranges*."""
    out: List[Tuple[int, int]] = []
    low = 0
    for start, end in ranges:
        if start > low:
            out.append((low, start - 1))
        low = max(low, end + 1)
    if low <= _MAX_CODE_POINT:
        out.append((low, _MAX_CODE_POINT))
    return tuple(out)


def _normalize(atoms: List[tuple]) -> Tuple[tuple, ...]:
    r"""A set as canonical atoms: merged ranges, then its classes (\d is
    dropped when \w is present — it is contained in it)."""
    ranges = _merge_ranges([(atom[1], atom[2]) for atom in atoms if atom[0] == "r"])
    classes = {atom[0] for atom in atoms if atom[0] != "r"}
    if "W" in classes:
        classes.discard("D")
    out: List[tuple] = [("r", lo, hi) for lo, hi in ranges]
    out.extend((name,) for name in sorted(classes))
    return tuple(out)


def _ranges_only(atoms: Tuple[tuple, ...]) -> Optional[Tuple[Tuple[int, int], ...]]:
    """The ranges of a set that holds no class (None otherwise)."""
    if any(atom[0] != "r" for atom in atoms):
        return None
    return _merge_ranges([(atom[1], atom[2]) for atom in atoms])


def _space_ranges() -> Tuple[Tuple[int, int], ...]:
    """The code points the engine's ``\\s`` matches — asked from the engine
    itself the first time a rule needs it (a guessed table could be wrong
    on another Python). Only the basic multilingual plane is scanned: every
    whitespace character Unicode defines lives there."""
    global _SPACE_RANGES
    if _SPACE_RANGES is None:
        text = "".join(map(chr, range(0x10000)))
        _SPACE_RANGES = _merge_ranges(
            [(match.start(), match.start()) for match in re.finditer(r"\s", text)])
    return _SPACE_RANGES


def _hits(ranges: Tuple[Tuple[int, int], ...], lo: int, hi: int) -> bool:
    return any(lo <= end and start <= hi for start, end in ranges)


def _atom_intersects(x: tuple, y: tuple) -> bool:
    if x[0] == "r" and y[0] == "r":
        return x[1] <= y[2] and y[1] <= x[2]
    if x[0] != "r" and y[0] != "r":
        # \d and \w share the digits; neither shares anything with \s
        return x[0] == y[0] or "S" not in (x[0], y[0])
    cls, rng = (x, y) if x[0] != "r" else (y, x)
    if cls[0] == "S":
        return _hits(_space_ranges(), rng[1], rng[2])
    if rng[2] >= 0x80:
        return True                         # a non-ASCII digit / word character
    return _hits(_ASCII_DIGITS if cls[0] == "D" else _ASCII_WORD, rng[1], rng[2])


def _intersects(a: Any, b: Any) -> bool:
    """Whether two character sets share a character. None stands for an
    unknown set — any character could be in it."""
    if a is None or b is None:
        return True
    return any(_atom_intersects(x, y) for x in a for y in b)


def _merge(a: Any, b: Any) -> Any:
    """Union of two character sets (None when either is unknown)."""
    if a is None or b is None:
        return None
    return _normalize(list(a) + list(b))


class _Part:
    """One element of a flat sequence as the chain rule sees it: the
    characters it can start and end with, whether it can be skipped and —
    for a repeat — its cap (None: not a variable repeat; _UNBOUNDED; or the
    upper bound), the choices made by repeats inside it, and whether one of
    those is unbounded. ``look`` marks a lookaround, ``folded`` an element
    whose state was already merged (an alternation)."""

    __slots__ = ("first", "last", "nullable", "cap", "weight",
                 "unbounded_inside", "look", "folded")

    def __init__(self, first: Any = _EMPTY, last: Any = _EMPTY,
                 nullable: bool = True, cap: Optional[int] = None,
                 weight: int = 1, unbounded_inside: bool = False,
                 look: bool = False, folded: bool = False) -> None:
        self.first = first
        self.last = last
        self.nullable = nullable
        self.cap = cap
        self.weight = weight
        self.unbounded_inside = unbounded_inside
        self.look = look
        self.folded = folded


class _Seq:
    """What _Analyzer.sequence() learned about one regex sequence."""

    __slots__ = ("first", "first_done", "last", "nullable", "repeats",
                 "branches", "worst", "variable", "unbounded_inside")

    def __init__(self) -> None:
        self.first: Any = _EMPTY       # characters it can start with
        self.first_done = False        # a non-skippable element was seen
        self.last: Any = _EMPTY        # characters it can end with
        self.nullable = True           # it can match the empty string
        self.repeats: List[int] = []   # caps of the iterating repeats inside
        self.branches: List[List[str]] = []   # literal prefixes per alternation
        self.worst = 1                 # largest chain of choices seen inside
        self.variable = False          # holds any variable repeat
        self.unbounded_inside = False  # holds any unbounded repeat


class _State:
    """The budget state along one path through a pattern: the variable
    repeats currently in one chain, the characters that may precede the
    next element, those of the last element that cannot be skipped, and
    whether a start anchor was passed. ``at_end`` says that every enclosing
    sequence ended here and ``last_here`` that this element is the last of
    its own sequence — together: nothing can fail after it. ``defer_leading``
    suspends the leading-repeat rule inside a repeating body, where the
    nesting rules give the more precise reason."""

    __slots__ = ("unbounded", "choices", "tail", "mandatory", "anchored",
                 "defer_leading", "at_end", "last_here")

    def __init__(self, at_end: bool = False) -> None:
        self.unbounded = 0     # unbounded repeats in the current chain
        self.choices = 1       # product of the bounded repeats' choices
        self.tail: Any = _EMPTY
        self.mandatory: Any = _EMPTY
        self.anchored = False
        self.defer_leading = False
        self.at_end = at_end
        self.last_here = False

    def copy(self) -> "_State":
        clone = _State(self.at_end)
        clone.unbounded, clone.choices = self.unbounded, self.choices
        clone.tail, clone.mandatory, clone.anchored = self.tail, self.mandatory, self.anchored
        clone.defer_leading = self.defer_leading
        return clone


class _Analyzer:
    """Walks a parsed regex once and raises _BudgetError on the first shape
    outside the budget."""

    def __init__(self, ignorecase: bool, dotall: bool) -> None:
        self.ignorecase = ignorecase
        self.dotall = dotall
        self.nodes = 0

    def _flat(self, items: List[tuple]) -> Iterator[tuple]:
        """The sequence with plain groups spliced into their parent."""
        ops = _SRE_OP
        for op, av in items:
            if op is ops["SUBPATTERN"] or op is ops["ATOMIC_GROUP"]:
                yield from self._flat(av[3] if op is ops["SUBPATTERN"] else av)
            else:
                yield op, av

    def _literal_atoms(self, code: int) -> Optional[Tuple[tuple, ...]]:
        """One literal character — both cases when the pattern ignores case
        (None when its case-folded form has more than two characters)."""
        char = chr(code)
        if self.ignorecase and char.lower() != char.upper():
            low, up = char.lower(), char.upper()
            if len(low) != 1 or len(up) != 1:
                return None
            return _normalize([("r", ord(low), ord(low)), ("r", ord(up), ord(up))])
        return (("r", code, code),)

    def _range_atoms(self, low: int, high: int) -> Optional[List[tuple]]:
        """One class range — with the other case added when the pattern
        ignores case and the range lies inside a-z or A-Z (None when the
        range mixes cased letters with anything else)."""
        if not self.ignorecase or high < 65 or low > 122 or (low > 90 and high < 97):
            return [("r", low, high)]              # no cased ASCII letter inside
        if 97 <= low and high <= 122:
            return [("r", low, high), ("r", low - 32, high - 32)]
        if 65 <= low and high <= 90:
            return [("r", low, high), ("r", low + 32, high + 32)]
        return None

    def _leaf_set(self, op: Any, av: Any) -> Any:
        """The characters one literal, class or dot can match (None when
        that cannot be told)."""
        ops = _SRE_OP
        if op is ops["LITERAL"]:
            return self._literal_atoms(av)
        if op is ops["NOT_LITERAL"]:
            own = self._literal_atoms(av)
            if own is None:
                return None
            return _normalize([("r", lo, hi) for lo, hi in
                               _complement(_ranges_only(own) or ())])
        if op is ops["ANY"]:
            return None if self.dotall else _normalize(
                [("r", 0, 9), ("r", 11, _MAX_CODE_POINT)])
        if op is not ops["IN"]:
            return None
        negated = bool(av) and av[0][0] is ops["NEGATE"]
        atoms: List[tuple] = []
        for item_op, item_av in av[1:] if negated else av:
            if item_op is ops["LITERAL"]:
                item = self._literal_atoms(item_av)
                if item is None:
                    return None
                atoms.extend(item)
            elif item_op is ops["RANGE"]:
                item = self._range_atoms(item_av[0], item_av[1])
                if item is None:
                    return None            # a mixed range: its other case is not worth guessing
                atoms.extend(item)
            elif item_op is ops["CATEGORY"]:
                if item_av == ops["CATEGORY_SPACE"]:
                    atoms.append(_SPACE)
                elif item_av == ops["CATEGORY_NOT_SPACE"]:
                    atoms.extend(("r", lo, hi) for lo, hi in
                                 _complement(_space_ranges()))
                elif item_av == ops["CATEGORY_DIGIT"]:
                    atoms.append(_DIGIT)
                elif item_av == ops["CATEGORY_WORD"]:
                    atoms.append(_WORD)
                else:
                    return None            # another class, or one under a locale flag
            else:
                return None
        merged = _normalize(atoms)
        if not negated:
            return merged
        expanded: List[tuple] = []
        for atom in merged:                 # only \s has an exact complement
            if atom == _SPACE:
                expanded.extend(("r", lo, hi) for lo, hi in _space_ranges())
            else:
                expanded.append(atom)
        ranges = _ranges_only(_normalize(expanded))
        return None if ranges is None else _normalize(
            [("r", lo, hi) for lo, hi in _complement(ranges)])

    def sequence(self, items: List[tuple], state: _State) -> _Seq:
        """Analyze one sequence — the whole pattern, a group body or one
        alternative — carrying *state* along its path."""
        seq = _Seq()
        ops = _SRE_OP
        flat = list(self._flat(items))
        last_index = len(flat) - 1
        for index, (op, av) in enumerate(flat):
            here_at_end = state.at_end and index == last_index
            self.nodes += 1
            if self.nodes > _PATTERN_MAX_NODES:
                raise _BudgetError("pattern has more than {} nodes".format(
                    _PATTERN_MAX_NODES))
            if op in _LEAF_OPS:
                char_set = self._leaf_set(op, av)
                part = _Part(char_set, char_set, nullable=False)
            elif op is ops["AT"]:
                if av in _ANCHORING_AT:
                    state.anchored = True
                continue
            elif op is ops["BRANCH"]:
                part = self._branch(av[1], state, seq, here_at_end)
            elif op is ops["ASSERT"] or op is ops["ASSERT_NOT"]:
                # a lookaround runs wherever the outer match stands: its own
                # content is judged like a pattern start, and the rest of the
                # pattern still follows it
                inner = self.sequence(av[1], _State())
                self._absorb(seq, inner)
                part = _Part(weight=max(1, inner.worst),
                             unbounded_inside=inner.unbounded_inside, look=True)
            elif op is ops["GROUPREF"] or op is ops["GROUPREF_EXISTS"]:
                raise _BudgetError("backreferences and conditionals are not allowed")
            elif op in _REPEAT_OPS:
                part = self._repeat(av, state, seq, here_at_end)
                if part.cap == _UNBOUNDED or (part.cap is not None and part.cap > 1):
                    seq.repeats.append(part.cap)
            else:
                raise _BudgetError("uses a regex construct the budget cannot analyze")
            if not part.folded:
                state.last_here = here_at_end
                self._fold(state, part)
            if not seq.first_done:
                seq.first = _merge(seq.first, part.first)
                seq.first_done = not part.nullable
            seq.last = part.last if not part.nullable else _merge(part.last, seq.last)
            seq.nullable = seq.nullable and part.nullable
            seq.worst = max(seq.worst, state.choices)
            seq.variable = seq.variable or part.cap is not None \
                or part.unbounded_inside
            seq.unbounded_inside = seq.unbounded_inside \
                or part.cap == _UNBOUNDED or part.unbounded_inside
        return seq

    @staticmethod
    def _absorb(seq: _Seq, inner: _Seq) -> None:
        """Fold what a nested sequence holds into its parent's inventory."""
        seq.repeats += inner.repeats
        seq.branches += inner.branches
        seq.variable = seq.variable or inner.variable
        seq.unbounded_inside = seq.unbounded_inside or inner.unbounded_inside
        seq.worst = max(seq.worst, inner.worst)

    def _fold(self, state: _State, part: _Part) -> None:
        """Carry the chain state over one element; raises when a chain, or
        the way the pattern starts, leaves the budget."""
        if part.look:
            # re-run for every combination that reaches it
            state.unbounded += 1 if part.unbounded_inside else 0
            state.choices *= part.weight
        else:
            unbounded = part.cap == _UNBOUNDED or part.unbounded_inside
            variable = part.cap is not None or part.unbounded_inside
            nothing_follows = state.at_end and state.last_here
            if unbounded and not state.defer_leading and not nothing_follows \
                    and not state.anchored and (
                        state.mandatory is _EMPTY
                        or _intersects(state.mandatory, part.first)):
                raise _BudgetError(
                    "an unbounded repeat that can start at (almost) any "
                    "position is quadratic on long lines (as in \\w+x): "
                    "anchor the pattern with ^ or \\b, or put a character "
                    "it cannot match in front of it")
            if not part.nullable and not _intersects(part.first, state.tail):
                state.unbounded, state.choices = 0, 1     # a new chain starts
            state.unbounded += 1 if unbounded else 0
            bounded = part.cap is not None and part.cap != _UNBOUNDED
            state.choices *= part.weight * (part.cap + 1 if bounded else 1)
            state.tail = part.last if not part.nullable else _merge(part.last, state.tail)
            if not part.nullable:
                state.mandatory = part.last
        if state.unbounded > 1:
            raise _BudgetError("two unbounded repeats can consume the same "
                               "characters (as in a*a* or \\w+\\s*\\w+): "
                               "quadratic on long lines")
        if state.choices > _CHOICE_BUDGET:
            raise _BudgetError("variable repeats in a row make up to {} choices "
                               "per position (budget {})".format(
                                   state.choices, _CHOICE_BUDGET))

    def _branch(self, branches: List[Any], state: _State, seq: _Seq,
                at_end: bool) -> _Part:
        """Analyze every alternative on its own copy of the path, then
        merge: the worst alternative sets the chain, together they set the
        character sets."""
        incoming_mandatory = state.mandatory
        first: Any = _EMPTY
        last: Any = _EMPTY
        tail: Any = _EMPTY
        mandatory: Any = _EMPTY
        nullable = False
        anchored = True
        choices = 0
        unbounded = 0
        prefixes = []
        for branch in branches:
            path = state.copy()
            path.at_end = at_end
            inner = self.sequence(branch, path)
            self._absorb(seq, inner)
            first = _merge(first, inner.first)
            last = _merge(last, inner.last)
            nullable = nullable or inner.nullable
            anchored = anchored and path.anchored
            choices = max(choices, path.choices)
            unbounded = max(unbounded, path.unbounded)
            tail = _merge(tail, path.tail)
            prefixes.append(_literal_prefix(branch))
            if not inner.nullable:
                mandatory = _merge(mandatory, path.mandatory)
        seq.branches.append(prefixes)
        state.unbounded, state.choices, state.anchored = unbounded, choices, anchored
        state.tail = tail
        state.mandatory = _merge(mandatory, incoming_mandatory) if nullable else mandatory
        return _Part(first, last, nullable, folded=True)

    def _repeat(self, av: Tuple[int, Any, Any], state: _State, seq: _Seq,
                at_end: bool) -> _Part:
        """Analyze one repeat: its body on a copy of the path, then the
        nesting rules, then the repeat as one element of the parent chain."""
        low, high, body = av
        if high == _sre_constants.MAXREPEAT:
            high = None
        if high is not None and high > _REPEAT_MAX_COUNT:
            raise _BudgetError("repeats more than {} times".format(_REPEAT_MAX_COUNT))
        if high == 0:
            return _Part()                          # matches empty: nothing to fold
        body_state = state.copy()
        body_state.at_end = at_end and high == 1    # a later iteration can fail
        if high is None or high > 1:
            body_state.defer_leading = True         # the nesting rules speak first
        inner = self.sequence(body, body_state)
        self._absorb(seq, inner)
        if high is None or high > 1:                # the body can iterate
            if inner.nullable:
                raise _BudgetError("repeats a subexpression that can match the "
                                   "empty string")
            for prefixes in inner.branches:
                pair = _ambiguous_pair(prefixes)
                if pair:
                    raise _BudgetError("alternatives under a repetition can start "
                                       "alike ({}), as in (a|ab)+".format(pair))
            if _intersects(inner.first, inner.last):
                # a character can end one iteration and start the next, so
                # every repeat of the body multiplies over the iterations
                # (a delimited body, as in (?:\.a+)*, has forced boundaries)
                if inner.unbounded_inside:
                    raise _BudgetError("nested unbounded repetition (star height "
                                       "> 1, as in (a+)+): the repeated group can "
                                       "start and end with the same characters")
                if inner.variable:
                    raise _BudgetError("the repeated group can start and end with the "
                                       "same characters, so its iterations can be "
                                       "re-split (as in (?:a\\w{1,3})+)")
        if low == high:
            cap: Optional[int] = None               # a fixed count is not variable
        elif high is None or high > _WIDE_REPEAT:
            cap = _UNBOUNDED
        else:
            cap = high
        return _Part(inner.first, inner.last, low == 0 or inner.nullable, cap,
                     max(1, inner.worst), inner.unbounded_inside)


def _budget_check(pattern: str, flags: int) -> None:
    """Raise _BudgetError when *pattern* lies outside the complexity budget."""
    if len(pattern) > _PATTERN_MAX_LEN:
        raise _BudgetError("pattern is longer than {} characters".format(
            _PATTERN_MAX_LEN))
    if _paren_depth(pattern) > _PATTERN_MAX_DEPTH:
        raise _BudgetError("groups nest deeper than {} levels".format(
            _PATTERN_MAX_DEPTH))
    try:
        parsed = _sre_parser.parse(pattern, flags)
    except re.error as exc:
        raise _BudgetError("not a valid regex: {}".format(exc))
    except (RecursionError, MemoryError):
        raise _BudgetError("regex is too deeply nested to analyze")
    ignorecase = bool(flags & re.IGNORECASE) or "(?i" in pattern.lower()
    dotall = bool(flags & re.DOTALL) or "(?s" in pattern.lower()
    _Analyzer(ignorecase, dotall).sequence(parsed, _State(at_end=True))


def _parse_flags(value: Any) -> int:
    """``"imsx"`` subset -> re flags; anything else is a ValueError."""
    if value is None or value == "":
        return 0
    if not isinstance(value, str) or not value or len(set(value)) != len(value) \
            or any(ch not in "imsx" for ch in value):
        raise ValueError('flags must be a subset of "imsx", e.g. "i"')
    bits = 0
    for letter, name in _FLAG_BITS:
        if letter in value:
            bits |= getattr(re, name)
    return bits


def _clean_hint(value: Any) -> str:
    """Validate a rule hint; control and invisible characters are removed so
    a rules file cannot steer the terminal through the rules/explain output."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("hint must be a non-empty string")
    hint = _CONTROL_CHARS_RE.sub("", value).strip()
    if not hint:
        raise ValueError("hint is empty once control characters are removed")
    return hint[:_HINT_MAX_LEN]


def _load_rules_file(path: str) -> List[Rule]:
    """Parse and validate one rules file; raises ValueError (or OSError) for
    the first problem found — the caller then rejects the file as a whole."""
    with open(path, "rb") as fh:
        data = json.loads(fh.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    items = data.get("rules")
    if not isinstance(items, list):
        raise ValueError('"rules" must be a list')
    if len(items) > _RULES_MAX_PER_FILE:
        raise ValueError("more than {} rules".format(_RULES_MAX_PER_FILE))
    builtin_ids = {rule[0] for rule in _RULES}
    out: List[Rule] = []
    seen: set = set()
    for index, item in enumerate(items, 1):
        where = "rule {}".format(index)
        if not isinstance(item, dict):
            raise ValueError("{}: not a JSON object".format(where))
        unknown = sorted(set(item) - _RULE_KEYS)
        if unknown:
            raise ValueError("{}: unknown key(s): {}".format(where, ", ".join(unknown)))
        rule_id = item.get("id")
        if not isinstance(rule_id, str) or len(rule_id) > 40 \
                or not _RULE_ID_RE.match(rule_id):
            raise ValueError("{}: id must be lowercase words joined by single "
                             "hyphens, at most 40 characters".format(where))
        where = "rule '{}'".format(rule_id)
        if rule_id in builtin_ids:
            raise ValueError("{}: a built-in rule id; custom rules can only "
                             "add, never replace or relax".format(where))
        if rule_id in seen:
            raise ValueError("{}: duplicate id in this file".format(where))
        seen.add(rule_id)
        if item.get("severity") not in SEVERITIES:
            raise ValueError("{}: severity must be one of {}".format(
                where, ", ".join(SEVERITIES)))
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("{}: pattern must be a non-empty string".format(where))
        hint = _clean_hint(item.get("hint"))
        flags = _parse_flags(item.get("flags"))
        try:
            _budget_check(pattern, flags)
            compiled = re.compile(pattern, flags)
        except _BudgetError as exc:
            raise ValueError("{}: {}".format(where, exc))
        except (re.error, RecursionError, MemoryError, OverflowError) as exc:
            raise ValueError("{}: regex does not compile: {}".format(where, exc))
        if compiled.search("") is not None:
            raise ValueError("{}: the pattern matches the empty string — it "
                             "would flag every line".format(where))
        out.append((rule_id, item["severity"], compiled, hint))
    return out


@dataclass
class Ruleset:
    """The rules an audit runs with: the built-in ones first, then the custom
    ones in load order (home file, then each --rules file). ``sources`` maps
    a custom rule id to the file it came from; ``warnings`` holds one line
    per rejected file."""

    rules: List[Rule]
    sources: Dict[str, str]
    warnings: List[str]

    @property
    def custom_ids(self) -> List[str]:
        """Ids of the custom rules, in order."""
        return list(self.sources)


def load_rules(files: Sequence[str] = (), home: Optional[str] = None) -> Ruleset:
    """Built-in rules plus the custom ones from *files* (in order) and the
    auto-discovered ``~/.ctxtrim-rules.json`` (in *home*, default: the
    current user's home directory).

    Rules file format (only ``flags`` is optional)::

        {"rules": [
            {"id": "internal-endpoint", "severity": "high",
             "pattern": "https?://[a-z0-9.-]*\\\\.internal\\\\b",
             "hint": "Points at an internal host", "flags": "i"}]}

    Guarantees:

    * Additive only — a custom id may not be a built-in id. A later file
      replaces an earlier *custom* rule with the same id (``--rules`` beats
      the home file), never a built-in one.
    * A file is validated as a whole. Any problem — not UTF-8 or JSON, an
      unknown key, a bad id, an invalid regex, a regex outside the
      complexity budget, a pattern that matches the empty string — rejects
      the entire file with a warning and the audit runs without it. Nothing
      is fatal and nothing is loaded partially.
    * Only the home directory is searched automatically, never the current
      directory: a repository whose content you audit must not get to pick
      the regexes that run on it. Project rules are an explicit opt-in
      (``--rules ./.ctxtrim-rules.json``).
    """
    if home is None:
        home = os.path.expanduser("~")
    discovered = os.path.join(home, RULES_FILENAME)
    paths = [discovered] if os.path.isfile(discovered) else []
    paths.extend(os.path.expanduser(given) for given in files)
    custom: List[Rule] = []
    sources: Dict[str, str] = {}
    warnings: List[str] = []
    for path in paths:
        message = ""
        try:
            loaded = _load_rules_file(path)
        except FileNotFoundError:
            loaded, message = None, "no such file"
        except (OSError, ValueError, RecursionError) as exc:
            loaded, message = None, str(exc) or exc.__class__.__name__
        if loaded is None:
            warnings.append("ignoring rules file {}: {}".format(path, message))
            continue
        ids = {rule[0] for rule in loaded}
        if len(set(sources) - ids | ids) > _RULES_MAX_TOTAL:
            warnings.append("ignoring rules file {}: more than {} custom rules "
                            "in total".format(path, _RULES_MAX_TOTAL))
            continue
        for rule in loaded:
            custom = [kept for kept in custom if kept[0] != rule[0]]
            custom.append(rule)
            sources.pop(rule[0], None)
            sources[rule[0]] = path
    return Ruleset(rules=_RULES + custom, sources=sources, warnings=warnings)


# ---------------------------------------------------------------- redaction

# capture-shaped credential patterns: group 1 = key name, group 2 = the
# separator, group 3 = the value to replace. The key-name alternatives mirror
# the credential-literal rule (plain names, composite names ending in a
# secret word, and *_KEY / *_TOKEN names with a secret-ish word inside).
_REDACT_RULES: List[Tuple[Pattern[str], bool]] = [
    (re.compile(r"(?i)\b("
                r"api[_-]?key|secret|token|passwd|password"
                r"|[a-z0-9]+(?:[_-][a-z0-9]+)*[_-](?:secret|passwd|password|credential)s?"
                r"|(?=[a-z0-9_]*(?:secret|passwd|password|credential|api[_-]?key|access|auth|"
                r"session|refresh|private|signing|login)[a-z0-9_]*[_-])"
                r"[a-z0-9]+(?:[_-][a-z0-9]+)*[_-](?:key|token)"
                r")\b(\s*[:=]\s*)"
                r"(\"[^\"]{8,}\"|'[^']{8,}'|[A-Za-z0-9_\-+/]{16,})"), True),
    # well-known token shapes
    (re.compile(r"\b(sk-[A-Za-z0-9]{16,}|sk-ant-[A-Za-z0-9_-]{20,}|"
                r"sk-proj-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|"
                r"ghp_[A-Za-z0-9]{20,}|"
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
