"""ctxtrim — zero-dependency, deterministic context middleware for coding agents.

shrink tool outputs before they hit the context (any vendor, any form
factor), audit them for prompt injection, prove it with a tamper-evident
log, and redact secrets.
"""
from __future__ import annotations

from .audit import Finding, audit, audit_detailed, redact, risk_label, risk_score
from .budget import allocate, allocate_pairs
from .journal import Journal, stats, verify, verify_text
from .strategies import (CompressResult, Step, compress, compress_stream,
                         compress_to_token_budget, estimate_tokens)

__version__ = "0.4.0"

__all__ = [
    "allocate",
    "allocate_pairs",
    "audit",
    "audit_detailed",
    "compress",
    "compress_stream",
    "compress_to_token_budget",
    "estimate_tokens",
    "redact",
    "risk_label",
    "risk_score",
    "stats",
    "verify",
    "verify_text",
    "CompressResult",
    "Finding",
    "Journal",
    "Step",
    "__version__",
]
