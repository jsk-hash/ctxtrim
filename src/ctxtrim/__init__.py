"""ctxtrim — zero-dependency, deterministic context middleware for coding agents.

shrink tool outputs before they hit the context, audit them for prompt
injection, and prove it with a tamper-evident log.
"""
from __future__ import annotations

from .audit import Finding, audit, risk_score
from .budget import allocate, allocate_pairs
from .journal import Journal, verify
from .strategies import CompressResult, Step, compress

__version__ = "0.1.0"

__all__ = [
    "allocate",
    "allocate_pairs",
    "audit",
    "compress",
    "verify",
    "CompressResult",
    "Finding",
    "Journal",
    "Step",
    "__version__",
    "risk_score",
]
