"""ctxtrim.budget — share one context budget across several tool outputs
fairly and deterministically.

Policy: satisfy every item's full need when possible; otherwise give every
item at least `floor` characters and spread the rest proportionally to need
(optionally scaled by per-item `weights`, so important outputs — error logs
over info logs — get a bigger share). Pure integer math, no RNG, stable
output order.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence

MIN_FLOOR = 200  # never hand an item fewer than this many chars


def _check_weights(weights: Optional[Sequence[int]], n: int) -> Optional[List[int]]:
    if weights is None:
        return None
    if len(weights) != n:
        raise ValueError("weights must have one entry per need")
    out = [int(w) for w in weights]
    if any(w <= 0 for w in out):
        raise ValueError("weights must be positive")
    return out


def allocate(needs: List[int], total: int,
             floor: int = MIN_FLOOR,
             weights: Optional[Sequence[int]] = None) -> List[int]:
    """Return per-item character budgets that sum to <= total.

    needs   : how many chars each item actually occupies (its "want")
    total   : overall budget for the whole batch
    floor   : minimum guaranteed per item (clamped into [0, total//n])
    weights : optional per-item importance multipliers (positive ints);
              the spreadable surplus is shared proportionally to
              weight*need instead of need. Default (None) = equal weights.
    """
    n = len(needs)
    if n == 0:
        return []
    if any(x < 0 for x in needs):
        raise ValueError("needs must be non-negative")
    if total < 0:
        raise ValueError("total must be non-negative")
    weights = _check_weights(weights, n)
    floor = max(0, min(floor, total // n if n else 0))

    needs = [int(x) for x in needs]
    sum_needs = sum(needs)
    if sum_needs <= total:
        return list(needs)  # everything fits: no trimming needed

    # everyone gets the floor first, rest spread proportionally to need
    base = [min(x, floor) for x in needs]
    remaining = total - sum(base)
    want = [max(0, x - b) for x, b in zip(needs, base)]
    prod = [w if weights is None else w * wi
            for w, wi in zip(want, (weights or [1] * n))]
    sum_prod = sum(prod)
    if sum_prod == 0 or remaining <= 0:
        return base
    out = list(base)
    given = 0
    for i, p in enumerate(prod):
        share = (p * remaining) // sum_prod   # integer, deterministic
        out[i] += share
        given += share
    # hand out the rounding remainder to the biggest (weighted) wants,
    # in stable order
    left = remaining - given
    if left > 0:
        order = sorted(range(n), key=lambda i: (-prod[i], i))
        for i in order:
            if left <= 0:
                break
            add = min(left, want[i] - (out[i] - base[i]))
            if add > 0:
                out[i] += add
                left -= add
    return out


def allocate_pairs(names: List[str], needs: List[int], total: int,
                   floor: int = MIN_FLOOR,
                   weights: Optional[Sequence[int]] = None) -> Dict[str, int]:
    """Same as allocate() but keyed by item name (names must be unique)."""
    if len(set(names)) != len(names):
        raise ValueError("names must be unique")
    return {name: b for name, b in
            zip(names, allocate(needs, total, floor, weights))}
