"""ctxtrim.budget — share one context budget across several tool outputs
fairly and deterministically.

Policy: satisfy every item's full need when possible; otherwise give every
item at least `floor` characters and spread the rest proportionally to need.
Pure integer math, no RNG, stable output order.
"""
from __future__ import annotations

from typing import Dict, List

MIN_FLOOR = 200  # never hand an item fewer than this many chars


def allocate(needs: List[int], total: int,
             floor: int = MIN_FLOOR) -> List[int]:
    """Return per-item character budgets that sum to <= total.

    needs : how many chars each item actually occupies (its "want")
    total : overall budget for the whole batch
    floor : minimum guaranteed per item (clamped into [0, total//n])
    """
    n = len(needs)
    if n == 0:
        return []
    if any(x < 0 for x in needs):
        raise ValueError("needs must be non-negative")
    if total < 0:
        raise ValueError("total must be non-negative")
    floor = max(0, min(floor, total // n if n else 0))

    needs = [int(x) for x in needs]
    sum_needs = sum(needs)
    if sum_needs <= total:
        return list(needs)  # everything fits: no trimming needed

    # everyone gets the floor first, rest spread proportionally to need
    base = [min(x, floor) for x in needs]
    remaining = total - sum(base)
    want = [max(0, x - b) for x, b in zip(needs, base)]
    sum_want = sum(want)
    if sum_want == 0 or remaining <= 0:
        return base
    out = list(base)
    given = 0
    for i, w in enumerate(want):
        share = (w * remaining) // sum_want   # integer, deterministic
        out[i] += share
        given += share
    # hand out the rounding remainder to the largest wants, in stable order
    left = remaining - given
    if left > 0:
        order = sorted(range(n), key=lambda i: (-want[i], i))
        for i in order:
            if left <= 0:
                break
            add = min(left, want[i] - (out[i] - base[i]))
            if add > 0:
                out[i] += add
                left -= add
    return out


def allocate_pairs(names: List[str], needs: List[int], total: int,
                   floor: int = MIN_FLOOR) -> Dict[str, int]:
    """Same as allocate() but keyed by item name (names must be unique)."""
    if len(set(names)) != len(names):
        raise ValueError("names must be unique")
    return {name: b for name, b in zip(names, allocate(needs, total, floor))}
