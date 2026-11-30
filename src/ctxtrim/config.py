"""ctxtrim.config — optional defaults from the environment and a JSON file.

Lookup order (later wins): built-in defaults < environment
(CTXTRIM_PROFILE / CTXTRIM_BUDGET_TOKENS) < ~/.ctxtrim.json < ./.ctxtrim.json
< CLI flags. A broken config file warns on stderr and is ignored — a bad
config must never break a hook pipeline. Unknown keys are ignored so future
fields don't crash old CLIs; an invalid environment value warns and is
ignored the same way.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

CONFIG_FILENAME = ".ctxtrim.json"

KNOWN_KEYS = ("profile", "budget", "budget_tokens", "min_severity",
              "fail_on", "quiet")

PROFILE_NAMES = ("safe", "balanced", "tight", "auto")

_DEFAULTS: Dict[str, Any] = {
    "profile": None,       # None = CLI default kicks in (balanced)
    "budget": None,
    "budget_tokens": None,
    "min_severity": None,  # audit default low
    "fail_on": None,       # audit default high
    "quiet": False,
}


def _load_env(warnings: List[str]) -> Dict[str, Any]:
    """The environment's slice of the defaults: CTXTRIM_PROFILE (one of the
    known profiles) and CTXTRIM_BUDGET_TOKENS (a positive integer). An unset
    or empty variable means nothing; anything invalid warns and is ignored,
    exactly like a bad config file."""
    out: Dict[str, Any] = {}
    raw = os.environ.get("CTXTRIM_PROFILE")
    if raw is not None and raw.strip():
        profile = raw.strip().lower()
        if profile in PROFILE_NAMES:
            out["profile"] = profile
        else:
            warnings.append("ignoring CTXTRIM_PROFILE={!r}: must be one of "
                            "{}".format(raw, "/".join(PROFILE_NAMES)))
    raw = os.environ.get("CTXTRIM_BUDGET_TOKENS")
    if raw is not None and raw.strip():
        try:
            tokens = int(raw)
            if tokens <= 0:
                raise ValueError("must be positive")
        except ValueError:
            warnings.append("ignoring CTXTRIM_BUDGET_TOKENS={!r}: not a "
                            "positive integer".format(raw))
        else:
            out["budget_tokens"] = tokens
    return out


def _load_file(path: str, warnings: List[str]) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        warnings.append("ignoring bad config {}: {}".format(path, exc))
        return {}
    if not isinstance(data, dict):
        warnings.append("ignoring bad config {}: not a JSON object".format(path))
        return {}
    out = {}
    for key in KNOWN_KEYS:
        if key in data:
            out[key] = data[key]
    return out


def load_config(start_dir: str = None, home: str = None) -> Dict[str, Any]:
    """Merge the environment and config files; returns the effective
    defaults dict.

    Invalid values never raise: they warn (stderr) and fall back to defaults.
    """
    warnings: List[str] = []
    merged = dict(_DEFAULTS)
    merged.update(_load_env(warnings))
    base = home if home is not None else os.path.expanduser("~")
    for directory in (base, start_dir if start_dir is not None else os.getcwd()):
        path = os.path.join(directory, CONFIG_FILENAME)
        merged.update(_load_file(path, warnings))
    for w in warnings:
        print("ctxtrim warning: {}".format(w), file=sys.stderr)
    # light normalization: budgets must be positive ints if present
    for key in ("budget", "budget_tokens"):
        if merged.get(key) is not None:
            try:
                merged[key] = int(merged[key])
                if merged[key] <= 0:
                    raise ValueError("must be positive")
            except (TypeError, ValueError) as exc:
                print("ctxtrim warning: ignoring bad {} in config: {}".format(
                    key, exc), file=sys.stderr)
                merged[key] = None
    return merged
