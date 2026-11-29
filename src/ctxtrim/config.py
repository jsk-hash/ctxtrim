"""ctxtrim.config — optional defaults from a JSON config file.

Lookup order (later wins): built-in defaults < ~/.ctxtrim.json < ./.ctxtrim.json
< CLI flags. A broken config file warns on stderr and is ignored — a bad
config must never break a hook pipeline. Unknown keys are ignored so future
fields don't crash old CLIs.
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict

CONFIG_FILENAME = ".ctxtrim.json"

KNOWN_KEYS = ("profile", "budget", "min_severity", "fail_on", "quiet")

_DEFAULTS: Dict[str, Any] = {
    "profile": None,       # None = CLI default kicks in (balanced)
    "budget": None,
    "min_severity": None,  # audit default low
    "fail_on": None,       # audit default high
    "quiet": False,
}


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
    """Merge config files; returns the effective defaults dict.

    Invalid values never raise: they warn (stderr) and fall back to defaults.
    """
    warnings: List[str] = []
    merged = dict(_DEFAULTS)
    base = home if home is not None else os.path.expanduser("~")
    for directory in (base, start_dir if start_dir is not None else os.getcwd()):
        path = os.path.join(directory, CONFIG_FILENAME)
        merged.update(_load_file(path, warnings))
    for w in warnings:
        print("ctxtrim warning: {}".format(w), file=sys.stderr)
    # light normalization: budget must be a positive int if present
    if merged.get("budget") is not None:
        try:
            merged["budget"] = int(merged["budget"])
            if merged["budget"] <= 0:
                raise ValueError("budget must be positive")
        except (TypeError, ValueError) as exc:
            print("ctxtrim warning: ignoring bad budget in config: {}".format(exc),
                  file=sys.stderr)
            merged["budget"] = None
    return merged
