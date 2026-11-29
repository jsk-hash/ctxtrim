"""ctxtrim.journal — append-only, tamper-evident audit log.

Each record is a JSON line whose `hash` covers the record plus the previous
record's hash (blockchain-style chain). Anyone can later re-verify that no
record was silently edited or removed, with stdlib only.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional

GENESIS = "0" * 64


def _canon(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _entry_hash(entry: Dict[str, Any], prev_hash: str) -> str:
    payload = dict(entry)
    payload["prev_hash"] = prev_hash
    return hashlib.sha256(_canon(payload).encode("utf-8")).hexdigest()


class Journal:
    """Append-only JSONL journal with a SHA-256 hash chain."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._prev: Optional[str] = None
        self._seq = 0

    def _load_tail(self) -> None:
        """Recompute chain position from the file (idempotent appends)."""
        self._prev = GENESIS
        self._seq = 0
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    self._seq = int(rec.get("seq", self._seq + 1))
                    self._prev = str(rec.get("hash", self._prev))
        except FileNotFoundError:
            pass

    def append(self, kind: str, params: Optional[Dict[str, Any]] = None,
               input_sha256: str = "", output_sha256: str = "",
               extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._prev is None:
            self._load_tail()
        assert self._prev is not None
        entry: Dict[str, Any] = {
            "seq": self._seq + 1,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kind": kind,
            "input_sha256": input_sha256,
            "output_sha256": output_sha256,
        }
        if params:
            entry["params"] = params
        if extra:
            entry["extra"] = extra
        rec = dict(entry)
        rec["prev_hash"] = self._prev
        rec["hash"] = _entry_hash(entry, self._prev)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True,
                                separators=(",", ":")) + "\n")
        self._seq += 1
        self._prev = rec["hash"]
        return rec


def verify(path: str) -> Dict[str, Any]:
    """Walk the journal and check the hash chain end-to-end.

    Returns {"ok": bool, "records": int, "broken_at": seq or None,
             "reason": str or ""}.
    """
    prev = GENESIS
    count = 0
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            count += 1
            claimed = rec.pop("hash", None)
            expected = _entry_hash(rec, prev)
            if claimed != expected:
                return {"ok": False, "records": count, "broken_at": rec.get("seq"),
                        "reason": "hash mismatch (record edited)"}
            if rec.get("prev_hash") != prev:
                return {"ok": False, "records": count, "broken_at": rec.get("seq"),
                        "reason": "prev_hash mismatch (record inserted/removed)"}
            prev = claimed
    return {"ok": True, "records": count, "broken_at": None, "reason": ""}
