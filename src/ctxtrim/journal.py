"""ctxtrim.journal — append-only, tamper-evident audit log.

Each record is a JSON line whose `hash` covers the record plus the previous
record's hash (blockchain-style chain). Anyone can later re-verify that no
record was silently edited or removed, with stdlib only.
"""
from __future__ import annotations

import hashlib
import json
import os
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
        """Open (not create) a journal at *path*; the chain position is
        recomputed lazily from the existing file on the first append."""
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
        """Append one hash-chained journal entry and return it."""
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
            fh.flush()
            os.fsync(fh.fileno())  # survive a crash: the record is on disk
        self._seq += 1
        self._prev = rec["hash"]
        return rec


def _verify_records(records: List[str]) -> Dict[str, Any]:
    """Hash-chain check over already-read JSONL lines.

    The result also carries ``head`` — {seq, hash} of the last record the
    chain could verify, or None when the journal is empty or broken before
    its first record — so callers can pin or print the chain head."""
    prev = GENESIS
    count = 0
    head: Optional[Dict[str, Any]] = None
    for line in records:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return {"ok": False, "records": count + 1, "broken_at": None,
                    "reason": "not valid JSON", "head": head}
        count += 1
        claimed = rec.pop("hash", None)
        expected = _entry_hash(rec, prev)
        if claimed != expected:
            return {"ok": False, "records": count, "broken_at": rec.get("seq"),
                    "reason": "hash mismatch (record edited)", "head": head}
        if rec.get("prev_hash") != prev:
            return {"ok": False, "records": count, "broken_at": rec.get("seq"),
                    "reason": "prev_hash mismatch (record inserted/removed)",
                    "head": head}
        prev = claimed
        head = {"seq": rec.get("seq", count), "hash": claimed}
    return {"ok": True, "records": count, "broken_at": None, "reason": "",
            "head": head}


def verify(path: str) -> Dict[str, Any]:
    """Walk the journal and check the hash chain end-to-end.

    Returns {"ok": bool, "records": int, "broken_at": seq or None,
             "reason": str or ""}.
    """
    with open(path, "r", encoding="utf-8") as fh:
        return _verify_records(fh.readlines())


def verify_text(content: str) -> Dict[str, Any]:
    """Same check as verify() but over journal JSONL content held in memory
    (used by the MCP ctxtrim_verify tool)."""
    return _verify_records(content.splitlines())


def stats(path: str) -> Dict[str, Any]:
    """Summarize a journal without checking it: record count, per-kind
    histogram, first/last timestamps, seq range."""
    kinds: Dict[str, int] = {}
    count = 0
    first_ts = ""
    last_ts = ""
    first_seq = 0
    last_seq = 0
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            count += 1
            kind = str(rec.get("kind", "?"))
            kinds[kind] = kinds.get(kind, 0) + 1
            ts = str(rec.get("ts", ""))
            if ts:
                if not first_ts:
                    first_ts = ts
                last_ts = ts
            seq = int(rec.get("seq", 0))
            if not first_seq:
                first_seq = seq
            last_seq = seq
    return {"records": count, "kinds": kinds, "first_ts": first_ts,
            "last_ts": last_ts, "first_seq": first_seq, "last_seq": last_seq}
