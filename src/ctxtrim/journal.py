"""ctxtrim.journal — append-only, tamper-evident audit log.

Each record is a JSON line whose `hash` covers the record plus the previous
record's hash (blockchain-style chain). Anyone can later re-verify that no
record was silently edited or removed, with stdlib only.

Honest limit — the tail: the chain proves every *present* record links back
to the genesis, so an edit or an insertion anywhere is caught; deleting the
last records, though, leaves a shorter and perfectly valid chain. Pin the
head somewhere else and check it with ``verify --expect-head SEQ/HASH``:
every verification reports the chain ``head`` (``{"seq", "hash"}`` of the
last record; the genesis, seq 0, for an empty journal).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional

GENESIS = "0" * 64


def _canon(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _entry_hash(entry: Dict[str, Any], prev_hash: str) -> str:
    payload = dict(entry)
    payload["prev_hash"] = prev_hash
    return hashlib.sha256(_canon(payload).encode("utf-8")).hexdigest()


def _broken(records: int, reason: str, broken_at: Any = None) -> Dict[str, Any]:
    """A failed verification. ``head`` is None: nothing can be pinned on a
    chain that is not intact."""
    return {"ok": False, "records": records, "broken_at": broken_at,
            "reason": reason, "head": None}


class Journal:
    """Append-only JSONL journal with a SHA-256 hash chain."""

    def __init__(self, path: str) -> None:
        """Open (not create) a journal at *path*; the chain position is
        recomputed lazily from the existing file on the first append."""
        self.path = path
        self._prev: Optional[str] = None
        self._seq = 0
        self._open_tail = False  # file ends without a newline (torn write)

    def _load_tail(self) -> None:
        """Recompute chain position from the file (idempotent appends)."""
        self._prev = GENESIS
        self._seq = 0
        self._open_tail = False
        last = ""
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    last = line
                    line = line.strip()
                    if not line:
                        continue
                    rec = json.loads(line)
                    if not isinstance(rec, dict):
                        raise ValueError(
                            "{}: a journal record is not a JSON object; "
                            "refusing to append".format(self.path))
                    self._seq = int(rec.get("seq", self._seq + 1))
                    self._prev = str(rec.get("hash", self._prev))
        except FileNotFoundError:
            return
        self._open_tail = bool(last) and not last.endswith("\n")

    def append(self, kind: str, params: Optional[Dict[str, Any]] = None,
               input_sha256: str = "", output_sha256: str = "",
               extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Append one hash-chained journal entry and return it.

        The returned record's ``seq`` and ``hash`` are the new chain head —
        the value to pin with ``verify --expect-head``."""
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
            if self._open_tail:
                # A crash can leave the last record complete but without its
                # newline. Appending straight after it would glue two records
                # onto one line and break the chain for good, so close the
                # line first (no record byte changes) and say so.
                fh.write("\n")
                print("ctxtrim warning: {} did not end with a newline (torn "
                      "write?); closed the last record's line before "
                      "appending".format(self.path), file=sys.stderr)
                self._open_tail = False
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True,
                                separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())  # survive a crash: the record is on disk
        self._seq += 1
        self._prev = rec["hash"]
        return rec


def _verify_records(records: Iterable[Any]) -> Dict[str, Any]:
    """Hash-chain check over the journal's lines (str, or raw bytes as read
    from the file — decoded strictly, so a torn multi-byte character is
    reported as a broken chain instead of a traceback).

    Returns {"ok": bool, "records": int, "broken_at": seq or None,
             "reason": str, "head": {"seq", "hash"} or None}.
    """
    prev = GENESIS
    count = 0
    head: Optional[Dict[str, Any]] = {"seq": 0, "hash": GENESIS}
    for line in records:
        if isinstance(line, bytes):
            try:
                line = line.decode("utf-8")
            except UnicodeDecodeError:
                return _broken(count + 1,
                               "not valid UTF-8 (torn write or a foreign encoding)")
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return _broken(count + 1, "not valid JSON")
        if not isinstance(rec, dict):
            return _broken(count + 1, "record is not a JSON object")
        count += 1
        claimed = rec.pop("hash", None)
        expected = _entry_hash(rec, prev)
        if claimed != expected:
            return _broken(count, "hash mismatch (record edited)", rec.get("seq"))
        if rec.get("prev_hash") != prev:
            return _broken(count, "prev_hash mismatch (record inserted/removed)",
                           rec.get("seq"))
        prev = claimed
        head = {"seq": rec.get("seq"), "hash": claimed}
    return {"ok": True, "records": count, "broken_at": None, "reason": "",
            "head": head}


def verify(path: str) -> Dict[str, Any]:
    """Walk the journal and check the hash chain end-to-end.

    Returns {"ok": bool, "records": int, "broken_at": seq or None,
             "reason": str, "head": {"seq", "hash"} — the pinned point for
             ``verify --expect-head`` (None when the chain is broken)}.
    """
    with open(path, "rb") as fh:
        return _verify_records(fh.readlines())


def verify_text(content: str) -> Dict[str, Any]:
    """Same check as verify() but over journal JSONL content held in memory
    (used by the MCP ctxtrim_verify tool)."""
    return _verify_records(content.splitlines())


def stats(path: str) -> Dict[str, Any]:
    """Summarize a journal without checking it: record count, per-kind
    histogram, first/last timestamps, seq range. Raises ValueError when a
    line is not JSON or a record is not a JSON object."""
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
            if not isinstance(rec, dict):
                raise ValueError("record {} is not a JSON object".format(count + 1))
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
