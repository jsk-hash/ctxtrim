"""ctxtrim.mcp_server — expose ctxtrim as an MCP (Model Context Protocol) server.

Transport: newline-delimited JSON-RPC 2.0 over stdio, per the MCP spec.
Run `ctxtrim serve` (or `python -m ctxtrim.serve`) and point any MCP client
at it. Stdlib only; no network; untrusted tool text never leaves the process
except as the compressed/audited result the caller asked for.
"""
from __future__ import annotations

import hashlib
import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .audit import audit, risk_score
from .budget import allocate_pairs
from .strategies import compress

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "ctxtrim", "version": __version__}

TOOLS = [
    {
        "name": "ctxtrim_shrink",
        "description": ("Deterministically shrink a tool output / log / JSON "
                        "text before it enters the agent context. Same input "
                        "always yields the same output; per-strategy trail included."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "content to shrink"},
                "budget": {"type": "integer",
                           "description": "soft character budget (lossy cut only if needed)"},
                "profile": {"type": "string",
                            "enum": ["safe", "balanced", "tight"], "default": "balanced"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "ctxtrim_audit",
        "description": ("Heuristic scan of untrusted text for prompt injection, "
                        "hidden Unicode, exfiltration commands and credential-shaped "
                        "strings. Advisory, not a guarantee."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "min_severity": {"type": "string",
                                 "enum": ["low", "medium", "high"], "default": "low"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "ctxtrim_split",
        "description": "Share one character budget across several tool outputs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "text": {"type": "string"}},
                    "required": ["name", "text"]}},
                "total": {"type": "integer"},
            },
            "required": ["items", "total"],
        },
    },
]


def _sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


def _tool_shrink(args: Dict[str, Any]) -> str:
    text = args["text"]
    res = compress(text, budget=args.get("budget"), profile=args.get("profile", "balanced"))
    report = {
        "original_chars": res.original_chars,
        "final_chars": res.final_chars,
        "ratio": round(res.ratio, 4),
        "input_sha256": _sha(text),
        "output_sha256": _sha(res.text),
        "steps": res.trail(),
        "text": res.text,
    }
    return json.dumps(report, ensure_ascii=False)


def _tool_audit(args: Dict[str, Any]) -> str:
    findings = audit(args["text"], min_severity=args.get("min_severity", "low"))
    return json.dumps({
        "risk_score": risk_score(findings),
        "findings": [f.as_dict() for f in findings],
        "note": "heuristics only - not a guarantee",
    }, ensure_ascii=False)


def _tool_split(args: Dict[str, Any]) -> str:
    items = args["items"]
    names = [it["name"] for it in items]
    needs = [len(it["text"]) for it in items]
    return json.dumps(allocate_pairs(names, needs, int(args["total"])),
                      ensure_ascii=False)


_HANDLERS = {
    "ctxtrim_shrink": _tool_shrink,
    "ctxtrim_audit": _tool_audit,
    "ctxtrim_split": _tool_split,
}


def _dispatch(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Handle one JSON-RPC message; return a response dict or None (notification)."""
    method = msg.get("method", "")
    msg_id = msg.get("id")
    is_notification = "id" not in msg

    def ok(result: Any) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def err(code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": message}}

    if method == "initialize":
        return ok({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        })
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name", "")
        handler = _HANDLERS.get(name)
        if handler is None:
            return err(-32602, "unknown tool: {}".format(name))
        try:
            text_out = handler(params.get("arguments") or {})
        except (KeyError, TypeError, ValueError) as exc:
            return err(-32602, "invalid arguments: {}".format(exc))
        return ok({"content": [{"type": "text", "text": text_out}]})
    if msg_id is None:
        return None
    return err(-32601, "method not found: {}".format(method))


def serve(stdin=None, stdout=None) -> int:
    """Serve MCP over newline-delimited JSON-RPC on stdio until EOF."""
    fin = stdin if stdin is not None else sys.stdin
    fout = stdout if stdout is not None else sys.stdout
    for line in fin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "parse error"}}
        else:
            resp = _dispatch(msg)
        if resp is not None:
            fout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            fout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
