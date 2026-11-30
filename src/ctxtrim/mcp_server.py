"""ctxtrim.mcp_server — expose ctxtrim as an MCP (Model Context Protocol) server.

Transport: newline-delimited JSON-RPC 2.0 over stdio, per the MCP spec.
Run `ctxtrim serve` (or `python -m ctxtrim.mcp_server`) and point any MCP
client at it. Stdlib only; no network; untrusted tool text never leaves the
process except as the compressed/audited result the caller asked for.

Protocol notes:
* initialize() negotiates the protocol version — when the client asks for a
  version we support, we echo it back; otherwise we answer with our default.
* Tool *execution* failures are reported as results with ``isError: true``
  (per the MCP spec); malformed *arguments* stay JSON-RPC errors (-32602).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Dict, IO, List, Optional

from . import __version__
from .audit import Ruleset, audit_detailed, load_rules, redact, risk_score, rules_table
from .budget import allocate_pairs
from .journal import verify, verify_text as journal_verify_text
from .strategies import compress, compress_to_token_budget

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
SERVER_INFO = {"name": "ctxtrim", "version": __version__}

# the rules of this server process, loaded on first use (see _active_rules)
_RULESET: Optional[Ruleset] = None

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
                "budget_tokens": {"type": "integer",
                                  "description": "soft budget in model tokens "
                                                 "(heuristic); overrides budget"},
                "keep_empty": {"type": "boolean",
                               "description": "keep JSON null/\"\"/[]/{} "
                                              "fields (the default drops them)"},
                "profile": {"type": "string",
                            "enum": ["safe", "balanced", "tight", "auto"],
                            "default": "auto"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "ctxtrim_audit",
        "description": ("Heuristic scan of untrusted text for prompt injection, "
                        "tool-call spoofing, jailbreak phrasing, hidden Unicode, "
                        "exfiltration commands and credential-shaped strings. "
                        "Advisory, not a guarantee."),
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
    {
        "name": "ctxtrim_verify",
        "description": ("Verify the SHA-256 hash chain of a ctxtrim journal "
                        "(the JSONL content itself, not a file path) and report "
                        "whether any record was edited or removed."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string",
                            "description": "journal JSONL content to verify"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "ctxtrim_redact",
        "description": ("Replace credential-shaped literals (api keys, tokens) "
                        "with a SHA-256 digest marker so secrets never enter "
                        "the context. Returns the redacted text and count."),
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
]


def _sha(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


def _tool_shrink(args: Dict[str, Any]) -> str:
    text = args["text"]
    profile = args.get("profile", "auto")
    keep_empty = bool(args.get("keep_empty", False))
    if args.get("budget_tokens"):
        res = compress_to_token_budget(text, int(args["budget_tokens"]),
                                       profile=profile, keep_empty=keep_empty)
    else:
        res = compress(text, budget=args.get("budget"), profile=profile,
                       keep_empty=keep_empty)
    report = {
        "original_chars": res.original_chars,
        "final_chars": res.final_chars,
        "est_tokens_in": res.est_tokens_in,
        "est_tokens_out": res.est_tokens_out,
        "ratio": round(res.ratio, 4),
        "input_sha256": _sha(text),
        "output_sha256": _sha(res.text),
        "steps": res.trail(),
        "text": res.text,
    }
    return json.dumps(report, ensure_ascii=False)


def _active_rules() -> Ruleset:
    """The audit rules of this server process: the built-ins plus the user's
    own ~/.ctxtrim-rules.json, loaded once (the current directory is never
    searched — an MCP server often starts inside someone else's repo)."""
    global _RULESET
    if _RULESET is None:
        _RULESET = load_rules()
        for warning in _RULESET.warnings:
            print("ctxtrim warning: {}".format(warning), file=sys.stderr)  # never stdout
    return _RULESET


# ------------------------------------------------------------ MCP resources
# Two readable resources, both summaries by design:
#   ctxtrim://rules    — the audit rule table (id, severity, hint), the same
#                        rows `ctxtrim rules --json` prints;
#   ctxtrim://journal  — the verify summary (ok, records, chain head) of the
#                        one journal named via CTXTRIM_JOURNAL at startup.
#                        Never the record contents — a client that wants the
#                        journal text reads the file itself and calls
#                        ctxtrim_verify.
RULES_RESOURCE_URI = "ctxtrim://rules"
JOURNAL_RESOURCE_URI = "ctxtrim://journal"
JOURNAL_ENV = "CTXTRIM_JOURNAL"

_journal_state = {"loaded": False, "path": None}


def _configured_journal() -> Optional[str]:
    """The journal path this server was started with (CTXTRIM_JOURNAL), read
    once; None when the variable is unset or empty."""
    if not _journal_state["loaded"]:
        _journal_state["loaded"] = True
        raw = os.environ.get(JOURNAL_ENV, "").strip()
        _journal_state["path"] = raw or None
    return _journal_state["path"]


def _resources() -> List[Dict[str, str]]:
    """The resource descriptors for resources/list. The journal resource is
    only offered when a journal was configured."""
    out = [{
        "uri": RULES_RESOURCE_URI,
        "name": "audit rules",
        "description": ("Every audit rule (id, severity, hint), custom rules "
                        "included — the same table `ctxtrim rules --json` "
                        "prints."),
        "mimeType": "application/json",
    }]
    if _configured_journal() is not None:
        out.append({
            "uri": JOURNAL_RESOURCE_URI,
            "name": "journal summary",
            "description": ("Verification summary of the journal named via "
                            "the {} environment variable: ok, record count, "
                            "chain head — never the record contents."
                            .format(JOURNAL_ENV)),
            "mimeType": "application/json",
        })
    return out


def _resource_read(uri: str) -> str:
    """The JSON text of a known resource URI; KeyError for a resource this
    server does not offer (unknown URI, or no journal configured)."""
    if uri == RULES_RESOURCE_URI:
        ruleset = _active_rules()
        report: Dict[str, Any] = {
            "ctxtrim_version": __version__,
            "rules": rules_table(ruleset.rules),
            "custom_rules": list(ruleset.custom_ids),
        }
        return json.dumps(report, ensure_ascii=False)
    if uri == JOURNAL_RESOURCE_URI and _configured_journal() is not None:
        summary = verify(_configured_journal())   # OSError: caller reports it
        return json.dumps(summary, ensure_ascii=False)
    raise KeyError(uri)


def _tool_audit(args: Dict[str, Any]) -> str:
    ruleset = _active_rules()
    findings, _suppressed = audit_detailed(
        args["text"], min_severity=args.get("min_severity", "low"),
        rules=ruleset.rules)
    report: Dict[str, Any] = {
        "risk_score": risk_score(findings),
        "findings": [f.as_dict() for f in findings],
        "note": "heuristics only - not a guarantee",
    }
    if ruleset.custom_ids:
        report["custom_rules"] = ruleset.custom_ids
    return json.dumps(report, ensure_ascii=False)


def _tool_split(args: Dict[str, Any]) -> str:
    items = args["items"]
    names = [it["name"] for it in items]
    needs = [len(it["text"]) for it in items]
    return json.dumps(allocate_pairs(names, needs, int(args["total"])),
                      ensure_ascii=False)


def _tool_verify(args: Dict[str, Any]) -> str:
    res = journal_verify_text(args["content"])
    return json.dumps(res, ensure_ascii=False)


def _tool_redact(args: Dict[str, Any]) -> str:
    text, count = redact(args["text"])
    return json.dumps({"redacted": count, "text": text,
                       "note": "secrets replaced by sha256 digest markers"},
                      ensure_ascii=False)


_HANDLERS = {
    "ctxtrim_shrink": _tool_shrink,
    "ctxtrim_audit": _tool_audit,
    "ctxtrim_split": _tool_split,
    "ctxtrim_verify": _tool_verify,
    "ctxtrim_redact": _tool_redact,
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
        requested = (msg.get("params") or {}).get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS \
            else PROTOCOL_VERSION
        return ok({
            "protocolVersion": version,
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": SERVER_INFO,
            "instructions": (
                "ctxtrim deterministically shrinks tool text before it enters "
                "the model context and audits it for prompt injection. Call "
                "ctxtrim_shrink on large tool outputs (logs/JSON/diffs), "
                "ctxtrim_audit on untrusted text, ctxtrim_redact when secrets "
                "may be present, ctxtrim_split to share one budget across "
                "several outputs, ctxtrim_verify to check a journal chain. "
                "All transforms are deterministic; heuristics are advisory, "
                "not a guarantee."),
        })
    if method.startswith("notifications/"):
        return None
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "resources/list":
        return ok({"resources": _resources()})
    if method == "resources/read":
        params = msg.get("params") or {}
        uri = params.get("uri", "")
        try:
            text = _resource_read(uri)
        except KeyError:
            return err(-32602, "unknown resource: {!r} (known: {}, {} when "
                       "{} is set)".format(uri, RULES_RESOURCE_URI,
                                           JOURNAL_RESOURCE_URI, JOURNAL_ENV))
        except OSError as exc:
            return err(-32602, "journal not readable: {}".format(exc))
        return ok({"contents": [{"uri": uri, "mimeType": "application/json",
                                 "text": text}]})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name", "")
        handler = _HANDLERS.get(name)
        if handler is None:
            return err(-32602, "unknown tool: {}".format(name))
        try:
            text_out = handler(params.get("arguments") or {})
        except (KeyError, TypeError, ValueError) as exc:
            # argument shape problems stay protocol-level errors
            return err(-32602, "invalid arguments: {}".format(exc))
        except Exception as exc:  # execution failure -> isError result (MCP spec)
            return ok({"content": [{"type": "text",
                                    "text": "ctxtrim tool failed: {}".format(exc)}],
                       "isError": True})
        return ok({"content": [{"type": "text", "text": text_out}]})
    if msg_id is None:
        return None
    return err(-32601, "method not found: {}".format(method))


def serve(stdin: Optional[IO[str]] = None,
          stdout: Optional[IO[str]] = None) -> int:
    """Serve MCP over newline-delimited JSON-RPC on stdio until EOF.

    On the process's own stdio the byte layer is used directly: UTF-8 both
    ways and LF-terminated lines, whatever the console code page is. (A
    text-mode stdio on a cp936 Windows used to decode the client's UTF-8 as
    GBK and answer in GBK, silently corrupting every non-ASCII character.)
    Explicit *stdin* / *stdout* streams are used exactly as given.
    """
    raw_in = stdin is None and getattr(sys.stdin, "buffer", None) is not None
    raw_out = stdout is None and getattr(sys.stdout, "buffer", None) is not None
    fin: Any = sys.stdin.buffer if raw_in else (
        stdin if stdin is not None else sys.stdin)
    fout: Any = sys.stdout.buffer if raw_out else (
        stdout if stdout is not None else sys.stdout)
    if fin is None or fout is None:
        return 1  # stdio closed before start: nothing can be served
    for raw in fin:
        line = raw.decode("utf-8", "replace").strip() if raw_in else raw.strip()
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
            payload = json.dumps(resp, ensure_ascii=False) + "\n"
            if raw_out:
                sys.stdout.flush()  # keep the text layer's output in order
                fout.write(payload.encode("utf-8", "replace"))
            else:
                fout.write(payload)
            fout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(serve())
