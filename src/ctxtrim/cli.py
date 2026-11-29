"""ctxtrim CLI — shrink / audit / verify from the terminal.

Exit codes:
  0  success
  2  audit found at least one finding at or above --min-severity
  3  usage / input error
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any, List, Optional

from . import __version__
from .audit import SEVERITIES, audit, risk_score
from .budget import allocate_pairs
from .journal import Journal, verify
from .strategies import compress


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _cmd_shrink(args: argparse.Namespace) -> int:
    if args.stdin:
        text = sys.stdin.read()
        label = "<stdin>"
    else:
        if not args.path:
            print("error: provide a PATH or --stdin", file=sys.stderr)
            return 3
        text = _read(args.path)
        label = args.path
    res = compress(text, budget=args.budget, profile=args.profile)
    input_sha = _sha256(text)
    output_sha = _sha256(res.text)
    if args.journal:
        Journal(args.journal).append(
            kind="shrink", params={"profile": args.profile, "budget": args.budget},
            input_sha256=input_sha, output_sha256=output_sha,
            extra={"path": label, "ratio": round(res.ratio, 4)})
    if args.json:
        print(json.dumps({
            "path": label,
            "original_chars": res.original_chars,
            "final_chars": res.final_chars,
            "ratio": round(res.ratio, 4),
            "input_sha256": input_sha,
            "output_sha256": output_sha,
            "steps": res.trail(),
            "text": res.text,
        }, ensure_ascii=False, indent=2))
        return 0
    print(res.text)
    print("---", file=sys.stderr)
    print("ctxtrim: {} | steps: {}".format(
        res.summary(), "; ".join(
            "{}: {}->{} ({})".format(s.strategy, s.before, s.after, s.note)
            for s in res.steps)), file=sys.stderr)
    if args.journal:
        print("journal: appended -> {}".format(args.journal), file=sys.stderr)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    if not args.stdin and not args.path:
        print("error: provide a PATH or --stdin", file=sys.stderr)
        return 3
    text = sys.stdin.read() if args.stdin else _read(args.path)
    findings = audit(text, min_severity=args.min_severity)
    score = risk_score(findings)
    if args.json:
        print(json.dumps({
            "path": args.path or "<stdin>",
            "risk_score": score,
            "findings": [f.as_dict() for f in findings],
        }, ensure_ascii=False, indent=2))
    else:
        print("ctxtrim audit: risk score {}/100".format(score))
        if not findings:
            print("no findings (heuristics only — not a guarantee)")
        for f in findings:
            print("  [{}] {} x{} lines={} — {}".format(
                f.severity.upper(), f.rule, f.count,
                ",".join(map(str, f.lines))[:60], f.hint))
    return 2 if any(f.severity == "high" for f in findings) else 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify(args.path)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        state = "OK" if res["ok"] else "TAMPERED"
        print("journal {}: {} record(s){}".format(
            state, res["records"],
            "" if res["ok"] else " — broken at seq {} ({})".format(
                res["broken_at"], res["reason"])))
    return 0 if res["ok"] else 2


def _cmd_split(args: argparse.Namespace) -> int:
    names = [s.strip() for s in args.names.split(",") if s.strip()]
    if not names:
        print("error: --names must be a comma-separated list", file=sys.stderr)
        return 3
    needs: List[int] = []
    for p in args.need:
        needs.append(len(_read(p)))
    out: Any = allocate_pairs(names, needs, args.total)
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for k, v in out.items():
            print("{}\t{}".format(k, v))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .mcp_server import serve
    return serve()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ctxtrim",
        description="Deterministic context middleware: shrink tool outputs, "
                    "audit them for prompt injection, prove it with a hash-chained log.")
    p.add_argument("--version", action="version",
                   version="ctxtrim {}".format(__version__))
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("shrink", help="compress a tool output / log / JSON")
    sp.add_argument("path", nargs="?", help="input file (omit and use --stdin)")
    sp.add_argument("--stdin", action="store_true", help="read from stdin")
    sp.add_argument("--budget", type=int, default=None,
                    help="soft character budget (lossy cut only if needed)")
    sp.add_argument("--profile", choices=["safe", "balanced", "tight"],
                    default="balanced")
    sp.add_argument("--json", action="store_true", help="machine-readable report")
    sp.add_argument("--journal", default=None,
                    help="append a tamper-evident record to this JSONL journal")
    sp.set_defaults(func=_cmd_shrink)

    ap = sub.add_parser("audit", help="heuristic prompt-injection / safety scan")
    ap.add_argument("path", nargs="?", help="input file (omit and use --stdin)")
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--min-severity", choices=list(SEVERITIES), default="low")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=_cmd_audit)

    vp = sub.add_parser("verify", help="verify a journal's hash chain")
    vp.add_argument("path")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=_cmd_verify)

    gp = sub.add_parser("split", help="share one budget across several files")
    gp.add_argument("--names", required=True, help="comma-separated item names")
    gp.add_argument("--need", action="append", required=True,
                    help="input file (its length = need); repeat per item")
    gp.add_argument("--total", type=int, required=True, help="total char budget")
    gp.add_argument("--json", action="store_true")
    gp.set_defaults(func=_cmd_split)

    mp = sub.add_parser("serve", help="run ctxtrim as an MCP server (stdio JSON-RPC)")
    mp.set_defaults(func=_cmd_serve)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
