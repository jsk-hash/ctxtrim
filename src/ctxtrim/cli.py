"""ctxtrim CLI — shrink / audit / redact / verify / split / bench / serve.

Exit codes:
  0  success
  2  audit found at least one finding at or above --fail-on
  3  usage / input error
  4  shrink --max-risk gate tripped (output suppressed)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from typing import Any, List, Optional

from . import __version__
from .audit import SEVERITIES, audit, audit_detailed, risk_score, redact
from .budget import allocate_pairs
from .config import load_config
from .journal import Journal, stats as journal_stats, verify
from .strategies import compress, compress_stream

_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def _utf8_safe_output() -> None:
    """Windows consoles default to legacy codepages (cp936, cp1252…) and any
    non-ASCII finding (bidi chars, CJK hints) would raise UnicodeEncodeError.
    Piped output switches to UTF-8 (the lingua franca of pipes); TTY output
    keeps the console encoding but never crashes."""
    for stream in (sys.stdout, sys.stderr):
        try:
            enc = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
            if not stream.isatty() and enc not in ("utf8", "utf8mb4"):
                stream.reconfigure(encoding="utf-8", errors="replace")
            elif enc not in ("utf8", "utf8mb4"):
                stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass  # replaced/hybrid streams (e.g. in tests) stay untouched


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8", "replace")).hexdigest()


def _read(path: str) -> str:
    # newline="" keeps CRLF line endings intact (default translation to LF
    # would silently defeat the CRLF-aware pipeline)
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        return fh.read()


def _read_stdin() -> str:
    """Read stdin raw (bypassing universal-newline translation) so CRLF
    input survives, then decode."""
    data = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else b""
    return data.decode("utf-8", "replace")


def _read_input(args: argparse.Namespace, what: str = "input") -> Optional[str]:
    """Read from the given path, explicit --stdin, or (new) auto-detect a
    pipe: no path + non-TTY stdin reads stdin, ripgrep-style."""
    if getattr(args, "stdin", False):
        return _read_stdin()
    if args.path:
        return _read(args.path)
    try:
        tty = sys.stdin.isatty()
    except (AttributeError, ValueError):  # closed/replaced stdin
        tty = True
    if not tty:
        return _read_stdin()
    print("error: provide a PATH or --stdin (or pipe text on stdin)",
          file=sys.stderr)
    return None


def _print_preview(text: str, limit: int) -> None:
    lines = text.splitlines()
    for ln in lines[:limit]:
        print(ln)
    if len(lines) > limit:
        print("[ctxtrim preview: {} of {} lines — full text hashed below]".format(
            limit, len(lines)))


def _cmd_shrink(args: argparse.Namespace) -> int:
    text = _read_input(args)
    if text is None:
        return 3

    # optional safety gate: audit the input before anything enters a context
    if args.audit or args.max_risk is not None:
        findings = audit(text)
        score = risk_score(findings)
        if not args.quiet:
            print("ctxtrim audit: risk score {}/100 ({} finding(s))".format(
                score, len(findings)), file=sys.stderr)
        if args.max_risk is not None and score > args.max_risk:
            print("error: risk score {} exceeds --max-risk {}; output suppressed".format(
                score, args.max_risk), file=sys.stderr)
            return 4

    journal_path = args.journal
    res = compress(text, budget=args.budget, profile=args.profile)
    input_sha = _sha256(text)
    output_sha = _sha256(res.text)
    if journal_path:
        Journal(journal_path).append(
            kind="shrink", params={"profile": args.profile, "budget": args.budget},
            input_sha256=input_sha, output_sha256=output_sha,
            extra={"path": getattr(args, "path", None) or "<stdin>",
                   "ratio": round(res.ratio, 4)})
    if args.json:
        print(json.dumps({
            "path": getattr(args, "path", None) or "<stdin>",
            "original_chars": res.original_chars,
            "final_chars": res.final_chars,
            "ratio": round(res.ratio, 4),
            "input_sha256": input_sha,
            "output_sha256": output_sha,
            "steps": res.trail(),
            "text": res.text,
        }, ensure_ascii=False, indent=2))
        return 0
    if args.stats_only:
        print(res.summary())
    else:
        _emit_shrink_text(res, args)
    if not args.quiet:
        print("---", file=sys.stderr)
        print("ctxtrim: {} | steps: {}".format(
            res.summary(), "; ".join(
                "{}: {}->{} ({})".format(s.strategy, s.before, s.after, s.note)
                for s in res.steps)), file=sys.stderr)
        if journal_path:
            print("journal: appended -> {}".format(journal_path), file=sys.stderr)
    return 0


def _emit_shrink_text(res: Any, args: argparse.Namespace) -> None:
    if args.preview is not None:
        _print_preview(res.text, args.preview)
        print("output sha256: {}".format(_sha256(res.text)))
    else:
        print(res.text)


def _stream_shrink(args: argparse.Namespace) -> int:
    """Bounded-memory mode: line-local strategies only (documented limit)."""
    if args.path:
        def lines_iter():
            with open(args.path, "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    yield ln.rstrip("\n").rstrip("\r")
    else:
        def lines_iter():
            for ln in sys.stdin:
                yield ln.rstrip("\n").rstrip("\r")
    saved_total = 0
    orig_total = 0
    steps_total = 0
    quiet = args.quiet
    for chunk in compress_stream(lines_iter(), profile=args.profile):
        if args.json:
            print(json.dumps({
                "original_chars": chunk.original_chars,
                "final_chars": chunk.final_chars,
                "ratio": round(chunk.ratio, 4),
                "steps": chunk.trail(),
                "text": chunk.text,
            }, ensure_ascii=False))
        elif args.stats_only:
            print(chunk.summary())
        else:
            sys.stdout.write(chunk.text + "\n")
        orig_total += chunk.original_chars
        saved_total += chunk.original_chars - chunk.final_chars
        steps_total += len(chunk.steps)
    if not (quiet or args.json):
        print("---", file=sys.stderr)
        print("ctxtrim stream: {} -> {} chars ({:.1%} saved, {} step(s)); "
              "line-local strategies only".format(
                  orig_total, orig_total - saved_total,
                  saved_total / max(orig_total, 1), steps_total), file=sys.stderr)
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    text = _read_input(args)
    if text is None:
        return 3
    findings, suppressed = audit_detailed(text, min_severity=args.min_severity)
    score = risk_score(findings)
    if args.json:
        print(json.dumps({
            "path": args.path or "<stdin>",
            "risk_score": score,
            "findings": [f.as_dict() for f in findings],
            "suppressed_hits": suppressed,
        }, ensure_ascii=False, indent=2))
    else:
        print("ctxtrim audit: risk score {}/100".format(score))
        if not findings:
            print("no findings (heuristics only — not a guarantee)")
        for f in findings:
            print("  [{}] {} x{} lines={} — {}".format(
                f.severity.upper(), f.rule, f.count,
                ",".join(map(str, f.lines))[:60], f.hint))
        if suppressed and args.show_suppressed:
            print("suppressed by ctxtrim:ignore: {} hit(s)".format(suppressed))
        elif suppressed:
            print("suppressed by ctxtrim:ignore: {} hit(s) (use --show-suppressed "
                  "for detail)".format(suppressed))
    floor = _ORDER[args.fail_on]
    trip = any(_ORDER[f.severity] >= floor for f in findings)
    return 2 if trip else 0


def _cmd_redact(args: argparse.Namespace) -> int:
    text = _read_input(args)
    if text is None:
        return 3
    out, count = redact(text)
    if args.json:
        print(json.dumps({
            "path": args.path or "<stdin>",
            "redacted": count,
            "input_sha256": _sha256(text),
            "output_sha256": _sha256(out),
            "text": out,
        }, ensure_ascii=False, indent=2))
    else:
        print(out)
        if not args.quiet:
            print("---", file=sys.stderr)
            print("ctxtrim redact: {} credential-shaped literal(s) replaced by "
                  "sha256 markers".format(count), file=sys.stderr)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify(args.path)
    if args.json:
        out: Any = dict(res)
        if args.stats:
            try:
                out["stats"] = journal_stats(args.path)
            except (OSError, ValueError):
                pass
        print(json.dumps(out, indent=2))
    else:
        state = "OK" if res["ok"] else "TAMPERED"
        print("journal {}: {} record(s){}".format(
            state, res["records"],
            "" if res["ok"] else " — broken at seq {} ({})".format(
                res["broken_at"], res["reason"])))
        if args.stats and res["ok"]:
            st = journal_stats(args.path)
            kinds = ", ".join("{} x{}".format(k, v)
                              for k, v in sorted(st["kinds"].items()))
            print("kinds: {} | span: {} .. {} (seq {}-{})".format(
                kinds or "-", st["first_ts"] or "-", st["last_ts"] or "-",
                st["first_seq"], st["last_seq"]))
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


def _cmd_bench(args: argparse.Namespace) -> int:
    from .bench import format_report, main as bench_main
    return bench_main(args.bench_args)


def _cmd_serve(args: argparse.Namespace) -> int:
    from .mcp_server import serve
    return serve()


def _cmd_completions(args: argparse.Namespace) -> int:
    from .completions import SHELLS, generate
    if args.shell not in SHELLS:
        print("error: shell must be one of {}".format(", ".join(SHELLS)),
              file=sys.stderr)
        return 3
    print(generate(args.shell, prog="ctxtrim"))
    return 0


class _BenchAction(argparse.Action):
    """Pass-through for bench's own flags (built in ctxtrim.bench)."""

    def __call__(self, parser, namespace, values, option_string=None):
        bench_args = getattr(namespace, "bench_args", None) or []
        if option_string == "--profile":
            bench_args += ["--profile", values]
        elif option_string == "--budget":
            bench_args += ["--budget", values]
        elif option_string == "--check":
            bench_args += ["--check"]
        namespace.bench_args = bench_args


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ctxtrim",
        description="Deterministic context middleware: shrink tool outputs, "
                    "audit them for prompt injection, prove it with a hash-chained log.")
    p.add_argument("--version", action="version",
                   version="ctxtrim {}".format(__version__))
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("shrink", help="compress a tool output / log / JSON")
    sp.add_argument("path", nargs="?", help="input file (omit to use --stdin or a pipe)")
    sp.add_argument("--stdin", action="store_true", help="read from stdin")
    sp.add_argument("--budget", type=int, default=None,
                    help="soft character budget (lossy cut only if needed)")
    sp.add_argument("--profile", choices=["safe", "balanced", "tight", "auto"],
                    default=None,
                    help="strategy set; auto sniffs content (default: balanced)")
    sp.add_argument("--json", action="store_true", help="machine-readable report")
    sp.add_argument("--quiet", action="store_true", help="no stderr commentary")
    sp.add_argument("--stats-only", action="store_true",
                    help="print only the summary line, not the content")
    sp.add_argument("--preview", type=int, default=None, metavar="N",
                    help="print only the first N lines plus a digest")
    sp.add_argument("--audit", action="store_true",
                    help="audit the input first and report the risk score on stderr")
    sp.add_argument("--max-risk", type=int, default=None, metavar="N",
                    help="exit 4 and suppress output when the audit score exceeds N")
    sp.add_argument("--stream", action="store_true",
                    help="bounded-memory streaming mode (line-local strategies only)")
    sp.add_argument("--journal", default=None,
                    help="append a tamper-evident record to this JSONL journal")
    sp.set_defaults(func=_cmd_shrink)

    ap = sub.add_parser("audit", help="heuristic prompt-injection / safety scan")
    ap.add_argument("path", nargs="?", help="input file (omit to use --stdin or a pipe)")
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--min-severity", choices=list(SEVERITIES), default=None)
    ap.add_argument("--fail-on", choices=list(SEVERITIES), default=None,
                    help="exit 2 when any finding is at/above this severity "
                         "(default: high)")
    ap.add_argument("--show-suppressed", action="store_true",
                    help="detail ctxtrim:ignore-suppressed hits")
    ap.add_argument("--json", action="store_true")
    ap.set_defaults(func=_cmd_audit)

    rp = sub.add_parser("redact", help="replace credential-shaped literals "
                                       "with sha256 markers")
    rp.add_argument("path", nargs="?", help="input file (omit to use --stdin or a pipe)")
    rp.add_argument("--stdin", action="store_true")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("--quiet", action="store_true")
    rp.set_defaults(func=_cmd_redact)

    vp = sub.add_parser("verify", help="verify a journal's hash chain")
    vp.add_argument("path")
    vp.add_argument("--json", action="store_true")
    vp.add_argument("--stats", action="store_true",
                    help="also show kind histogram and time span")
    vp.set_defaults(func=_cmd_verify)

    gp = sub.add_parser("split", help="share one budget across several files")
    gp.add_argument("--names", required=True, help="comma-separated item names")
    gp.add_argument("--need", action="append", required=True,
                    help="input file (its length = need); repeat per item")
    gp.add_argument("--total", type=int, required=True, help="total char budget")
    gp.add_argument("--json", action="store_true")
    gp.set_defaults(func=_cmd_split)

    bp = sub.add_parser("bench", help="run built-in benchmark workloads")
    bp.add_argument("--profile", action=_BenchAction, default=None,
                    help=argparse.SUPPRESS)
    bp.add_argument("--budget", action=_BenchAction, type=int, default=None,
                    help=argparse.SUPPRESS)
    bp.add_argument("--check", action=_BenchAction, nargs=0, default=None,
                    help="exit 1 when a workload misses its compression floor")
    bp.set_defaults(func=_cmd_bench, bench_args=[])

    mp = sub.add_parser("serve", help="run ctxtrim as an MCP server (stdio JSON-RPC)")
    mp.set_defaults(func=_cmd_serve)

    cp = sub.add_parser("completions", help="print a shell completion script")
    cp.add_argument("shell", nargs="?", default=None,
                    help="one of: bash, zsh, fish")
    cp.set_defaults(func=_cmd_completions)
    return p


def _apply_config(args: argparse.Namespace) -> None:
    """Fill unset CLI options from .ctxtrim.json (CLI always wins), then fall
    back to the built-in defaults."""
    cfg = load_config()
    if args.cmd == "shrink":
        if args.profile is None and cfg.get("profile"):
            args.profile = cfg["profile"]
        if args.budget is None and cfg.get("budget"):
            args.budget = cfg["budget"]
        if args.profile is None:
            args.profile = "balanced"
        if args.profile not in ("safe", "balanced", "tight", "auto"):
            print("ctxtrim warning: ignoring unknown profile in config: {}".format(
                args.profile), file=sys.stderr)
            args.profile = "balanced"
    if args.cmd == "audit":
        if args.min_severity is None and cfg.get("min_severity"):
            args.min_severity = cfg["min_severity"]
        if args.min_severity not in SEVERITIES:
            args.min_severity = "low"
        if args.fail_on is None and cfg.get("fail_on"):
            args.fail_on = cfg["fail_on"]
        if args.fail_on not in SEVERITIES:
            args.fail_on = "high"
    if cfg.get("quiet"):
        args.quiet = True


def main(argv: Optional[List[str]] = None) -> int:
    _utf8_safe_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "shrink":
        # streaming mode has its own reader; validate flag combination early
        pass
    _apply_config(args)
    if args.cmd == "shrink" and getattr(args, "stream", False):
        if args.profile is None:
            args.profile = "balanced"
        return _stream_shrink(args)
    try:
        return int(args.func(args))
    except (OSError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
