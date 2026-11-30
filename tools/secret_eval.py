"""Evaluate the secret-detection rules on the labeled corpus.

Run:  python tools/secret_eval.py            (exit 0; the numbers are printed)

Corpus — tests/corpus/secrets, synthetic samples with a fixed seed:
  secrets.txt                   one secret-bearing line per sample — must be detected
  blocks.txt                    multi-line samples (PEM blocks), blank-line separated
                                and labelled "# secret:" / "# benign:"
  secrets_below_threshold.txt   secret shapes the entropy rule does not judge (hex,
                                UUID, base32, short, 200+ chars): a documented blind
                                spot, they must stay unflagged by high-entropy-secret
  benign.txt                    high-entropy-looking non-secrets — must stay unflagged

The secret rules are high-entropy-secret, private-key-block and
credential-literal. encoded-blob is not counted against "benign": any run of
200+ base64 characters trips it by design (data URIs and public keys included).
"""
from __future__ import annotations

import base64
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ctxtrim.audit import audit  # noqa: E402

CORPUS = os.path.join(os.path.dirname(__file__), "..", "tests", "corpus", "secrets")
SECRET_RULES = frozenset(("high-entropy-secret", "private-key-block",
                          "credential-literal"))
ENTROPY_RULE = "high-entropy-secret"


def _corpus_bytes(name: str, corpus: str) -> bytes:
    """Exact bytes of a corpus file. Files live as `<name>.b64` (deterministic
    base64 of the original bytes) so realistic secret shapes never sit in the
    repository in plaintext — GitHub push protection blocks such pushes."""
    enc = os.path.join(corpus, name + ".b64")
    if os.path.exists(enc):
        with open(enc, "rb") as fh:
            return base64.b64decode(fh.read())
    with open(os.path.join(corpus, name), "rb") as fh:
        return fh.read()


def _lines(name: str, corpus: str) -> List[str]:
    """Non-empty lines of a corpus file."""
    data = _corpus_bytes(name, corpus).decode("utf-8")
    return [line for line in data.splitlines() if line.strip()]


def _blocks(name: str, corpus: str) -> List[Tuple[str, List[str]]]:
    """(label, lines) per block of a block file: a "# label: …" line starts
    a block, blank lines are skipped."""
    out: List[Tuple[str, List[str]]] = []
    label, current = "", []
    for line in _lines(name, corpus):
        if line.startswith("# "):
            if current:
                out.append((label, current))
            label, current = line.split()[1].rstrip(":"), []
        else:
            current.append(line)
    if current:
        out.append((label, current))
    return out


def evaluate(corpus: str = CORPUS) -> Dict[str, Any]:
    """Confusion counts of the secret rules over the corpus."""
    def hits(line: str) -> set:
        return {finding.rule for finding in audit(line)}

    def detected(line: str) -> bool:
        return bool(hits(line) & SECRET_RULES)

    positives = _lines("secrets.txt", corpus)
    below = _lines("secrets_below_threshold.txt", corpus)
    benign = _lines("benign.txt", corpus)
    blocks = _blocks("blocks.txt", corpus)
    secret_blocks = [lines for label, lines in blocks if label == "secret"]
    benign_blocks = [lines for label, lines in blocks if label == "benign"]
    benign_lines = benign + [line for lines in benign_blocks for line in lines]

    misses = [line for line in positives if not detected(line)]
    missed_blocks = sum(1 for lines in secret_blocks
                        if not any(detected(line) for line in lines))
    false_positives = [line for line in benign_lines
                       if ENTROPY_RULE in hits(line)]
    total = len(positives) + len(secret_blocks)
    found = total - len(misses) - missed_blocks
    return {
        "positives": total,
        "detected": found,
        "misses": len(misses) + missed_blocks,
        "missed_lines": misses,
        "missed_blocks": missed_blocks,
        "benign_lines": len(benign_lines),
        "false_positives": len(false_positives),
        "false_positive_lines": false_positives,
        "below_threshold": len(below),
        "below_threshold_flagged": sum(1 for line in below if ENTROPY_RULE in hits(line)),
        "recall": found / total if total else 0.0,
    }


def format_report(result: Dict[str, Any]) -> str:
    """Human-readable confusion report."""
    out = [
        "secret rules on tests/corpus/secrets ({} | {} | {})".format(
            *sorted(SECRET_RULES)),
        "  secrets        {:>4} samples, {:>4} detected, {:>4} missed  (recall {:.1%})".format(
            result["positives"], result["detected"], result["misses"], result["recall"]),
        "  benign         {:>4} lines,   {:>4} false positives by {}".format(
            result["benign_lines"], result["false_positives"], ENTROPY_RULE),
        "  not judged     {:>4} secret shapes below the threshold, {} flagged".format(
            result["below_threshold"], result["below_threshold_flagged"]),
    ]
    out += ["  miss: " + line[:110] for line in result["missed_lines"]]
    out += ["  false positive: " + line[:110] for line in result["false_positive_lines"]]
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry; the corpus directory may be given as the only argument."""
    corpus = os.path.normpath(argv[0]) if argv else CORPUS
    print(format_report(evaluate(corpus)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
