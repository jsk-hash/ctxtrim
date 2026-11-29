# Contributing to ctxtrim / 参与 ctxtrim

Thanks for helping! / 感谢参与!

## Ground rules / 基本约定

1. **Zero dependencies, stdlib only.** Runtime code must pass
   `tests/test_cli_security.py::TestSourceSecurity` (no network, no dynamic
   execution, no unsafe deserialization).
2. **Determinism is a feature.** New strategies must be pure functions:
   same input → same output. Include a determinism test.
3. **Every elision is explicit.** Never drop content silently; mark it.
4. **Honest docs.** Benchmarks must be reproducible (`tools/benchmark.py`);
   audit claims must say "heuristic, not a guarantee".

## Dev workflow / 开发流程

```bash
git clone https://github.com/jsk-hash/ctxtrim && cd ctxtrim
python -m unittest discover -s tests -v     # offline, stdlib only
python tools/benchmark.py                    # keep the README numbers honest
```

Gates the suite runs on itself, so they need no extra step: the source
security self-audit, a Python 3.9 syntax check, and an annotation-and-docstring
check for the public API. From a checkout, `python -m tools.coverage` reports
line coverage and `python tools/schema_check.py` validates a `--json` report
against the schemas in `docs/schema/`.

Style: stdlib `unittest`, no linters enforced yet; keep lines < 100 chars,
match the existing comment density. PRs with tests and a one-paragraph
motivation get reviewed fastest.
