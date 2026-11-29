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
git clone https://github.com/ctxtrim/ctxtrim && cd ctxtrim
python -m unittest discover -s tests -v     # 61 tests, offline, ~2s
python tools/benchmark.py                    # keep the README numbers honest
```

Style: stdlib `unittest`, no linters enforced yet; keep lines < 100 chars,
match the existing comment density. PRs with tests and a one-paragraph
motivation get reviewed fastest.
