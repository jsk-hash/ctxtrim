# fuzz crash samples

Auto-written by `tools/fuzz.py` when a mutant makes ctxtrim raise or return a
non-string. Naming: `crash_seed<seed>_case<index>.txt` plus a `.meta.json`
sidecar recording the seed, case index, mutation chain and the exception.

These files are regression tests: `tests/test_b5_fuzz.py` replays every
sample here through the same entry points on every `unittest discover` run,
so a crash sample only leaves this directory by fixing the bug (then delete
the pair, or keep it as a pinned hostile-input case in `tests/`).

The directory ships empty; any content here means an open crash report.
