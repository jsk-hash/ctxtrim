"""Publish the built wheel to PyPI without leaking the token.

The token is read via hidden input (getpass) and passed to twine through
environment variables (TWINE_USERNAME/TWINE_PASSWORD), so it never appears
in shell history, process arguments, or this repository.

Run:  python tools/publish_pypi.py [--dry-run]
"""
from __future__ import annotations

import getpass
import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    dists = sorted(glob.glob(os.path.join(ROOT, "dist", "ctxtrim-*")))
    if not dists:
        print("no dist artifacts found. build first:")
        print("  python -m pip wheel --no-deps --no-build-isolation -w dist .")
        return 3
    print("artifacts to upload:")
    for d in dists:
        print("  {}".format(os.path.relpath(d, ROOT)))

    if "--dry-run" in sys.argv:
        print("dry-run: twine upload", *dists)
        return 0

    token = getpass.getpass("PyPI token (hidden input, starts with 'pypi-'): ")
    if not token.strip():
        print("empty token — aborted.")
        return 3

    env = dict(os.environ, TWINE_USERNAME="__token__", TWINE_PASSWORD=token)
    print("uploading via twine (token passed through env, not argv)...")
    proc = subprocess.run([sys.executable, "-m", "twine", "upload", *dists],
                          env=env)
    if proc.returncode == 0:
        print("published. verify: https://pypi.org/pypi/ctxtrim/json")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
