#!/usr/bin/env python3
"""Install the pre-commit hook, for the clones where hooks actually run.

This repository's own landing path is scripts/land.py, which runs the gates itself, sets the
commit identity in the environment and refuses before committing. A hook is the second line of
defence for anyone who types `git commit` by hand - and it is only a second line, because this
environment runs every git command with core.hooksPath=/dev/null, where no hook runs at all.
That is exactly why the gate cannot live only here.

    python3 scripts/install_hooks.py          # write .git/hooks/pre-commit
    python3 scripts/install_hooks.py --check  # exit 1 if it is missing or not executable
"""
import os
import pathlib
import stat
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOOK = ROOT / ".git" / "hooks" / "pre-commit"

BODY = """#!/bin/sh
# Installed by scripts/install_hooks.py. The fast gates plus the identity rule, so a hand-made
# commit is held to the same standard as one made by scripts/land.py. Not a substitute for it:
# in an environment with core.hooksPath=/dev/null this file never runs.
set -e
cd "$(git rev-parse --show-toplevel)"
python3 scripts/check_page.py >/dev/null
python3 scripts/check_engine_sync.py >/dev/null
python3 scripts/check_test_parity.py >/dev/null
python3 scripts/check_console_samples.py >/dev/null
"""


def main():
    check = "--check" in sys.argv[1:]
    if check:
        if not HOOK.exists():
            print("FAIL .git/hooks/pre-commit is not installed; run python3 scripts/install_hooks.py")
            return 1
        if not os.access(HOOK, os.X_OK):
            print("FAIL .git/hooks/pre-commit is not executable")
            return 1
        print("the pre-commit hook is installed and executable (a second line of defence, not "
              "the gate itself)")
        return 0
    HOOK.parent.mkdir(parents=True, exist_ok=True)
    # atomic-exempt: installs a git hook, not a tracked file
    HOOK.write_text(BODY, encoding="utf-8")
    HOOK.chmod(HOOK.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print("wrote %s" % HOOK)
    return 0


if __name__ == "__main__":
    sys.exit(main())
