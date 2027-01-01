#!/usr/bin/env python3
"""Run check_all's self-test, so the proof that the guards can fail has a route that runs it.

`python3 scripts/check_all.py --self-test` breaks each visible number on the page and requires a guard
to reject it. It reported "0 of 8" for as long as it existed, and nobody knew, because nothing ran it:
not the gates, not CI, not land.py. A proof that is never run is a claim, and a red one nobody reads is
worse than no check at all.

This is the route. check_all enumerates scripts/check_*.py, the guards job runs check_all, and land.py
runs the gates, so the self-test now runs wherever the gates run. It cannot recurse: the self-test only
asks guards that take --page, and this gate does not take one.

    python3 scripts/check_self_test.py
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    runner = os.path.join(ROOT, "scripts", "check_all.py")
    if not os.path.exists(runner):
        print("CANNOT CHECK: %s does not exist, so the self-test was not run"
              % os.path.relpath(runner, ROOT))
        return 3
    result = subprocess.run([sys.executable, runner, "--self-test"], capture_output=True, encoding="utf-8", errors="replace")
    summary = [line for line in (result.stdout + result.stderr).splitlines() if line.strip()]
    for line in summary:
        print(line)
    if result.returncode != 0:
        print("FAIL the self-test did not prove the guards can fail (exit %d): a guard that cannot be "
              "shown to reject a planted fault is not a check" % result.returncode)
        return 1
    print("the self-test ran and passed: %d line(s) from the runner, every visible figure on the page "
          "rejected by a guard that also accepts a benign edit" % len(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
