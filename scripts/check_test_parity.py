#!/usr/bin/env python3
"""The two runners must collect the same tests.

unittest and pytest do not agree by construction: unittest discovers TestCase
classes, pytest also collects bare functions, and a file that imports a name into
module scope can change what one of them sees. A lane elsewhere collected 14 tests
under unittest while CI's pytest collected 21, and the line printed "ok, 14 tests",
which reads exactly like a pass.

CI runs `python -m unittest discover -s tests`, so that is the runner the count is
measured against; this script requires pytest to agree with it, and fails - not
warns - when pytest is not installed here, because "I could not check" is not the
same answer as "they match".

    python3 scripts/check_test_parity.py
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def unittest_count() -> int:
    out = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                         cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
    match = re.search(r"Ran (\d+) test", out.stderr or out.stdout or "")
    if out.returncode != 0 or not match:
        raise SystemExit("the unittest suite did not run cleanly:\n%s"
                         % (out.stderr or out.stdout)[-2000:])
    return int(match.group(1))


def pytest_count() -> int:
    try:
        import pytest  # noqa: F401
    except ImportError:
        raise SystemExit("FAIL pytest is not installed here, so the two runners cannot be "
                         "compared; install it (pip install pytest) or the suite's size is "
                         "unproven")
    out = subprocess.run([sys.executable, "-m", "pytest", "tests", "--collect-only", "-q"],
                         cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
    match = re.search(r"(\d+) tests? collected", out.stdout or "")
    if out.returncode not in (0, 5) or not match:
        raise SystemExit("pytest could not collect:\n%s" % (out.stdout + out.stderr)[-2000:])
    return int(match.group(1))


def main() -> int:
    unit = unittest_count()
    py = pytest_count()
    if unit != py:
        print("FAIL unittest collects %d tests, pytest collects %d: %d test(s) are invisible "
              "to one of them" % (unit, py, abs(unit - py)))
        return 1
    print("both runners collect the same %d tests (unittest, pytest)" % unit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
