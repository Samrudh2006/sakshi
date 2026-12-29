#!/usr/bin/env python3
"""Fail when the page's malformed-input count is not the number of cases the tests assert.

The Limits section says the tool reports what it could not read on malformed input rather
than raising, and names how many cases. That count is only worth something if it is the
count the tests actually run, so this reads tests/test_malformed.py and compares.
"""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("tm", ROOT / "tests" / "test_malformed.py")
mod = importlib.util.module_from_spec(spec)
sys.path.insert(0, str(ROOT))
spec.loader.exec_module(mod)


def main():
    cases = len(mod.CASES)
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    want = "%d malformed inputs" % cases
    if want not in page:
        print("FAIL the page does not state %r from tests/test_malformed.py" % want)
        return 1
    print("malformed-input claim matches the tests: %d cases" % cases)
    return 0


if __name__ == "__main__":
    sys.exit(main())
