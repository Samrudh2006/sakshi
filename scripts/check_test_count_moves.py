#!/usr/bin/env python3
"""The number of tests may go up freely and must be explained when it goes down.

Measured in another repository today: a new test file was written with `cat >` to a path that already
existed, overwriting thirteen tests of the fetch boundary. Nothing failed - the suite ran, the count
guard ran, and both agreed with the tree, because the tree was self-consistent. The only thing that
noticed was an arithmetic mismatch in a report, twenty minutes later, by accident.

The rule that catches it is not "the count is what I expect". It is "the count is what it was, plus
what this change added, minus what this change removed, and every removal is named". So this reads the
test functions at HEAD and at HEAD~1 and fails on a decrease unless scripts/test_count_removals.json
names it with a reason.

    python3 scripts/check_test_count_moves.py
    python3 scripts/check_test_count_moves.py --base origin/main
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTER = os.path.join(ROOT, "scripts", "test_count_removals.json")
TEST_DEF = re.compile(r"^\s*def (test_\w+)", re.M)


def files_at(ref: str) -> dict:
    """{path: source} for every tests/*.py at a revision."""
    listing = subprocess.run(["git", "-C", ROOT, "ls-tree", "-r", "--name-only", ref, "tests/"],
                             capture_output=True, encoding="utf-8", errors="replace")
    if listing.returncode != 0:
        return {}
    found = {}
    for path in listing.stdout.split():
        if not path.endswith(".py"):
            continue
        shown = subprocess.run(["git", "-C", ROOT, "show", "%s:%s" % (ref, path)],
                               capture_output=True, encoding="utf-8", errors="replace")
        if shown.returncode == 0:
            found[path] = shown.stdout
    return found


def counts(files: dict) -> dict:
    return {path: len(TEST_DEF.findall(source)) for path, source in files.items()}


def register() -> dict:
    try:
        with open(REGISTER, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="a falling test count must be explained")
    parser.add_argument("--base", default="HEAD~1", help="the revision to compare against")
    args = parser.parse_args(argv)

    now = counts(files_at("HEAD"))
    then = counts(files_at(args.base))
    if not now or not then:
        print("CANNOT CHECK: could not read the test files at HEAD and at %s, so the count cannot be "
              "compared with anything" % args.base)
        return 3

    total_now, total_then = sum(now.values()), sum(then.values())
    lost = {path: then.get(path, 0) - now.get(path, 0)
            for path in set(then) | set(now) if then.get(path, 0) > now.get(path, 0)}
    key = "%d->%d" % (total_then, total_now)
    known = register()
    if lost:
        reason = str(known.get(key) or "").strip()
        if not reason:
            for path, drop in sorted(lost.items()):
                print("FAIL %s lost %d test(s) (%d -> %d)" % (path, drop, then.get(path, 0),
                                                              now.get(path, 0)))
            print("FAIL the suite went from %d tests to %d. If that is intended, name the reason in "
                  "scripts/test_count_removals.json under %r - a count that falls without a named "
                  "reason is how thirteen tests disappeared in another repository today"
                  % (total_then, total_now, key))
            return 1
        print("tests: %d -> %d, and %r is registered: %s" % (total_then, total_now, key, reason))
        return 0
    print("tests: %d at %s, %d at HEAD, no file lost a test" % (total_then, args.base, total_now))
    return 0


if __name__ == "__main__":
    sys.exit(main())
