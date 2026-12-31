#!/usr/bin/env python3
"""The test suite must not edit the tree it runs in.

Measured in another repository on its first Windows run: a test case edited the README, wrote it back
in text mode - where Windows turns every LF into a CRLF - and the suite finished at 06:41:43.22 while
the checkout-bytes guard failed at 06:41:43.95. The suite left the tree wrong and the gate was the
first thing to look. A green Linux tree says nothing about it, because the rewriting only happens on
the platform whose text mode translates newlines.

This is a script rather than a test for a plain reason: the honest version of that test would have to
run the suite inside the suite. A script can hash every tracked file, run the suite, hash again, and
name what moved.

    python3 scripts/check_suite_leaves_tree.py            # the whole suite
    python3 scripts/check_suite_leaves_tree.py --quick    # one test module, for a fast check

Exit 1 when a tracked file moved or a new file appeared, naming the paths last so a harness that keeps
only the last line gets the path rather than the count.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tracked() -> dict:
    """{path: blob hash at HEAD} for every tracked file."""
    out = subprocess.run(["git", "-C", ROOT, "ls-tree", "-r", "HEAD"], capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        return {}
    found = {}
    for line in out.stdout.splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == 3 and parts[1] == "blob":
            found[path] = parts[2]
    return found


def worktree_hash(path: str) -> str:
    out = subprocess.run(["git", "-C", ROOT, "hash-object", "--", path], capture_output=True, encoding="utf-8", errors="replace")
    return out.stdout.strip() if out.returncode == 0 else ""


def untracked() -> list:
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "--others", "--exclude-standard"],
                         capture_output=True, encoding="utf-8", errors="replace")
    return [p for p in out.stdout.splitlines() if p]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the suite must leave the tree as it found it")
    parser.add_argument("--quick", action="store_true", help="run one test module instead of all")
    args = parser.parse_args(argv)

    paths = tracked()
    if not paths:
        print("CANNOT CHECK: this is not a git checkout with a HEAD, so nothing can be compared")
        return 3
    # Before-and-after within this run, not against HEAD: an uncommitted edit is normal while work is
    # in progress, and comparing against HEAD would report it as the suite's doing. Measured on the
    # first version of this script, which blamed the suite for an edit that was already there.
    before = {path: worktree_hash(path) for path in paths}
    stray_before = set(untracked())

    command = [sys.executable, "-m", "unittest"]
    command += ["tests.test_sakshi"] if args.quick else ["discover", "-s", "tests"]
    suite = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
    ran = "?"
    for line in (suite.stderr or "").splitlines():
        if line.startswith("Ran "):
            ran = line.split()[1]

    moved = [path for path, sha in sorted(before.items()) if worktree_hash(path) != sha]
    appeared = sorted(set(untracked()) - stray_before)
    if moved or appeared:
        print("FAIL the suite changed the tree it ran in: %d moved, %d appeared"
              % (len(moved), len(appeared)))
        for path in appeared:
            print("  appeared: %s" % path)
        for path in moved:
            print("  moved: %s" % path)
        print("paths: %s" % ", ".join((moved + appeared)[:10]))
        return 1
    print("%d tracked file(s) hashed before and after %s tests, none moved, and no file appeared"
          % (len(before), ran))
    return 0


if __name__ == "__main__":
    sys.exit(main())
