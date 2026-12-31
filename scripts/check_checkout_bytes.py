#!/usr/bin/env python3
"""The checkout is byte-exact: no CRLF in a tracked text file, and `.gitattributes` still says so.

Every comparison in this repository is a comparison of content - a file against its index blob,
docs/engine against the package it is copied from, the build stamp's hash of the page. That is only
true on every platform if git never rewrites line endings on the way in, which is what `* -text` in
.gitattributes decides. Measured elsewhere: without it, a guard that compared served bytes with a
commit's blob reported every text file as different on Windows and was green on Linux and macOS,
the leg nobody runs locally.

A guard is needed because the decision is one line in one file that nobody reads: it can be changed
by someone who does not know what depends on it, and a CRLF can arrive in a file from a tool that
does not know either. This fails both ways, and names what would then compare the wrong bytes.

Runs without a repository too: the mutation harness copies this tree without .git, so git is used
when git can answer and the tree is walked when it cannot.
"""
from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "build", "dist"}


def tracked() -> list:
    """Every tracked path, or every file in the tree when there is no repository to ask."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True)
    if out.returncode == 0 and out.stdout.strip():
        return [p.decode() for p in out.stdout.split(b"\0") if p]
    found = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            found.append(os.path.relpath(os.path.join(base, name), ROOT))
    return sorted(found)


def is_text(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main() -> int:
    attributes = os.path.join(ROOT, ".gitattributes")
    failures = []
    if not os.path.exists(attributes):
        failures.append(".gitattributes is missing: the checkout is not pinned byte-exact, so "
                        "every byte comparison here is a platform-dependent one")
    else:
        lines = [line.strip() for line in open(attributes, encoding="utf-8").read().splitlines()]
        if "* -text" not in lines:
            failures.append(".gitattributes does not carry '* -text': git may rewrite line endings "
                            "on checkout, and check_engine_sync, check_format_fixtures, "
                            "check_worktree_matches_index and check_build_stamp would then compare "
                            "bytes that are not the same bytes")

    examined = 0
    with_crlf = []
    for path in tracked():
        full = os.path.join(ROOT, path)
        try:
            data = open(full, "rb").read()
        except OSError:
            continue
        if not is_text(data):
            continue
        examined += 1
        if b"\r\n" in data:
            with_crlf.append(path)

    if not examined:
        print("CANNOT CHECK: examined no files at all - this is not a pass")
        return 3
    for path in with_crlf[:10]:
        failures.append("%s carries a CRLF line ending, so its bytes differ between platforms"
                        % path)
    for line in failures:
        print("FAIL %s" % line)
    if failures:
        print("%d of %d text file(s) carry a CRLF" % (len(with_crlf), examined))
        return 1
    print("%d tracked text file(s), none with a CRLF, and .gitattributes pins '* -text'"
          % examined)
    return 0


if __name__ == "__main__":
    sys.exit(main())
