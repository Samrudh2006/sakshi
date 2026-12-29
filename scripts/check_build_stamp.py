#!/usr/bin/env python3
"""Fail if the page's build stamp does not describe the page that is being served.

Two things are checked, both recomputable from the served file:
  1. the content hash equals sha256(page with the stamp blanked),
  2. the named commit exists and is an ancestor of HEAD.

If someone edits docs/index.html without re-running scripts/stamp_build.py, the
hash stops matching and this exits 1, so a page can never be pushed claiming a
build it is not.
"""
import hashlib
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
START, END = "<!--build:start-->", "<!--build:end-->"


def main():
    html = PAGE.read_text(encoding="utf-8")
    if START not in html or END not in html:
        print("FAIL no build stamp in docs/index.html: run scripts/stamp_build.py")
        return 1
    stamp = html[html.index(START) + len(START):html.index(END)]
    m = re.search(r"main@([0-9a-f]{7,40})", stamp)
    h = re.search(r"content\s*(?:<[^>]+>)*\s*([0-9a-f]{12})", stamp)
    if not m or not h:
        print(f"FAIL unreadable build stamp: {stamp!r}")
        return 1
    sha, claimed = m.group(1), h.group(1)
    i = html.index(START) + len(START)
    j = html.index(END)
    actual = hashlib.sha256((html[:i] + html[j:]).encode("utf-8")).hexdigest()[:12]
    if actual != claimed:
        print(f"FAIL page content hash is {actual}, stamp says {claimed}: "
              f"run scripts/stamp_build.py")
        return 1
    ok = subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"],
                        cwd=ROOT, capture_output=True)
    if ok.returncode != 0:
        print(f"FAIL stamped commit main@{sha} is not an ancestor of HEAD")
        return 1
    print(f"build stamp ok: main@{sha} content {claimed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
