#!/usr/bin/env python3
"""Stamp docs/index.html with the commit it was built at and a hash of its own bytes.

GitHub Pages for this repo serves `main:/docs` directly with build_type legacy:
there is no deploy step to hang a version on, so a served page cannot be told
apart from an older deploy by looking at it. This writes one footer line:

    page build main@<7-char sha> . content <12 hex>

The hash is sha256 of the page with the stamped region blanked, so it can be
recomputed from the served file alone. check_build_stamp.py enforces both: the
hash must match the current bytes, and the named commit must be an ancestor of
HEAD. Run this before committing any change to docs/index.html.
"""
import hashlib
import pathlib
import re
import subprocess
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
START, END = "<!--build:start-->", "<!--build:end-->"


def blanked(html):
    """The page with the stamped region replaced by the markers alone."""
    i = html.index(START) + len(START)
    j = html.index(END)
    return html[:i] + html[j:]


def content_hash(html):
    return hashlib.sha256(blanked(html).encode("utf-8")).hexdigest()[:12]


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace",
                          check=True).stdout.strip()


def main():
    html = PAGE.read_text(encoding="utf-8")
    short = git("rev-parse", "--short=7", "HEAD")
    full = git("rev-parse", "HEAD")
    h = content_hash(html)
    stamp = (
        f'{START}page build <a href="https://github.com/Samrudh2006/sakshi/commit/{full}">'
        f'main@{short}</a> &middot; content <span class="mono">{h}</span>{END}'
    )
    i = html.index(START)
    j = html.index(END) + len(END)
    atomic_io.write_text(str(PAGE), html[:i] + stamp + html[j:])
    print(f"stamped main@{short} content {h}")


if __name__ == "__main__":
    sys.exit(main())
