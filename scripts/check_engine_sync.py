#!/usr/bin/env python3
"""The page must run the code in this commit, byte for byte.

docs/console.html loads its analyser from ./engine/. If that copy drifts from
sakshi/, the deployed page runs one engine while the repository claims another, and
nothing else notices: a local run reads the working tree, and every other guard
tests the package. So the shipped copy is compared to the package file by file, and
the page is required to point at the copy.

    python3 scripts/check_engine_sync.py        # exit 1 on drift
"""

from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import file_content  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "sakshi")
SHIPPED = os.path.join(ROOT, "docs", "engine")
CONSOLE = os.path.join(ROOT, "docs", "console.html")
NOJEKYLL = [os.path.join(ROOT, ".nojekyll"), os.path.join(ROOT, "docs", ".nojekyll")]


def live_markup(html: str) -> str:
    """The page without its HTML comments.

    A comment is not a property. Every check below is a substring test on the page, so the string in
    an HTML comment satisfied it: moving a link or a script assignment into a comment left the guard
    green while the page no longer did the thing. Comments are removed here, at equal length, so an
    offset in the result is an offset in the page.
    """
    return re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), html, flags=re.S)


def main() -> int:
    failures = []
    shipped = sorted(n for n in os.listdir(SHIPPED) if n.endswith(".py")) \
        if os.path.isdir(SHIPPED) else []
    package = sorted(n for n in os.listdir(PKG) if n.endswith(".py"))
    if not shipped:
        failures.append("docs/engine/ does not exist: run scripts/sync_engine.py")
    for name in package:
        if name not in shipped:
            failures.append("docs/engine/%s is missing" % name)
            continue
        a = open(os.path.join(PKG, name), "rb").read()
        b = open(os.path.join(SHIPPED, name), "rb").read()
        # Content, not bytes: a checkout with CRLF on one side of the comparison is the same
        # module, and calling it a drift is a red gate on the leg nobody runs locally.
        if not file_content.same_content(a, b):
            failures.append("docs/engine/%s differs from sakshi/%s: %s"
                            % (name, name, file_content.describe(a, b)))
    for name in shipped:
        if name not in package:
            failures.append("docs/engine/%s is shipped but not in the package" % name)

    page = live_markup(open(CONSOLE, encoding="utf-8").read())
    if 'var ENGINE_BASE = "./engine/";' not in page:
        failures.append("docs/console.html does not load ./engine/: the page and the "
                        "code it runs are separate deploys")
    for module in package:
        if '"%s"' % module not in page:
            failures.append("docs/console.html does not list %s in FILES" % module)
    # GitHub Pages drops files whose names begin with an underscore unless Jekyll is
    # off; __init__.py and __main__.py would 404 and the engine would not import.
    for path in NOJEKYLL:
        if not os.path.exists(path):
            failures.append("%s is missing: Pages will not serve __init__.py" % path)

    for line in failures:
        print("FAIL %s" % line)
    if failures:
        return 1
    print("docs/engine/ matches sakshi/ by content (%d modules), the page loads it, "
          "and .nojekyll is in place" % len(package))
    return 0


if __name__ == "__main__":
    sys.exit(main())
