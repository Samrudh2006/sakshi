#!/usr/bin/env python3
"""Every section of the page is checked, and a claim that another gate owns one names a live gate.

check_page skips the sections in check_page.OWNERSHIP, because their numbers belong to a gate built
for them. That is the right split and it has an obvious hole: if the section is renamed, or the owner
gate is deleted, or its entry is dropped from check_all, check_page goes on skipping a section that
nobody checks and nothing says so. A skip that looks like a pass is the fault this repository has hit
three times.

So the ownership table is checked like any other claim:

  * every name in it is a section that exists on the page (no ownership of a section that is gone),
  * every owner is a file in this repository (no owner that does not exist),
  * every owner is a gate check_all enumerates, so the landing gate actually runs it (no owner that
    nothing invokes),
  * and the count of sections is printed, so a page that lost its sections cannot pass quietly.

Exit 0 when every section is covered, 1 when a claim is false, 3 when there is nothing to check (no
page, or no section on it) - a sweep that examined nothing is not a pass.

    python3 scripts/check_section_ownership.py
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_all  # noqa: E402
import check_page  # noqa: E402
import page_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")


def sections(page: str) -> list:
    return re.findall(r'<section id="([^"]+)">', page)


def main() -> int:
    if not os.path.exists(PAGE):
        print("CANNOT CHECK: %s does not exist" % os.path.relpath(PAGE, ROOT), file=sys.stderr)
        return 3
    page = page_text.read(PAGE)
    found = sections(page)
    if not found:
        print("CANNOT CHECK: the page has no <section id=...> at all, so there is nothing to own",
              file=sys.stderr)
        return 3

    gates = {os.path.relpath(path, ROOT).replace(os.sep, "/") for path, _ in check_all.guards()}
    problems = []
    for ident, owner in sorted(check_page.OWNERSHIP.items()):
        if ident not in found:
            problems.append("%s is owned by %s and is not a section on the page: the ownership is "
                            "stale, and check_page is skipping nothing" % (ident, owner))
            continue
        if not os.path.exists(os.path.join(ROOT, owner)):
            problems.append("%s is owned by %s, which does not exist: nothing checks that section"
                            % (ident, owner))
            continue
        if owner.replace(os.sep, "/") not in gates:
            problems.append("%s is owned by %s, which check_all does not run as a gate: the section "
                            "would be skipped by every landing" % (ident, owner))

    owned = [ident for ident in found if ident in check_page.OWNERSHIP]
    unowned = [ident for ident in found if ident not in check_page.OWNERSHIP]
    if problems:
        for problem in problems:
            print("OWNERSHIP: " + problem, file=sys.stderr)
        print("OWNERSHIP: %d section(s), %d owned elsewhere, %d checked by check_page, %d problem(s)"
              % (len(found), len(owned), len(unowned), len(problems)), file=sys.stderr)
        return 1
    print("%d section(s): %d checked by check_page, %d owned by a gate that exists and runs (%s)"
          % (len(found), len(unowned), len(owned),
             ", ".join("%s -> %s" % (i, check_page.OWNERSHIP[i]) for i in sorted(owned))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
