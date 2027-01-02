#!/usr/bin/env python3
"""docs/PERFORMANCE.md must be what its records render, character for character.

The page says it is written from bench/phase-profile.json and bench/page-profile.json rather than by
hand, and nothing checked that. A document that claims to be generated and is then edited is worse
than a hand-written one: a reader trusts it precisely because they believe a script wrote it. So this
re-renders both sections from the two records and requires the file on disk to match.

Two records, one document: bench/profile_phases.py owns the rendering of both sections, so a change
to a table, a column or a sentence is a change in one place and the document follows. When this guard
fails, the fix is to re-render, never to edit the page:

    python3 bench/profile_page.py --from-json bench/page-profile.json

A missing record is a failure too, and for a different reason: the section cannot be re-rendered, so
the page would keep numbers whose measurement no longer exists in the tree.
"""
import difflib
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "bench"))

DOC = ROOT / "docs" / "PERFORMANCE.md"
PHASES = ROOT / "bench" / "phase-profile.json"
PAGE = ROOT / "bench" / "page-profile.json"


def main():
    missing = [p for p in (PHASES, PAGE) if not p.exists()]
    if missing:
        print("FAIL docs/PERFORMANCE.md is rendered from %s and %s; %s is not in this tree, so the "
              "page cannot be re-rendered and the numbers in it have no measurement behind them"
              % (PHASES.name, PAGE.name,
                 " and ".join(p.relative_to(ROOT).as_posix() for p in missing)))
        return 1
    import profile_phases

    phases = json.loads(PHASES.read_text(encoding="utf-8"))
    page = json.loads(PAGE.read_text(encoding="utf-8"))
    expected = profile_phases.render(phases, page=page)
    actual = DOC.read_text(encoding="utf-8")
    if expected == actual:
        # A success line names what it examined and its unit: two records, one file, and the count
        # of lines compared, so a reader can tell this ran from the line alone.
        print("docs/PERFORMANCE.md matches its records: %d line(s) rendered from %d capture(s) in %s "
              "and %d in %s, identical character for character"
              % (len(expected.splitlines()), len(phases.get("captures") or []), PHASES.name,
                 len(page.get("captures") or []), PAGE.name))
        return 0
    want = expected.splitlines()
    have = actual.splitlines()
    diff = list(difflib.unified_diff(want, have, fromfile="rendered from the records",
                                     tofile="docs/PERFORMANCE.md", lineterm="", n=1))
    print("FAIL docs/PERFORMANCE.md is not what its records render (%d line(s) differ): the page is "
          "generated, so an edit that is not in a record is a number nobody measured. Re-render with "
          "`python3 bench/profile_page.py --from-json bench/page-profile.json`."
          % sum(1 for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))))
    for line in diff[:24]:
        print("  " + line)
    if len(diff) > 24:
        print("  ... %d more line(s) of difference" % (len(diff) - 24))
    return 1


if __name__ == "__main__":
    sys.exit(main())
