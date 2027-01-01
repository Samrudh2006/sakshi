#!/usr/bin/env python3
"""Write the two comparison tables on the page from the files that measured them.

The #compared table and the published-answer table under it were written by hand and then checked
cell by cell by scripts/check_compare_numbers.py. A check that catches a hand edit is good; a page
that cannot be hand-edited is better, because the mismatch never exists to be caught. Both tables
come from two files - bench/compare-results.json and bench/results.json - and the formatting rules
live in scripts/check_compare_numbers.py, so this generator imports that module's formatters rather
than keeping a second copy that can drift from the check.

    python3 bench/render_compare_table.py            # write both tables into docs/index.html
    python3 bench/render_compare_table.py --check    # exit 1 if the page does not match

Each table is bounded by its own markers; nothing outside them is touched:

    <!--comparetable:start--> ... <!--comparetable:end-->
    <!--answertable:start-->  ... <!--answertable:end-->
"""
from __future__ import annotations

import argparse
import html
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402  a killed run leaves a prefix of the page if it writes in place
import check_compare_numbers as C  # noqa: E402  the one copy of the cell formatting

PAGE = os.path.join(ROOT, "docs", "index.html")
COMPARE = os.path.join(ROOT, "bench", "compare-results.json")
MEASURED = os.path.join(ROOT, "bench", "results.json")

MARKERS = {
    "comparetable": (COMPARE, "rows"),
    "answertable": (MEASURED, "captures"),
}


def row_html(cells: list) -> str:
    name = html.escape(cells[0])
    return ('<tr><td class="cap" title="%s">%s</td>' % (name, name)
            + "".join('<td class="num">%s</td>' % html.escape(str(cell)) for cell in cells[1:])
            + "</tr>")


def total_html(cells: list) -> str:
    return ('<tr><td class="cap">%s</td>' % html.escape(cells[0])
            + "".join('<td class="num">%s</td>' % html.escape(str(cell)) for cell in cells[1:])
            + "</tr>")


def compare_rows() -> str:
    with open(COMPARE, encoding="utf-8") as handle:
        rows = json.load(handle)["rows"]
    body = "\n        ".join(row_html(C.cells(row)) for row in rows)
    return body + "\n        " + total_html(C.totals(rows))


def answer_rows() -> str:
    with open(MEASURED, encoding="utf-8") as handle:
        captures = json.load(handle)["captures"]
    return "\n        ".join(row_html(C.answer_cells(cap)) for cap in captures)


def rendered(page: str) -> tuple:
    """The page with both marker blocks filled from the measurement files."""
    for name, builder in (("comparetable", compare_rows), ("answertable", answer_rows)):
        start_marker = "<!--%s:start-->" % name
        end_marker = "<!--%s:end-->" % name
        if start_marker not in page or end_marker not in page:
            raise SystemExit("render_compare_table: docs/index.html has no %s markers, so the table "
                             "there has no generator and would be hand-edited" % name)
        head, rest = page.split(start_marker, 1)
        _, tail = rest.split(end_marker, 1)
        page = head + start_marker + "\n        " + builder() + "\n      " + end_marker + tail
    return page


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 when the page does not match the measurement files")
    parser.add_argument("--page", default=PAGE)
    args = parser.parse_args(argv)
    with open(args.page, encoding="utf-8") as handle:
        current = handle.read()
    wanted = rendered(current)
    if args.check:
        if current != wanted:
            print("COMPARE TABLES: docs/index.html does not match bench/compare-results.json and "
                  "bench/results.json - run python3 bench/render_compare_table.py")
            return 1
        rows = len(json.load(open(COMPARE, encoding="utf-8"))["rows"])
        captures = len(json.load(open(MEASURED, encoding="utf-8"))["captures"])
        print("compare tables: %d capture row(s) plus totals, and %d published-answer row(s), are "
              "exactly what the measurement files produce" % (rows, captures))
        return 0
    if current == wanted:
        print("compare tables already match the measurement files")
        return 0
    atomic_io.write_text(args.page, wanted)
    print("wrote both tables into %s" % os.path.relpath(args.page, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
