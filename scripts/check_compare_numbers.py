#!/usr/bin/env python3
"""The comparison table on the page must be the measurement, not a memory of it.

bench/compare.py writes bench/compare-results.json and the #compared section of docs/index.html is
generated from it. Two files that are supposed to agree will drift the moment one is edited by hand -
a retyped 146 as 164, a findings count that moved, a capture added to the corpus and not to the page -
and a page whose numbers nobody can reproduce is worse than a page with no numbers, because the reader
cannot tell which rows are still true.

So every number in that table is re-derived from the JSON and compared with what the page says, cell
by cell, and the totals row is recomputed from the rows. A row the JSON has and the page does not is a
gap; a row the page has and the JSON does not is an invention.

Exit 0 when the page matches, 1 when it does not, 3 when there is nothing to compare (no results file,
or no table on the page) - a check that examined nothing is not a pass.

    python3 scripts/check_compare_numbers.py
    python3 scripts/check_compare_numbers.py --json bench/compare-results.json --page docs/index.html
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "bench", "compare-results.json")
PAGE = os.path.join(ROOT, "docs", "index.html")


def size(n: int) -> str:
    if n >= 1e6:
        return "%.1f MB" % (n / 1e6)
    if n >= 1e3:
        return "%.0f KB" % (n / 1e3)
    return "%d B" % n


def cells(row: dict) -> list:
    """The eight cells the table shows for one capture, formatted the way the generator writes them."""
    ours, peer = row["sakshi"], row["peer"]
    unread = (ours.get("classes", {}).get("unread", {}) or {}).get("percent", 0)
    to_ip = 100.0 * peer["ether_to_ip"] / max(1, peer["ether_packets"])
    return [row["file"], size(row["file_bytes"]), "{:,}".format(peer["packets"]),
            "%d ms" % ours.get("scan_ms", 0), "%d" % ours.get("findings", 0), "%.2f%%" % unread,
            "%.1f%%" % to_ip, "%.1f ms" % peer["read_ms"]]


def totals(rows: list) -> list:
    return ["%d captures" % len(rows), size(sum(r["file_bytes"] for r in rows)),
            "{:,}".format(sum(r["peer"]["packets"] for r in rows)), "-",
            "%d" % sum(r["sakshi"].get("findings", 0) for r in rows), "-", "-", "-"]


def page_rows(text: str) -> dict:
    """capture name -> its cells, and the totals row, read out of the served page's table."""
    found = {}
    total = None
    for row in re.findall(r"<tr>(.*?)</tr>", text, re.S):
        raw = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        if not raw:
            continue
        clean = [re.sub(r"<[^>]+>", "", cell).strip() for cell in raw]
        if clean[0].endswith("captures") and clean[0].split()[0].isdigit():
            total = clean
        elif len(clean) == 8:
            found[clean[0]] = clean
    return {"rows": found, "total": total}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the page's comparison table against the results file")
    parser.add_argument("--json", default=RESULTS)
    parser.add_argument("--page", default=PAGE)
    args = parser.parse_args(argv)

    if not os.path.exists(args.json):
        print("CANNOT CHECK: %s is missing, so there is nothing the page could be compared with"
              % os.path.relpath(args.json, ROOT), file=sys.stderr)
        return 3
    with open(args.json, encoding="utf-8") as handle:
        rows = json.load(handle).get("rows", [])
    if not rows:
        print("CANNOT CHECK: %s holds no rows" % os.path.relpath(args.json, ROOT), file=sys.stderr)
        return 3

    text = open(args.page, encoding="utf-8").read()
    start = text.find('id="compared"')
    if start < 0:
        print("CANNOT CHECK: the page has no #compared section, so there is no table to compare",
              file=sys.stderr)
        return 3
    end = text.find("<section", start)
    section = text[start:end if end > 0 else len(text)]
    shown = page_rows(section)
    if not shown["rows"]:
        print("CANNOT CHECK: the #compared section carries no per-capture row", file=sys.stderr)
        return 3

    problems = []
    expected = {row["file"]: cells(row) for row in rows}
    for name in sorted(expected):
        if name not in shown["rows"]:
            problems.append("%s is measured and not on the page: the table is missing a row" % name)
            continue
        want, have = expected[name], shown["rows"][name]
        for index, (a, b) in enumerate(zip(want, have)):
            if a != b:
                problems.append("%s: column %d says %r on the page and %r in %s"
                                % (name, index + 1, b, a, os.path.basename(args.json)))
    for name in sorted(set(shown["rows"]) - set(expected)):
        problems.append("%s is on the page and not in %s: the table carries a row nothing measured"
                        % (name, os.path.basename(args.json)))
    want_total = totals(rows)
    if shown["total"] is None:
        problems.append("the table has no totals row")
    else:
        for index, (a, b) in enumerate(zip(want_total, shown["total"])):
            if a != b:
                problems.append("totals: column %d says %r on the page and %r from the rows"
                                % (index + 1, b, a))

    if problems:
        for problem in problems:
            print("COMPARE: " + problem, file=sys.stderr)
        print("COMPARE: %d disagreement(s) between the page and the results file; regenerate the "
              "table from bench/compare.py rather than editing it" % len(problems), file=sys.stderr)
        return 1
    print("compare: %d capture row(s) and the totals on the page match %s exactly"
          % (len(expected), os.path.basename(args.json)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
