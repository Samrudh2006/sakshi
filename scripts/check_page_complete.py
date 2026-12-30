#!/usr/bin/env python3
"""A generated page is either the old file or the new one, never a prefix of the new one.

A page written with open(path, "w") is truncated first and filled second. A run killed in
between leaves a prefix of the new text: not an empty file, which is obvious, but a page that
still draws its header and has lost its footer and its console script - plausible, wrong, and
committed. Measured on another repository at 5 of 5 rounds; this guard is the other half of the
fix, which is scripts/atomic_io.py.

Two things are checked, and both are needed:

  * each generated page ends with </html> and is above a size floor - a page that lost its tail
    fails, a genuinely small page passes. A trailing newline is not required: two of these pages
    are produced outside this repository's writers and end without one, and a missing newline is
    a style difference, not a lost tail. The closing tag is what a truncated write takes away;
  * each writer routes through atomic_io, so the state this guard rejects cannot be produced.

The JSON the pages read is parsed here too: a truncated results file is a page that renders with
no data, and it fails the same way.

    python3 scripts/check_page_complete.py
    python3 scripts/check_page_complete.py --page docs/index.html
    python3 scripts/check_page_complete.py --self-test
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The floor is a quarter of what the page holds today, rounded down: low enough that a genuine
# shrink passes, high enough that a page which lost its tail fails.
PAGES = {
    "docs/index.html": 20000,
    "docs/console.html": 150000,
    "docs/example-report.html": 12000,
}
JSON_FILES = ["bench/results.json", "docs/readme-claims.json"]
WRITERS = [
    "scripts/render_blind_chart.py",
    "scripts/render_mech_chart.py",
    "scripts/stamp_build.py",
    "bench/render_protocol_table.py",
    "bench/render_measurements.py",
    "scripts/render_figures.py",
    "scripts/check_inspected_credit.py",
]


def check_page(path: str, floor: int) -> list:
    if not os.path.exists(path):
        return ["%s does not exist" % os.path.relpath(path, ROOT)]
    with open(path, "rb") as fh:
        data = fh.read()
    problems = []
    if not data.rstrip().endswith(b"</html>"):
        problems.append("%s does not end with </html>: its tail is missing"
                        % os.path.relpath(path, ROOT))
    if len(data) < floor:
        problems.append("%s is %d bytes, below the %d-byte floor: a page this small has lost "
                        "most of itself" % (os.path.relpath(path, ROOT), len(data), floor))
    return problems


def check_json(path: str) -> list:
    try:
        with open(path, encoding="utf-8") as fh:
            json.load(fh)
    except (OSError, ValueError) as exc:
        return ["%s is not readable JSON: %s" % (os.path.relpath(path, ROOT), exc)]
    return []


def check_writers() -> list:
    problems = []
    for name in WRITERS:
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            problems.append("%s is named here and does not exist" % name)
            continue
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if "atomic_io.write_" not in text:
            problems.append("%s writes a tracked file without atomic_io: a killed run leaves a "
                            "prefix of the new file" % name)
    return problems


def self_test() -> int:
    """Prove the check fails on a truncated page and passes on the real one."""
    page = os.path.join(ROOT, "docs", "index.html")
    with open(page, "rb") as fh:
        data = fh.read()
    folder = tempfile.mkdtemp()
    cut = os.path.join(folder, "index.html")
    with open(cut, "wb") as fh:
        fh.write(data[:len(data) // 2])
    if not check_page(cut, PAGES["docs/index.html"]):
        print("FAIL a page cut in half was accepted", file=sys.stderr)
        return 1
    if check_page(page, PAGES["docs/index.html"]):
        print("FAIL the real page was rejected", file=sys.stderr)
        return 1
    print("ok   a half-written page is rejected and the real page passes")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--page", help="check one page instead of every generated one")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    problems = []
    if args.page:
        problems += check_page(os.path.abspath(args.page),
                               PAGES.get(os.path.relpath(os.path.abspath(args.page), ROOT), 1))
    else:
        for rel, floor in sorted(PAGES.items()):
            problems += check_page(os.path.join(ROOT, rel), floor)
        for rel in JSON_FILES:
            problems += check_json(os.path.join(ROOT, rel))
        problems += check_writers()
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    if problems:
        return 1
    print("ok   %d page(s) complete and above their floor, %d JSON file(s) parse, %d writer(s) "
          "use atomic_io" % (len(PAGES), len(JSON_FILES), len(WRITERS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
