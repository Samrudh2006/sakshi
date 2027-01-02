#!/usr/bin/env python3
"""docs/NUMBERS.md must be what the register and its records render, and every record must be listed.

Two failures are worth a red build here, and they are different:

  * the page stops matching what scripts/render_numbers.py writes from bench/register.json and the
    records - which means somebody edited a figure, or a record moved under a page nobody re-rendered;
  * a record exists in bench/ that the register does not name. That is the quiet one: a new
    measurement arrives, the page keeps saying it lists every number the project publishes, and the
    one file nobody registered is the one a reader cannot find.

The second is checked by enumerating bench/*.json and bench/ground-truth/*.json rather than trusting
a list, and the success line names what it enumerated so a reader can tell this ran from the output.

    python3 scripts/check_numbers.py
"""
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import render_numbers  # noqa: E402  one renderer for the page and for the check that it matches

REGISTER = os.path.join(ROOT, "bench", "register.json")
DOC = os.path.join(ROOT, "docs", "NUMBERS.md")
# Records are JSON under bench/ and bench/ground-truth/. Everything else in bench/ is code or a
# fixture for one capture, and the success line names the ones it left alone so the scope is visible.
SCOPE = ("bench/*.json", "bench/ground-truth/*.json")
# One file in scope is not a record: the register is the declaration this check reads, and a page
# that listed itself among the measurements would be counting its own table of contents.
EXCLUDE = {"bench/register.json": "the register itself, not a measurement"}


def enumerated():
    found = set()
    for pattern in SCOPE:
        for path in glob.glob(os.path.join(ROOT, pattern)):
            found.add(os.path.relpath(path, ROOT).replace(os.sep, "/"))
    return found


def problems(register):
    out = []
    records = register.get("records") or []
    if not records:
        out.append("bench/register.json names no record, so the page that lists every measurement "
                   "lists none")
        return out
    named = [entry.get("record") for entry in records]
    duplicates = {name for name in named if named.count(name) > 1}
    if duplicates:
        out.append("bench/register.json names %s more than once, so the page's counts would be "
                   "wrong in both directions" % ", ".join(sorted(duplicates)))
    for name in named:
        if not name or not os.path.exists(os.path.join(ROOT, name)):
            out.append("bench/register.json names %r, which is not in this tree" % name)
    for path in sorted(enumerated() - set(named) - set(EXCLUDE)):
        out.append("%s is a record in bench/ and bench/register.json does not name it, so the page "
                   "that says it lists every measurement leaves this one out" % path)
    for entry in records:
        for guard in entry.get("held_by") or []:
            script = guard.split()[0].strip("`,")
            if not os.path.exists(os.path.join(ROOT, script)):
                out.append("%s says %r holds it, and that script is not in this tree"
                           % (entry.get("record"), guard))
    for item in register.get("questions") or []:
        if item.get("answer") not in named:
            out.append("a question answers with %r, which is not a record this register names"
                       % item.get("answer"))
    return out


def main():
    register = json.load(open(REGISTER, encoding="utf-8"))
    failures = problems(register)
    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    expected = render_numbers.render(register)
    actual = open(DOC, encoding="utf-8").read() if os.path.exists(DOC) else ""
    if expected != actual:
        import difflib
        diff = [line for line in difflib.unified_diff(expected.splitlines(), actual.splitlines(),
                                                      "rendered", "docs/NUMBERS.md", lineterm="", n=0)
                if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
        print("FAIL docs/NUMBERS.md is not what bench/register.json and the records render (%d "
              "line(s) differ): re-render with `python3 scripts/render_numbers.py`" % len(diff))
        for line in diff[:12]:
            print("  " + line)
        return 1
    print("docs/NUMBERS.md matches its register: %d record(s) and %d question(s) enumerated, %d "
          "file(s) in bench/ scanned of which %d is the register itself, every record file named, "
          "and %d line(s) of the page identical to what the records render"
          % (len(register["records"]), len(register.get("questions") or []), len(enumerated()),
             len(EXCLUDE), len(actual.splitlines())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
