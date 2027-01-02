#!/usr/bin/env python3
"""Render docs/NUMBERS.md: every measurement this project publishes, in one place a reader can check.

The project has eighteen records in bench/ and no single place that says what each one measures, over
what, what it does not cover, and which question it answers. A reader with two numbers and no guidance
picks the flattering one, so the page this renders is a register rather than a highlight reel: each
record gets a line for what it measures, one for what it does not, and one naming the guard that holds
it - and the guard column is allowed to be empty, because a record nothing checks is a fact worth
publishing rather than hiding.

The figures are read out of the records at render time, never typed. bench/register.json declares each
record and which field to read; this script resolves that path, formats the value, and writes the page.
A record that changes shape breaks the render instead of leaving a stale number on the page, and
scripts/check_numbers.py fails when the page on disk stops matching what this script writes.

    python3 scripts/render_numbers.py            # write docs/NUMBERS.md
    python3 scripts/render_numbers.py --check    # fail if the page on disk is not what this writes
"""
import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTER = os.path.join(ROOT, "bench", "register.json")
DOC = os.path.join(ROOT, "docs", "NUMBERS.md")


def resolve(document, path):
    """Follow a dotted path into a record. An empty path is the record itself."""
    value = document
    for part in [p for p in path.split(".") if p]:
        if isinstance(value, list):
            value = value[int(part)]
        elif isinstance(value, dict):
            if part not in value:
                raise SystemExit("render_numbers: %r has no %r, so the figure cannot be read"
                                 % (path, part))
            value = value[part]
        else:
            raise SystemExit("render_numbers: %r runs into a %s, which has no %r"
                             % (path, type(value).__name__, part))
    return value


def figure(entry):
    """The live value a record contributes to the register, formatted the way it is declared."""
    spec = entry.get("figure") or {}
    document = json.load(open(os.path.join(ROOT, entry["record"]), encoding="utf-8"))
    value = resolve(document, spec.get("path", ""))
    if spec.get("format") == "count":
        value = len(value)
    else:
        value = int(value)
    return "{:,}{}".format(value, spec.get("suffix", ""))


def render(register):
    records = register["records"]
    questions = register.get("questions") or []
    lines = ["# Every number this project publishes", "",
             # What the page is, and how it is made: a reader who knows the figures are read out of
             # the records knows which of the two to trust when they disagree.
             "This page is a register, not a highlight reel. Each of the %d records in `bench/` is "
             "listed with what it measures, what it does not cover, the figure it holds now, and the "
             "guard that holds it. `scripts/render_numbers.py` renders this page from "
             "`bench/register.json` and the records themselves, so every number below is read out of "
             "the file it came from; `scripts/check_numbers.py` fails when the page stops matching "
             "them, and when a record exists that this register does not name." % len(records), "",
             "A record with an empty guard column is a record nothing checks. That column is printed "
             "empty on purpose: a measurement nobody verifies is worth knowing about, and hiding it "
             "would make this page a claim rather than an account.", "",
             "## What is measured where", "",
             "| record | what it measures | unit | figure now |",
             "| --- | --- | --- | ---: |"]
    for entry in records:
        lines.append("| `%s` | %s | %s | %s |"
                     % (entry["record"], entry["measures"], entry["unit"], figure(entry)))
    lines += ["", "## What each record covers, and what it does not", "",
              "| record | covers | does not cover | held by |",
              "| --- | --- | --- | --- |"]
    for entry in records:
        held = ", ".join("`%s`" % name for name in entry.get("held_by") or []) or "nothing"
        lines.append("| `%s` | %s | %s | %s |"
                     % (entry["record"], entry["covers"], entry["does_not_cover"], held))
    lines += ["", "## Which number answers which question", "",
              "A reader who arrives with a question rather than a record should start here. Each row "
              "names the record to open and what to look at inside it.", "",
              "| question | record | what to look at |", "| --- | --- | --- |"]
    for item in questions:
        lines.append("| %s | `%s` | %s |" % (item["question"], item["answer"], item["detail"]))
    unchecked = [entry for entry in records if not entry.get("held_by")]
    lines += ["", "## Records nothing holds", "",
              "%d of the %d records are read by a guard, or by a renderer a guard compares. The "
              "rest are listed here with what each one is and is not:"
              % (len(records) - len(unchecked), len(records)), ""]
    for entry in unchecked:
        gaps = entry["does_not_cover"]
        lines.append("* `%s` - %s. %s%s"
                     % (entry["record"], entry["measures"], gaps[:1].upper(), gaps[1:]))
    lines += ["", "A record in this last list is not a defect on its own: some of them are inputs a "
              "person reads once, and one of them is a second machine's answer kept for comparison. "
              "The defect would be leaving it off the list, which is what `scripts/check_numbers.py` "
              "exists to prevent - it refuses a `bench/` record that no entry here names.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="fail instead of writing, when the page on disk is not what this renders")
    parser.add_argument("--out", default=DOC)
    args = parser.parse_args(argv)
    register = json.load(open(REGISTER, encoding="utf-8"))
    page = render(register)
    if args.check:
        current = open(args.out, encoding="utf-8").read() if os.path.exists(args.out) else ""
        if current != page:
            print("FAIL docs/NUMBERS.md is not what bench/register.json and the records render: "
                  "re-render with `python3 scripts/render_numbers.py`", file=sys.stderr)
            return 1
        print("docs/NUMBERS.md matches the register and its records (%d record(s), %d line(s))"
              % (len(register["records"]), len(page.splitlines())))
        return 0
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import atomic_io  # noqa: E402  a killed render leaves a prefix of the page
    atomic_io.write_text(args.out, page)
    print("rendered %s from %d record(s): %d line(s)"
          % (os.path.relpath(args.out, ROOT), len(register["records"]), len(page.splitlines())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
