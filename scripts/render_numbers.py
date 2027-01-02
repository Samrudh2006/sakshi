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


def render_sweep(record):
    """The section bench/cannot-decide.json measures: what each guard returns with no instrument.

    Nothing here is classified by hand. A guard is shown for a condition when its result there
    differs from its result with nothing removed, or when it returned 3: those are the runs where
    the guard said something about the instrument. A guard that returned the same code in both is
    printed as a count and not claimed either way - this sweep cannot tell a guard that does not
    need the instrument from one that quietly passed without it.
    """
    rows = record["rows"]
    conditions = [c for c in record["conditions"] if c != "baseline"]
    baseline = {(r["guard"]): r for r in rows if r["condition"] == "baseline"}
    lines = ["## What each guard returns when its instrument is missing", "",
             "A guard that cannot look must return 3, cannot-decide; only a guard that looked and "
             "found the fault is red. This is measured, not assumed: `bench/sweep_instruments.py` runs "
             "every guard with nothing removed and then with each external instrument taken away - "
             "%s - on %s, %d guard(s), %d second cap per run, %d run(s)."
             % (", ".join("**%s**" % c for c in conditions), record.get("cpu", "an unrecorded machine"),
                len(record["guards"]), record.get("cap_seconds", 0), len(rows)), ""]
    if record.get("skipped_conditions"):
        lines += ["Conditions this machine could not run: %s."
                  % "; ".join("**%s** - %s" % (k, v) for k, v in record["skipped_conditions"].items()), ""]
    lines += ["| condition | returned 3 | returned 1 | returned 0 | did not finish | unchanged |",
              "| --- | ---: | ---: | ---: | ---: | ---: |"]
    changed_rows = []
    for condition in conditions:
        here = {r["guard"]: r for r in rows if r["condition"] == condition}
        three = red = zero = slow = same = 0
        for guard, row in here.items():
            before = baseline.get(guard, {})
            moved = (row["timed_out"] != before.get("timed_out")) or (row["rc"] != before.get("rc"))
            if row["timed_out"]:
                slow += 1
            elif row["rc"] == 3:
                three += 1
            elif row["rc"] == 1:
                red += 1
            elif row["rc"] == 0:
                zero += 1
            # Shown when the guard answered differently with the instrument gone, including the
            # case that matters most: it failed or did not finish with the instrument present and
            # passed without it, which is a green over nothing rather than a cannot-decide.
            if not row["timed_out"] and (row["rc"] == 3 or (moved and row["rc"] != 0)
                                        or (row["rc"] == 0 and before.get("timed_out"))):
                changed_rows.append((guard, condition, row))
            if not moved:
                same += 1
        lines.append("| %s | %d | %d | %d | %d | %d |" % (condition, three, red, zero, slow, same))
    lines += ["", "The runs where the guard said something about the instrument - it returned 3, or it "
              "changed its answer once the instrument was gone:", "",
              "| guard | condition | returned | what it said |", "| --- | --- | ---: | --- |"]
    for guard, condition, row in sorted(changed_rows):
        said = (row.get("cannot_decide_line") or row.get("first_line") or "").replace("|", "\\|")
        lines.append("| `%s` | %s | %d | %s |" % (guard, condition, row["rc"], said[:160]))
    # A condition that changed nothing is a result: it says no guard depends on that instrument, so
    # the condition costs nothing to keep and nothing to drop. Printed rather than left out, because
    # "this does not matter" is what a measurement is for as much as a fault is.
    quiet = [c for c in conditions
             if all(r["guard"] in {x["guard"] for x in rows if x["condition"] == c and x["rc"] == 0}
                    or r["timed_out"] or r["rc"] == 0
                    for r in rows if r["condition"] == c)]
    for condition in conditions:
        here = [r for r in rows if r["condition"] == condition]
        if all(r["timed_out"] or r["rc"] == 0 for r in here):
            lines += ["", "**%s changed nothing.** Not one guard returned a fault or a cannot-decide "
                      "with that instrument taken away, so nothing here depends on it: the condition "
                      "costs nothing to keep and nothing to drop. A measurement that answers \"this "
                      "does not matter\" is a result, not a gap in the page." % condition]
    moved_guards = sorted({g for g, _, _ in changed_rows})
    # A guard whose own message says it could not decide, and whose exit code says otherwise, is
    # named separately: the message and the code disagreeing is a fault in the guard that no single
    # run of it can show, because whichever one a reader believes, the other is wrong.
    said_cannot = [(r["guard"], r["condition"], r) for r in rows
                   if r["condition"] != "baseline" and not r["timed_out"]
                   and r.get("cannot_decide_line") and r["rc"] != 3
                   and "CANNOT" in r["cannot_decide_line"].upper()]
    passed_without = [(r["guard"], r["condition"], r) for r in rows
                      if r["condition"] != "baseline" and not r["timed_out"] and r["rc"] == 0
                      and (baseline.get(r["guard"], {}).get("timed_out")
                           or baseline.get(r["guard"], {}).get("rc") not in (0, None))]
    if said_cannot:
        lines += ["", "Guards whose own message says they could not decide, and whose exit code says "
                  "something else:", ""]
        for guard, condition, row in sorted(said_cannot):
            lines.append("* `%s` in %s returned %d and said: %s"
                         % (guard, condition, row["rc"], row["cannot_decide_line"][:160]))
    if passed_without:
        lines += ["", "Guards that failed or did not finish with the instrument present and passed "
                  "without it. \"Did not finish\" is a property of the %d second cap, not of the "
                  "guard, so each of these is one of two things and the message says which: a guard "
                  "that does not need the instrument, or a green over nothing. They are listed "
                  "rather than classified, because the difference is a judgement about the guard and "
                  "not about the run:" % record.get("cap_seconds", 0), ""]
        for guard, condition, row in sorted(passed_without):
            lines.append("* `%s` in %s returned 0 and said: %s"
                         % (guard, condition, (row.get("first_line") or "")[:160]))
    lines += ["", "A guard that returned the same code with and without the instrument is not printed: "
              "this sweep cannot tell a guard that does not need the instrument from one that passed "
              "without it, and a page that guessed between those two would be the thing this project "
              "exists not to be. %d guard(s) are named above as having answered differently."
              % len(moved_guards), ""]
    return lines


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
    sweep = os.path.join(ROOT, "bench", "cannot-decide.json")
    if os.path.exists(sweep):
        lines += render_sweep(json.load(open(sweep, encoding="utf-8")))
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
