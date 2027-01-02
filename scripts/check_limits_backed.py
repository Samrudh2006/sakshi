#!/usr/bin/env python3
"""Every limit the README states must name the test or guard that makes it true.

The limits section used to be six sentences and nothing behind them, and three of those
sentences had stopped being true while the tests for the protocols they denied were passing
in the same repository. That is the failure this exists for: prose drifts away from the code
without anyone deciding to lie, and a reader has no way to tell an old sentence from a
current one.

So each limit names the narrowest thing that would go red if it stopped being true, and this
fails when a named test stops existing or a named script disappears. A limit with no test yet
says `untested` and says what a test would have to do; the count is held by MAX_UNTESTED, so
the direction is recorded in a commit rather than in good intentions.

It proves the named test exists. It does not prove the named test asserts anything - a test
can exist, be named correctly and pass vacuously. The defence is naming the narrowest test and
reading its assertion when the row is added, which is a human step.

    python3 scripts/check_limits_backed.py
    python3 scripts/check_limits_backed.py --self-test
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
HEADING = "## What this does not claim"
MARKER = "**How each of these is checked.**"

# Limits that have no test yet. Lowered by a commit as each test lands, never raised
# without a commit that says why. Printed on every run: a count that is printed and
# never enforced is the decoration this guard exists to remove.
MAX_UNTESTED = 0  # adoption 2026-12-30. It went 2 -> 1 when check_method_thresholds.py
# landed, and 1 -> 0 when the RDP test landed. Raise it only with a commit that says why.

BULLET = re.compile(r"^- (.+)$", re.M)
ROW = re.compile(r"^\| ([^|]+) \| ([^|]+) \|$", re.M)
IDENT = re.compile(r"`([^`]+)`")


def suite_text() -> str:
    """Every test module in the repository, as one string to look a name up in."""
    parts = []
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py"))):
        with open(path, encoding="utf-8") as fh:
            parts.append(fh.read())
    return "\n".join(parts)


def rows(readme: str):
    """The evidence table's rows, as (limit, held-by) pairs, header row dropped."""
    start = readme.find(HEADING)
    if start < 0:
        return None
    end = readme.find("\n## ", start + len(HEADING))
    section = readme[start:end if end >= 0 else len(readme)]
    at = section.find(MARKER)
    if at < 0:
        return None
    table = section[at:]
    found = ROW.findall(table)
    return [r for r in found
            if r[0].strip().lower() != "limit"
            and not set(r[0].strip()) <= set("-: ")]


def limits(readme: str) -> list:
    start = readme.find(HEADING)
    end = readme.find("\n## ", start + len(HEADING))
    section = readme[start:end if end >= 0 else len(readme)]
    at = section.find(MARKER)
    body = section[:at] if at >= 0 else section
    return BULLET.findall(body)


def problems(readme: str, tests: str) -> list:
    out = []
    if HEADING not in readme:
        return ["the README has no %r section" % HEADING]
    table = rows(readme)
    if table is None:
        return ["the limits section does not map each limit to its evidence (%r)" % MARKER]
    claims = limits(readme)
    if not claims:
        return ["the limits section has no bullets"]
    if len(table) < len(claims):
        out.append("%d limits but %d rows in the evidence table" % (len(claims), len(table)))
    kinds = {"gap": 0, "boundary": 0}
    untested = 0
    for limit, evidence in table:
        # Two kinds of limit, and a row must say which: a boundary is a property of a passive
        # capture or of this tool's stance, and a gap is work not done yet. They are answered
        # differently, so a table that does not say which is a table a reader has to guess at.
        found = [word for word in kinds if word in limit.lower()]
        if len(found) != 1:
            out.append("%r says %s, so a reader cannot tell a boundary from a gap"
                       % (limit.strip()[:70], "neither kind" if not found else "both kinds"))
        else:
            kinds[found[0]] += 1
        cell = evidence.strip()
        if cell.lower().startswith("untested"):
            # An untested row says what a test would have to do. Its text may name a file
            # that is not evidence yet, which is the point of the row, so it is not
            # resolved here - the count is what holds it.
            untested += 1
            if len(cell) <= len("untested - "):
                out.append("the untested row for %r does not say what a test would have to do"
                           % limit.strip()[:60])
            continue
        names = IDENT.findall(cell)
        if not names:
            out.append("the row for %r names no identifier and is not marked untested"
                       % limit.strip()[:60])
        for name in names:
            if name.startswith("test_"):
                if ("def %s(" % name) not in tests:
                    out.append("the table names %s, which is not in the test suite" % name)
            elif name.endswith(".py"):
                if not os.path.exists(os.path.join(ROOT, name)):
                    out.append("the table names %s, which does not exist" % name)
            else:
                out.append("the row for %r names %r, which is neither a test nor a script"
                           % (limit.strip()[:60], name))
    if untested > MAX_UNTESTED:
        out.append("%d limits are untested, over the recorded maximum of %d" % (untested, MAX_UNTESTED))
    return out


def counts(readme: str) -> str:
    table = rows(readme) or []
    untested = sum(1 for _l, e in table if e.strip().lower().startswith("untested"))
    gaps = sum(1 for limit, _e in table if "gap" in limit.lower())
    boundaries = sum(1 for limit, _e in table if "boundary" in limit.lower())
    return ("limits: %d claims, %d held, %d untested (max %d), %d gap(s) and %d boundary(ies)"
            % (len(limits(readme)), len(table) - untested, untested, MAX_UNTESTED,
               gaps, boundaries))


def self_test(readme: str, tests: str) -> int:
    """The committed text must pass, and each branch must be shown rejecting a break.

    Three mutations because there are three branches: a test that does not exist, a script
    that does not exist, and an untested count over the maximum. A branch nobody has made
    fail is a branch that has not been written. Each rejection prints its reason, because
    "it failed" and "it failed because the name was missing" are different facts.
    """
    committed = problems(readme, tests)
    if committed:
        print("self-test: the committed README does not pass: %s" % "; ".join(committed))
        return 1
    held_cells = [e for _l, e in (rows(readme) or [])
                  if not e.strip().lower().startswith("untested")]
    named = re.search(r"`(test_[A-Za-z0-9_]+)`", "\n".join(held_cells))
    if not named:
        print("self-test: no test is named in the table, so the test branch cannot be exercised")
        return 1
    broken = readme.replace("`%s`" % named.group(1), "`test_a_test_that_does_not_exist`", 1)
    found = problems(broken, tests)
    if not found:
        print("self-test: a named test that does not exist was accepted")
        return 1
    print("self-test: a missing test is rejected - %s" % found[0])

    script = re.search(r"`(scripts/[A-Za-z0-9_]+\.py)`", "\n".join(held_cells))
    if not script:
        print("self-test: no script is named in the table, so the script branch cannot be exercised")
        return 1
    broken = readme.replace("`%s`" % script.group(1), "`scripts/check_nothing.py`", 1)
    found = problems(broken, tests)
    if not found:
        print("self-test: a named script that does not exist was accepted")
        return 1
    print("self-test: a missing script is rejected - %s" % found[0])

    table = rows(readme) or []
    held = [i for i, (_l, e) in enumerate(table) if not e.strip().lower().startswith("untested")]
    if not held:
        print("self-test: no held row exists, so the ratchet branch cannot be exercised")
        return 1
    lines = readme.split("\n")
    for index in held[:MAX_UNTESTED + 1]:
        for n, line in enumerate(lines):
            if line.startswith("| %s |" % table[index][0].strip()):
                lines[n] = line.replace(table[index][1], " untested - a limit with no test ")
                break
    found = problems("\n".join(lines), tests)
    if not found:
        print("self-test: an untested count over the maximum was accepted")
        return 1
    print("self-test: an untested count over the maximum is rejected - %s" % found[0])

    bare = readme.replace("| " + table[held[0]][1] + " |", "| untested - |", 1)
    found = problems(bare, tests)
    if not found:
        print("self-test: an untested row that says nothing about what a test would do was accepted")
        return 1
    print("self-test: an untested row with no description is rejected - %s" % found[0])
    print("self-test: the mapping passes, and a missing test, a missing script, an over-max "
          "count and an empty untested row all fail")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    with open(README, encoding="utf-8") as fh:
        readme = fh.read()
    tests = suite_text()
    if args.self_test:
        return self_test(readme, tests)
    found = problems(readme, tests)
    if found:
        print("\n".join(found))
        return 1
    print(counts(readme))
    return 0


if __name__ == "__main__":
    sys.exit(main())
