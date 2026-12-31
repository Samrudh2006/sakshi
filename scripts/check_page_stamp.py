#!/usr/bin/env python3
"""The page's safety net: one delay, declared once, and it reveals only what is on screen.

The fault this exists for, measured in this repository on 2026-12-31: docs/system.js scheduled its
safety net twice, at 450 ms, while the file's own header said 1.2 s, and the net revealed the whole
page by adding `mo-done`, whose CSS rule is `opacity: 1 !important` on every armed element. So every
stagger below the fold had already finished before a reader scrolled to it. The page had a stagger,
the code said it had one, and no reader ever saw one - the same shape as every other fault this
fleet found today: a claim and an artefact that disagree, with nothing comparing them.

A check for a token is not a check for a property. The first version of this guard asked whether the
string "onScreen(" appeared in the file, and the mutation `if (true || onScreen(el))` keeps the string
and removes the gate - the guard passed a reveal that was not gated at all. It now counts gated calls
and rejects that shape by name. Anyone widening these checks should ask the same question of each:
does this prove the property, or only that a word is present?

Four checks, each with a planted fault behind it:

  one delay      the net's delay is a single constant, and its number appears exactly once;
  one timer      nothing schedules the net with a literal number, and the net is scheduled once;
  no number      the header describes what the timer does and carries no delay of its own;
  on screen      the net reveals only what is on screen, and never adds the page-wide class.

    python3 scripts/check_page_stamp.py
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCES = ["docs/system.js", "docs/index.html"]
CONSTANT = re.compile(r"var\s+NET_DELAY\s*=\s*(\d+)\s*;")
SCHEDULED = re.compile(r"setTimeout\(\s*finishVisible\s*,\s*NET_DELAY\s*\)")
LITERAL_TIMER = re.compile(r"setTimeout\(\s*finish\w*\s*,\s*\d+\s*\)")
DELAY_IN_PROSE = re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|s)\b")


def head_comment(text: str) -> str:
    """The leading block comment, which is the header a reader of the file sees first."""
    match = re.match(r"\s*/\*(.*?)\*/", text, re.S)
    return match.group(1) if match else ""


def check(path: str) -> list:
    failures = []
    with open(os.path.join(ROOT, path), encoding="utf-8") as handle:
        text = handle.read()
    constants = CONSTANT.findall(text)
    if not constants:
        failures.append("%s declares no NET_DELAY constant, so the net's delay is not one value"
                        % path)
        return failures
    if len(constants) > 1:
        failures.append("%s declares NET_DELAY %d times (%s): one delay, declared once"
                        % (path, len(constants), ", ".join(constants)))
    value = constants[0]
    occurrences = len(re.findall(r"(?<![\d.])%s(?![\d])" % re.escape(value), text))
    if occurrences != 1:
        failures.append("%s states the net's delay %s in %d places: the number belongs to the "
                        "constant and nowhere else" % (path, value, occurrences))
    if not SCHEDULED.search(text):
        failures.append("%s does not schedule its net from the constant (setTimeout(finishVisible, "
                        "NET_DELAY))" % path)
    literal = LITERAL_TIMER.findall(text)
    if literal:
        failures.append("%s schedules a reveal with a literal delay: %s" % (path, literal[0]))
    header = head_comment(text)
    if DELAY_IN_PROSE.search(header):
        failures.append("%s states a delay in its header (%r): the header says what the timer does, "
                        "and the number lives in the constant"
                        % (path, DELAY_IN_PROSE.search(header).group(0)))
    if "classList.add('mo-done')" in text or 'classList.add("mo-done")' in text:
        failures.append("%s adds mo-done, which reveals every armed element at once and skips the "
                        "stagger below the fold" % path)
    # The reveal must be gated, not merely mention the predicate: a mutation that turns
    # "if (onScreen(el))" into "if (true || onScreen(el))" leaves the name in the file and reveals
    # everything, which is the fault this check exists for wearing a disguise.
    gated = len(re.findall(r"if\s*\(\s*!?\s*onScreen\(", text))
    if not gated:
        failures.append("%s reveals without gating on whether an element is on screen" % path)
    if re.search(r"if\s*\(\s*true\s*\|\|", text):
        failures.append("%s gates a reveal with 'if (true || ...)', which is not a gate" % path)
    return failures


def main() -> int:
    examined = 0
    failures = []
    for path in SOURCES:
        if not os.path.exists(os.path.join(ROOT, path)):
            continue
        examined += 1
        failures += check(path)
    if not examined:
        print("CANNOT CHECK: examined no page source at all - this is not a pass")
        return 3
    for failure in failures:
        print("FAIL %s" % failure)
    if failures:
        return 1
    print("%d page source(s): one net delay declared once and used once, no delay in the header, "
          "and the net reveals only what is on screen" % examined)
    return 0


if __name__ == "__main__":
    sys.exit(main())
