#!/usr/bin/env python3
"""Every step's inner timeouts must sum below its own outer cap.

The fault this exists for, in this repository on 2026-12-31: a step carried `timeout-minutes: 25` and
nothing inside it had a cap, so the outer one fired after twenty-five minutes of silence and the log
said only "timed out". The fix added inner timeouts and a comment stating that they sum to 1080 s
against the outer 1500 s - and a comment does not fail. It is true today and false the first time
someone adds a phase with a cap of its own, which is the same shape as every rule tonight that lived
in prose and nothing enforced.

So: for each step that uses inner `timeout N` commands, the step must carry `timeout-minutes`, and the
sum of the inner caps plus a margin must be strictly below the outer cap in seconds. A step with inner
caps and no outer cap fails too, because then nothing bounds the step at all.

    python3 scripts/check_workflow_timeouts.py
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "ci.yml")
MARGIN_SECONDS = 120  # room for the step's own overhead before an inner cap fires first
OUTER = re.compile(r"timeout-minutes:\s*(\d+)")
INNER = re.compile(r"\btimeout\s+(\d+)\b")


def steps(text: str) -> list:
    """(name, chunk) for each step in the workflow, split by the '- name:' lines."""
    chunks, name, body = [], "", []
    for line in text.splitlines():
        match = re.match(r"\s*-\s+name:\s*(.+)$", line)
        if match:
            if name:
                chunks.append((name.strip(), "\n".join(body)))
            name, body = match.group(1), [line]
        elif name:
            body.append(line)
    if name:
        chunks.append((name.strip(), "\n".join(body)))
    return chunks


def main() -> int:
    if not os.path.exists(WORKFLOW):
        print("CANNOT CHECK: %s does not exist, so no step's timeouts can be compared"
              % os.path.relpath(WORKFLOW, ROOT))
        return 3
    # Comments stripped: a commented-out `timeout-minutes: 25` still matches this guard's pattern, so
    # it reported an outer cap for a step that has none. The same defect as an HTML comment on a page.
    text = page_text.yaml_live(open(WORKFLOW, encoding="utf-8").read())
    examined = 0
    failures = []
    for name, chunk in steps(text):
        inner = [int(value) for value in INNER.findall(chunk)]
        if not inner:
            continue
        examined += 1
        outer_match = OUTER.search(chunk)
        if not outer_match:
            failures.append("%r runs inner timeouts (%s s) with no timeout-minutes of its own, so "
                            "nothing bounds the step" % (name, sum(inner)))
            continue
        outer = int(outer_match.group(1)) * 60
        total = sum(inner)
        if total + MARGIN_SECONDS >= outer:
            failures.append("%r: inner timeouts sum to %d s and its outer cap is %d s, so the outer "
                            "cap can fire before an inner one does and report on itself rather than "
                            "on the phase that hung. Inner total must stay %d s below the outer cap"
                            % (name, total, outer, MARGIN_SECONDS))
    if not examined:
        print("CANNOT CHECK: no step in the workflow uses inner timeouts, so there is nothing to "
              "compare - this is not a pass")
        return 3
    for failure in failures:
        print("FAIL %s" % failure)
    if failures:
        return 1
    print("%d step(s) with inner timeouts: each sums below its own outer cap by at least %d s"
          % (examined, MARGIN_SECONDS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
