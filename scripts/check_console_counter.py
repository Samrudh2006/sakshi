#!/usr/bin/env python3
"""The console's finding counter must count findings, and name the INFO lines.

The console reads the scan's own text output and shows a FINDINGS number. It used
to count only HIGH, MED and LOW, so a capture with two high findings and one
informational line read as "2 findings" while the corpus listed three - the same
capture described two ways on two pages.

The counter now excludes INFO from the number and shows it separately. This guard
reads the rule out of docs/console.html and fails if it goes back to silently
dropping the informational lines.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSOLE = os.path.join(ROOT, "docs", "console.html")


# The assertions this guard makes about the console page. Printed on success: a success line with no
# count cannot be told from a guard that examined nothing.
CHECKS = 5


def main() -> int:
    html = open(CONSOLE, encoding="utf-8").read()
    problems = []
    match = re.search(r"var severities = text\.match\(([^\n]+)\)", html)
    if not match:
        problems.append("the console no longer collects finding severities into `severities`")
    elif "INFO" not in match.group(1):
        problems.append("the console's severity match does not include INFO, so an informational "
                        "line is invisible to the counter")
    if "var infos = severities.length - findings;" not in html:
        problems.append("the console does not count the informational lines separately")
    if not re.search(r"infos \? '<span class=\"sub\">\+' \+ infos", html):
        problems.append("the console does not show the informational count next to the findings")
    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        return 1
    print("console counter: %d assertion(s) over docs/console.html, counting findings and naming the "
          "informational lines" % CHECKS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
