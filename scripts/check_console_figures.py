#!/usr/bin/env python3
"""The console block on the page must carry the numbers the recorded run printed, no others.

The page shows a real `sakshi coverage` run in a panel, and check_page.py already asserts a hand-picked
list of percentages appears in both the fixture and the page. A hand-picked list is a claim about which
numbers matter, and it missed the one a reader is most likely to quote: `packets 155` was on neither
list, so changing it on the page left every guard green. The self-test found this the hard way - it
broke eight visible figures on the page and no guard rejected any of them.

So this compares the whole block against the whole fixture, token for token, in both directions. The
fixture's trailing `xN` counts are dropped: the page prints the reasons without them, and a difference
in presentation is not a difference in measurement.

    python3 scripts/check_console_figures.py
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
FIXTURE = os.path.join(ROOT, "bench", "coverage-id1-cn_packet-injection.pcap.txt")
NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")


def block(page: str) -> str:
    """The console panel: from its bar to the closing </pre>, with the markup taken out."""
    start = page.find('<div class="pbar"><span>sakshi coverage')
    if start == -1:
        return ""
    end = page.find("</pre>", start)
    if end == -1:
        return ""
    return re.sub(r"<[^>]+>", " ", page[start:end])


def tokens(text: str) -> list:
    return NUMBER.findall(text)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the console block matches the recorded run")
    parser.add_argument("--page", default="", help="check this page instead of docs/index.html")
    args = parser.parse_args(argv)
    page_path = args.page or PAGE
    if not os.path.exists(PAGE):
        print("CANNOT CHECK: %s does not exist, so the console block was not compared"
              % os.path.relpath(PAGE, ROOT))
        return 3
    if not os.path.exists(FIXTURE):
        print("CANNOT CHECK: %s is missing, so there is no recorded run to compare the page with"
              % os.path.relpath(FIXTURE, ROOT))
        return 3
    if not os.path.exists(page_path):
        print("CANNOT CHECK: %s does not exist, so there is no page to compare" % page_path)
        return 3
    page = open(page_path, encoding="utf-8").read()
    shown = block(page)
    if not shown:
        print("FAIL the page carries no console block to compare")
        return 1
    recorded = re.sub(r"\s+x\d+\b", "", open(FIXTURE, encoding="utf-8").read())
    on_page, in_fixture = tokens(shown), tokens(recorded)
    failures = []
    for number in sorted(set(on_page) - set(in_fixture)):
        failures.append("the page prints %s in the console block and the recorded run does not"
                        % number)
    for number in sorted(set(in_fixture) - set(on_page)):
        failures.append("the recorded run prints %s and the page's console block omits it" % number)
    if failures:
        for failure in failures:
            print("FAIL %s" % failure)
        print("run bench/make_coverage_fixture.py and paste its output into the panel, or fix the "
              "page to match the run")
        return 1
    print("console block matches the recorded run: %d number(s), every one on both sides, "
          "including packets %s" % (len(on_page), in_fixture[2] if len(in_fixture) > 2 else "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
