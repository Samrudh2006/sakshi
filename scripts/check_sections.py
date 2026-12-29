#!/usr/bin/env python3
"""Fail when a section that the page claims carries a drawing no longer carries one.

Three lanes on this job have pushed a commit whose message described a change the
artifact did not contain: an edit script matched nothing, exited non-zero, and the
chain committed anyway. "The commit landed" is not evidence; the built file is.

This parses docs/index.html section by section and asserts, in the artifact itself,
the drawings and mechanisms the page claims to have.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
VISUAL = re.compile(r"<(svg|img|table|picture)\b", re.I)


def section(html, ident):
    m = re.search(r'<section id="%s">(.*?)</section>' % re.escape(ident), html, re.S)
    return m.group(1) if m else None


def main():
    html = PAGE.read_text(encoding="utf-8")
    failures = []
    for ident, what in (("accounting", "a table or chart"),
                        ("coverage", "a chart"),
                        ("mechanisms", "a chart"),
                        ("measured", "an image or table")):
        body = section(html, ident)
        if body is None:
            failures.append(f"section #{ident} is gone")
            continue
        if not VISUAL.search(body):
            failures.append(f"section #{ident} claims {what} and contains none")
    if not re.search(r'<source[^>]+media="\(max-width: ?700px\)"', html):
        failures.append("the report figure has no phone-width source")
    if "white-space:pre;overflow-x:auto" not in html:
        failures.append("the install box lost its scroll rule")
    for marker in ("<!--build:start-->", "<!--mechchart:start-->"):
        if marker not in html:
            failures.append(f"{marker} is gone")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        return 1
    print("sections carry the drawings the page claims: accounting, coverage, mechanisms, measured")
    return 0


if __name__ == "__main__":
    sys.exit(main())
