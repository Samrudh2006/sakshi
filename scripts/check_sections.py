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


def shead_blocks(html):
    """Every .shead element's HTML, found by balancing div tags.

    A chart inside a section header is a grid item of that header: it renders in the
    label column (240px wide, labels around 3px) or collapses to nothing on a phone.
    That happened to three charts here and no count caught it, because a smear is
    still a visual inside the section. A regex cannot find these blocks - a lazy match
    runs past the header into the section body, which is where the charts live.
    """
    out, pos = [], 0
    opener = '<div class="shead">'
    while True:
        i = html.find(opener, pos)
        if i < 0:
            return out
        depth, j = 0, i
        while j < len(html):
            nxt_open = html.find("<div", j + 1)
            nxt_close = html.find("</div>", j + 1)
            if nxt_close < 0:
                break
            if 0 <= nxt_open < nxt_close:
                depth += 1
                j = nxt_open
            else:
                if depth == 0:
                    out.append(html[i:j + len("</div>")])
                    pos = j + len("</div>")
                    break
                depth -= 1
                j = nxt_close
    return out


def section(html, ident):
    m = re.search(r'<section id="%s">(.*?)</section>' % re.escape(ident), html, re.S)
    return m.group(1) if m else None


def main():
    html = PAGE.read_text(encoding="utf-8")
    failures = []
    checked = 0
    for ident, what in (("accounting", "a table or chart"),
                        ("coverage", "a chart"),
                        ("mechanisms", "a chart"),
                        ("measured", "an image or table")):
        checked += 1
        body = section(html, ident)
        if body is None:
            failures.append(f"section #{ident} is gone")
            continue
        if not VISUAL.search(body):
            failures.append(f"section #{ident} claims {what} and contains none")
    heads = shead_blocks(html)
    checked += len(heads)
    for head in heads:
        if VISUAL.search(head):
            failures.append("a visual sits inside .shead, where it renders as a grid item")
            break
    if not re.search(r'<source[^>]+media="\(max-width: ?700px\)"', html):
        failures.append("the report figure has no phone-width source")
    if "white-space:pre;overflow-x:auto" not in html:
        failures.append("the install box lost its scroll rule")
    for marker in ("<!--build:start-->", "<!--mechchart:start-->"):
        checked += 1
        if marker not in html:
            failures.append(f"{marker} is gone")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        return 1
    print("sections carry the drawings the page claims: %d check(s) over 4 named section(s), "
          "%d header block(s), the phone-width source and 2 build markers" % (checked, len(heads)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
