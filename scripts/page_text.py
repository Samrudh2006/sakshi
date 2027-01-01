#!/usr/bin/env python3
"""The page as a reader sees it: HTML comments removed, at equal length.

Every guard that decides by "is this string on the page" was satisfied by the string inside an HTML
comment - the Use-now link, the console's engine assignment, and any claim a guard looks for. A
comment is not a property: it is invisible to a reader and to a browser, and it satisfies every text
search. Two guards were fixed one at a time before this module existed; it is here so the next one
does not have to be found the same way.

Removal keeps the length, so an offset in the result is an offset in the page.
"""
from __future__ import annotations

import re

COMMENT = re.compile(r"<!--.*?-->", re.S)


def live_markup(html: str) -> str:
    """The page with its HTML comments blanked out."""
    return COMMENT.sub(lambda match: " " * len(match.group(0)), html)


def yaml_live(text: str) -> str:
    """The workflow as the runner reads it: comment lines and trailing comments removed.

    Same defect as an HTML comment: a commented-out `run:` line still contains the command it used to
    run, so a guard searching the workflow's text for that command stayed green while the step did
    nothing. Only comments at a line start or after whitespace are stripped, so a `#` inside a value
    (a URL fragment, a shell parameter) is left alone.
    """
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            out.append("")
            continue
        cut = re.search(r"\s#", line)
        out.append(line[:cut.start()] if cut else line)
    return "\n".join(out)


def read(path: str) -> str:
    """Read a page from disk and return its live markup."""
    with open(path, encoding="utf-8") as handle:
        return live_markup(handle.read())
