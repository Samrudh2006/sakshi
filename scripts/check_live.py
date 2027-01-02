#!/usr/bin/env python3
"""What GitHub Pages serves, not what the repository says.

Every other guard reads docs/index.html from disk. That proves the repository is
self-consistent and says nothing about the page a visitor gets: a deploy that did not
happen, or happened from an older commit, leaves stale numbers on the live page while
every guard stays green.

So this fetches the served page and compares it to this checkout, figure by figure.
Three outcomes, and the middle one is the point:

  ok          the served page matches this checkout
  stale       the served page is an older committed version of docs/index.html and a
              figure changed between it and this checkout - exit 1
  unverified  the served page matches no committed revision, or the fetch failed - exit 3,
              with the reason printed. It said "exit 0" here for as long as the code has
              returned 3: every branch that prints unverified returns 3, and live.yml retries
              that for ten minutes rather than failing. A docstring that contradicts the code
              is how a reader learns to treat a cannot-decide as a pass.

A deploy takes about a minute, and CI runs about a minute after a push, so a page
that differs is usually a page that has not finished deploying. The window is five
minutes, not two, because it was two on 2026-12-28 and this guard went red twice that
day on pushes that were merely queued behind other Pages deploys: a deploy backlog is
not a stale page, and a guard that cannot tell them apart teaches people to ignore it. The guard polls for
--wait seconds (default 300) before it calls that stale, because a build that goes
red on every push that touches the page teaches everyone to ignore the build.

A guard that goes red while Pages is mid-deploy teaches everyone to ignore it, and a
guard that cannot fetch anything is not a matching page, so those two are reported
rather than failed.

    python3 scripts/check_live.py
    python3 scripts/check_live.py --url http://localhost:8000/index.html
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
LIVE = "https://samrudh2006.github.io/sakshi/"
HISTORY = 25


def text_of(html: str) -> str:
    """The words a reader sees: no script, no style, no tags, no whitespace runs."""
    body = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", html)
    body = re.sub(r"(?s)<!--.*?-->", " ", body)
    body = re.sub(r"(?s)<[^>]+>", " ", body)
    body = body.replace("&nbsp;", " ").replace("&middot;", "·").replace("&amp;", "&")
    return re.sub(r"\s+", " ", body).strip()


def figures(text: str) -> list:
    """Every number the page states, in order, as a multiset a reader can diff.

    Numbers of one digit are dropped: they are list markers and nav labels, not
    measurements, and including them turns every markup change into a figure change.
    """
    found = re.findall(r"\d[\d,.]*\s?%?", text)
    return [f.strip() for f in found if len(re.sub(r"\D", "", f)) >= 2]


def fetch(url: str, timeout: int = 20) -> str:
    # Ask the CDN for a fresh copy. Without these headers a cache in front of the
    # runner can answer with the page as it was minutes ago, and the guard then
    # reports a stale deploy that is not stale - a false alarm that teaches
    # everyone to ignore it.
    request = urllib.request.Request(url, headers={
        "User-Agent": "sakshi-check-live",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8", "replace")


def revisions(limit: int = HISTORY) -> list:
    out = subprocess.run(["git", "-C", ROOT, "log", "-n", str(limit), "--format=%h", "--",
                          "docs/index.html"], capture_output=True, encoding="utf-8", errors="replace")
    return out.stdout.split() if out.returncode == 0 else []


def at_revision(rev: str) -> str:
    """The page at a revision, decoded as UTF-8 whatever the machine's locale is.

    This used text=True, which decodes with the locale: on Windows that is cp1252, the page carries a
    Telugu word in its header, and the decode raised inside subprocess's reader thread. The guard then
    crashed with a TypeError three frames later and exited 1, which reads as "the served page is
    wrong" when the truth was "I could not read the revision". Every subprocess that returns page text
    in this repository now names its encoding; this one is where it cost a red Windows leg.
    """
    out = subprocess.run(["git", "-C", ROOT, "show", "%s:docs/index.html" % rev],
                         capture_output=True, encoding="utf-8", errors="replace")
    return out.stdout if out.returncode == 0 else ""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="compare the served page to this checkout")
    parser.add_argument("--url", default=LIVE)
    parser.add_argument("--wait", type=int, default=300,
                        help="seconds to keep polling while a deploy is in flight (default 120)")
    args = parser.parse_args(argv)

    try:
        served = fetch(args.url)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        # Cannot decide, and says so with the code that means it: 1 would accuse the deploy of
        # being wrong when the probe never looked, and 0 would call an outage a verified match.
        print("unverified: could not fetch %s (%s)" % (args.url, exc))
        return 3

    committed = open(PAGE, encoding="utf-8").read()
    deadline = time.time() + max(0, args.wait)
    while text_of(served) != text_of(committed) and time.time() < deadline:
        time.sleep(15)
        try:
            served = fetch(args.url)
        except (urllib.error.URLError, OSError, ValueError):
            break
    if text_of(served) == text_of(committed):
        print("the served page matches this checkout (%d figures compared)"
              % len(figures(text_of(committed))))
        return 0

    served_text = text_of(served)
    head = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"],
                          capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
    for rev in revisions():
        text = at_revision(rev)
        if not text:
            # A revision that cannot be read is not a revision that disagrees: say so rather than
            # comparing against nothing, which raised here and exited 1 as though the page were wrong.
            print("unverified: could not read docs/index.html at %s, so the served page could not be "
                  "compared with it" % rev)
            return 3
        if text_of(text) != served_text:
            continue
        served_figures = figures(served_text)
        wanted = figures(text_of(committed))
        if served_figures == wanted:
            print("unverified: Pages is serving docs/index.html from %s, and no figure "
                  "changed between it and this checkout (%s)" % (rev, head))
            return 3
        # Before calling this a stale deploy, ask once more past the cache: a
        # query string is a different cache key, and Pages serves the same page for it.
        try:
            retry = fetch(args.url + ("&" if "?" in args.url else "?") + "v=" + head)
        except (urllib.error.URLError, OSError, ValueError):
            retry = ""
        if retry and text_of(retry) == text_of(committed):
            print("the served page matches this checkout (%d figures compared, read past a "
                  "cache)" % len(figures(text_of(committed))))
            return 0
        missing = [f for f in wanted if f not in served_figures]
        extra = [f for f in served_figures if f not in wanted]
        print("FAIL the served page is stale: it is docs/index.html from %s, this checkout "
              "is %s" % (rev, head))
        if missing:
            print("     figures this checkout states that the served page does not: %s"
                  % ", ".join(missing[:8]))
        if extra:
            print("     figures the served page states that this checkout does not: %s"
                  % ", ".join(extra[:8]))
        return 1

    print("unverified: the served page matches no committed revision of docs/index.html in "
          "the last %d (Pages is probably still deploying)" % HISTORY)
    return 3


if __name__ == "__main__":
    sys.exit(main())
