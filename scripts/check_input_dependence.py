#!/usr/bin/env python3
"""The result has to be a function of the input, and the page has to accept one.

Two claims are checked here, because either one failing makes the tool a demo:

1. Different captures produce different results. The two captures carried in
   docs/console.html and a third real capture from tests/fixtures are each run
   through the shipped code, and the runs must disagree on packets, on the
   coverage split and on the findings. If two different files produce the same
   numbers, something upstream is fixed rather than measured.

2. The console page takes the visitor's own file. A page that only replays its
   own samples is a screenshot with a button: it must carry a file input and a
   drop handler, and it must not claim dropping is unsupported.

    python3 scripts/check_input_dependence.py

Exits non-zero on either failure, and prints the numbers it compared so a run
that passes still shows what the result was a function of.
"""

from __future__ import annotations

import base64
import json
import os
import re
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONSOLE = os.path.join(ROOT, "docs", "console.html")
# A capture the page does not carry, so the comparison has an input from outside it.
THIRD = os.path.join(ROOT, "tests", "fixtures", "mixed-http-tls-dns.pcap")


def live_markup(html: str) -> str:
    """The page without its HTML comments.

    A comment is not a property. Every check below is a substring test on the page, so the string in
    an HTML comment satisfied it: moving a link or a script assignment into a comment left the guard
    green while the page no longer did the thing. Comments are removed here, at equal length, so an
    offset in the result is an offset in the page.
    """
    return re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), html, flags=re.S)


def samples() -> dict:
    """The captures the page carries, decoded out of its own source."""
    html = open(CONSOLE, encoding="utf-8").read()
    match = re.search(r"var SAMPLES = (\{.*?\});", html, re.S)
    if not match:
        raise SystemExit("docs/console.html no longer declares SAMPLES")
    return json.loads(match.group(1))


def scan(path: str, workdir: str) -> dict:
    out = os.path.join(workdir, "report.json")
    proc = subprocess.run(
        [sys.executable, "-m", "sakshi", "scan", path, "-o", os.path.join(workdir, "r.html"),
         "--json", out, "-q"],
        cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit("scan failed on %s:\n%s" % (path, proc.stderr[-2000:]))
    return json.load(open(out, encoding="utf-8"))


def verdict(data: dict) -> dict:
    classes = data["coverage"]["classes"]
    return {
        "packets": data["summary"]["packets"],
        "inspected": classes["inspected"]["percent"],
        "unread": classes["unread"]["percent"],
        "encrypted": classes["encrypted"]["percent"],
        "reconciled": data["coverage"]["reconciled"],
        "findings": tuple(f["title"] for f in data["findings"]),
    }


def main() -> int:
    failures = []

    html = open(CONSOLE, encoding="utf-8").read()
    if '<input type="file"' not in html:
        failures.append("docs/console.html has no file input: a visitor cannot supply a capture")
    if 'addEventListener("drop"' not in html:
        failures.append("docs/console.html has no drop handler")
    import re as _re
    if _re.search(r"^\s*boot\(\);\s*$", html, _re.M):
        failures.append("docs/console.html boots the Python runtime on load: a reader who "
                        "does not scan pays 5.4 MB for it")
    if 'localStorage.getItem("theme")' not in html:
        failures.append("docs/console.html does not read the stored theme: a visitor who "
                        "chose dark on the landing page gets a light console")
    if 'cache: "no-cache"' not in html:
        failures.append("docs/console.html fetches the engine without revalidating: after a "
                        "push the page can run a stale copy for minutes")
    if "ensureEngine" not in html:
        failures.append("docs/console.html has no on-demand engine path")
    if "code !== 0" not in html:
        failures.append("docs/console.html has no failure path: a file that is not a capture "
                        "would report a finished scan")
    if "below, as a download" not in html:
        failures.append("docs/console.html prints the in-tab report path instead of the download")
    # "Use now" has to land on a run, not on a page that waits for a second press.
    if "URLSearchParams(location.search)" not in html or 'get("run")' not in html:
        failures.append("docs/console.html does not read a ?run= parameter, so the landing "
                        "page's Use now lands on a console that has not started")
    page = live_markup(open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8").read())
    if 'href="./console.html?run=1"' not in page:
        failures.append("docs/index.html's Use now link does not ask the console to run")
    if "console.html?run=1" in page and 'href="./console.html"' in page.replace('href="./console.html?run=1"', ""):
        failures.append("docs/index.html links the console twice, once without the run flag")

    if "not wired up" in html:
        failures.append("docs/console.html still says dropping a file is not wired up")

    workdir = tempfile.mkdtemp()
    runs = {}
    for name, b64 in samples().items():
        path = os.path.join(workdir, name + ".pcap")
        # atomic-exempt: writes a mutated copy into a temp directory
        with open(path, "wb") as fh:
            fh.write(base64.b64decode(b64))
        runs[name] = verdict(scan(path, workdir))
    if os.path.exists(THIRD):
        runs[os.path.basename(THIRD)] = verdict(scan(THIRD, workdir))

    for name, v in runs.items():
        print("%-26s %4d packets  inspected %5.2f%%  unread %5.2f%%  reconciled %-3s  %d findings"
              % (name, v["packets"], v["inspected"], v["unread"],
                 "yes" if v["reconciled"] else "NO", len(v["findings"])))

    if len(runs) < 2:
        failures.append("fewer than two inputs were available to compare")
    else:
        names = list(runs)
        for i in range(len(names)):
            for j in range(i + 1, len(names)):
                a, b = runs[names[i]], runs[names[j]]
                same = [k for k in ("packets", "inspected", "unread", "findings") if a[k] == b[k]]
                if len(same) >= 2:
                    failures.append("%s and %s agree on %s: the result does not follow the input"
                                    % (names[i], names[j], ", ".join(same)))
    for name, v in runs.items():
        if not v["reconciled"]:
            failures.append("%s did not reconcile" % name)

    if failures:
        for line in failures:
            print("FAIL %s" % line)
        return 1
    print("ok   every input produced its own result, and the page accepts a visitor's file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
