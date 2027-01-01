#!/usr/bin/env python3
"""The captures the in-browser console offers must be the captures the tests run.

docs/console.html carries its sample captures as base64 so a visitor can scan one with no
download and no key. Those bytes are the whole demo: if they drift from tests/fixtures, the
console is demonstrating a file nothing tests, and the numbers it prints are about a capture
no guard has ever looked at.

This decodes each sample and compares its sha256 with the fixture of the same name. It also
requires the console to load its analyser from ./engine/, the copy that
scripts/check_engine_sync.py compares with sakshi/ byte for byte.
"""
import base64
import hashlib
import pathlib
import re
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONSOLE = ROOT / "docs" / "console.html"
FIXTURES = ROOT / "tests" / "fixtures"


def main():
    page = page_text.read(str(CONSOLE))
    block = re.search(r"var SAMPLES = \{(.*?)\n", page, re.S)
    if not block:
        print("FAIL docs/console.html has no SAMPLES block")
        return 1
    samples = re.findall(r'"([a-z0-9._-]+)"\s*:\s*"([A-Za-z0-9+/=]+)"', block.group(1))
    if not samples:
        print("FAIL the SAMPLES block lists no capture")
        return 1
    failures = 0
    for name, payload in samples:
        try:
            raw = base64.b64decode(payload, validate=True)
        except Exception as exc:
            print("FAIL %s is not valid base64: %s" % (name, exc))
            failures += 1
            continue
        fixture = FIXTURES / (name + ".pcap")
        if not fixture.exists():
            fixture = FIXTURES / (name + ".pcapng")
        if not fixture.exists():
            print("FAIL %s is offered in the console but no fixture of that name exists" % name)
            failures += 1
            continue
        wanted = hashlib.sha256(fixture.read_bytes()).hexdigest()
        got = hashlib.sha256(raw).hexdigest()
        if got != wanted:
            print("FAIL %s: the console carries %s bytes (%s...), the fixture is %s..."
                  % (name, len(raw), got[:12], wanted[:12]))
            failures += 1
    # "The scan runs here, in this tab, on the bytes you gave it. Nothing is uploaded." The
    # only network call the console is allowed is a GET of an engine module from ./engine/,
    # so an upload cannot exist without this failing first.
    for forbidden in ("FormData", "sendBeacon", "XMLHttpRequest", "method: \"POST\"",
                      "method: 'POST'", "method: \"PUT\""):
        if forbidden in page:
            print("FAIL docs/console.html uses %s, and the page says nothing is uploaded"
                  % forbidden)
            failures += 1
    for call in re.findall(r"fetch\((.{0,60})", page):
        if "ENGINE_BASE" not in call:
            print("FAIL docs/console.html fetches something other than an engine module: %r"
                  % call[:40])
            failures += 1
    # The page says that offline it still reads and the scan cannot start. That has to be a
    # message a visitor can act on, not a JavaScript symbol: the failure path names the CDN and
    # gives the command line. Verified in a browser with the CDN blocked.
    for phrase in ("could not be loaded from its CDN", "scan the file from the command line"):
        if phrase not in page:
            print("FAIL docs/console.html no longer tells a visitor what to do when the runtime "
                  "cannot load: %r is missing" % phrase)
            failures += 1
    # the stated ceiling and the code's own limit must be the same number
    limit = re.search(r"var limit = (\d+) \* 1024 \* 1024;", page)
    if not limit:
        print("FAIL docs/console.html has no size limit")
        failures += 1
    else:
        stated = re.search(r"refuses anything over (\d+) MB", page)
        if not stated:
            print("FAIL docs/console.html states no ceiling while enforcing %s MB" % limit.group(1))
            failures += 1
        elif stated.group(1) != limit.group(1):
            print("FAIL the page says it refuses over %s MB; the code refuses over %s MB"
                  % (stated.group(1), limit.group(1)))
            failures += 1
    if './engine/' not in page:
        print("FAIL the console does not load its analyser from ./engine/")
        failures += 1
    if failures:
        return 1
    print("console samples match the fixtures byte for byte (%d captures), and the analyser "
          "comes from ./engine/" % len(samples))
    return 0


if __name__ == "__main__":
    sys.exit(main())
