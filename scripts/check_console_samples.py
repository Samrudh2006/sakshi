#!/usr/bin/env python3
"""The console's samples must be the captures the repository measured.

The console carries its sample captures base64-encoded inside docs/console.html, so
a visitor can press one button with no download, no account and no key. That copy is
a second home for a file that also lives in tests/fixtures, and a second home is a
place to drift: re-measure a capture, re-encode the console from an older file, and
the demo shows a run nobody can reproduce from the repository.

This guard decodes every sample in the picker, hashes it, and requires the bytes to
be the fixture of the same name. It also requires every industrial fixture to be in
the picker, and the packet count in each option's label to be the capture's real
packet count, so the line under the button is not a remembered number.

    python3 scripts/check_console_samples.py
    python3 scripts/check_console_samples.py --console /tmp/console.html
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from sakshi.capture import read_capture  # noqa: E402

CONSOLE = os.path.join(ROOT, "docs", "console.html")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
INDUSTRIAL = ["modbus-write.pcap", "s7comm-download-db1.pcap", "iec104-interrogation.pcap",
              "dnp3-select-operate.pcap", "bacnet-array-elements.pcap",
              "opcua-securitypolicy-none.pcap"]


def samples(markup: str) -> dict:
    start = markup.index("var SAMPLES")
    end = markup.index("};", start)
    block = markup[start:end]
    return {m.group(1): m.group(2)
            for m in re.finditer(r'"([^"]+)"\s*:\s*"([A-Za-z0-9+/=]*)"', block)}


def labels(markup: str) -> dict:
    return {m.group(1): m.group(2)
            for m in re.finditer(r'<option value="([^"]+)">([^<]*)</option>', markup)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--console", default=CONSOLE)
    args = parser.parse_args(argv)

    if not os.path.exists(args.console):
        print("check_console_samples: %s is missing" % args.console, file=sys.stderr)
        return 1
    markup = open(args.console, encoding="utf-8").read()
    try:
        carried = samples(markup)
    except ValueError:
        print("check_console_samples: no SAMPLES map in the console", file=sys.stderr)
        return 1
    shown = labels(markup)
    problems = []
    checked = 0

    for key, b64 in sorted(carried.items()):
        fixture = os.path.join(FIXTURES, key + ".pcap")
        if not os.path.exists(fixture):
            problems.append("%s: the console carries it but tests/fixtures/%s.pcap does not"
                            % (key, key))
            continue
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception as exc:  # noqa: BLE001 - any decode failure is the finding
            problems.append("%s: the carried sample does not decode (%s)" % (key, exc))
            continue
        checked += 1
        want = hashlib.sha256(open(fixture, "rb").read()).hexdigest()
        got = hashlib.sha256(data).hexdigest()
        if want != got:
            problems.append("%s: the console carries different bytes than the fixture "
                            "(console %s, fixture %s)" % (key, got[:12], want[:12]))
        if key not in shown:
            problems.append("%s: carried but not offered in the picker" % key)
            continue
        # the label states a packet count; take it from the capture, not from memory
        packets = sum(1 for _ in read_capture(fixture))
        claim = re.search(r"(\d+)\s+packets", shown[key])
        if not claim:
            problems.append("%s: the picker label states no packet count" % key)
        elif int(claim.group(1)) != packets:
            problems.append("%s: the picker says %s packets, the capture has %d"
                            % (key, claim.group(1), packets))

    for name in INDUSTRIAL:
        checked += 1
        if name[:-len(".pcap")] not in carried:
            problems.append("%s: an industrial fixture the console does not carry" % name)

    for line in problems:
        print("FAIL " + line)
    if problems:
        print("%d of %d sample checks failed" % (len(problems), checked))
        return 1
    print("console samples are the measured captures: %d carried, %d checked, hashes and "
          "packet counts match" % (len(carried), checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
