#!/usr/bin/env python3
"""The decoder's output must not change unless someone means it to.

The performance work aims at the per-packet path, and a decoder that gets faster by dropping a
packet, skipping a fragment or reordering a stream is not an optimisation - it is a different tool
with the same name. So before anything in that path changes, the output is pinned: for two captures
in tests/fixtures, the analysis JSON and the HTML report are hashed with the volatile fields removed
(the run duration and the generated timestamp), and this compares them with the stored digests.

    python3 scripts/check_decoder_equivalence.py            # compare with the stored baseline
    python3 scripts/check_decoder_equivalence.py --write    # record the current output as the baseline

What is compared, per capture: the sha256 of the JSON with `duration_seconds` removed, the sha256 of
the HTML with the generated stamp and the run duration masked, and the counts that a reader would
notice first - packets, findings, files, flows - so a failure says what moved rather than only that
a hash differs.

Exit 0 when both captures match, 1 when either differs, 3 when the baseline is missing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402  a killed run leaves a prefix of the baseline if it writes in place

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi import detect, report                      # noqa: E402
from sakshi.analyzer import Analysis                    # noqa: E402

BASELINE = os.path.join(ROOT, "tests", "fixtures", "decoder-baseline.json")
CAPTURES = ["smb2-session.pcap", "mixed-http-tls-dns.pcap"]

VOLATILE = re.compile(r"generated [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")
DURATION = re.compile(r"parsed in [0-9.]+s")


def strip_volatile(node):
    """Remove the fields that move between two runs of the same code.

    The scan duration is measured, so it is not part of what a decoder change must preserve; every
    other field is. Removing it by name wherever it appears is what makes the digest comparable
    across runs, and it is the only key removed.
    """
    if isinstance(node, dict):
        node.pop("duration_seconds", None)
        for value in node.values():
            strip_volatile(value)
    elif isinstance(node, list):
        for value in node:
            strip_volatile(value)


def fingerprint(name):
    """The parts of a scan that a change to the decoder must not move."""
    path = os.path.join(ROOT, "tests", "fixtures", name)
    analysis = Analysis(path).run()
    findings = detect.build_findings(analysis)
    payload = json.loads(report.render_json(analysis, findings))
    strip_volatile(payload)
    page = report.render_html(analysis, findings)
    page = VOLATILE.sub("generated <stamp>", page)
    page = DURATION.sub("parsed in <t>s", page)
    return {
        "json_sha256": hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "html_sha256": hashlib.sha256(page.encode()).hexdigest(),
        "packets": analysis.stats.packets,
        "findings": len(findings),
        "files": len(analysis.files),
        "flows": len(analysis.flows.flows),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="record the current output as baseline")
    args = parser.parse_args(argv)
    current = {name: fingerprint(name) for name in CAPTURES}
    if args.write:
        atomic_io.write_json(BASELINE, current, indent=2, sort_keys=True)
        print("decoder baseline written for %d captures" % len(current))
        return 0
    if not os.path.exists(BASELINE):
        print("CANNOT CHECK: %s is missing, so nothing is pinned" % os.path.relpath(BASELINE, ROOT),
              file=sys.stderr)
        return 3
    with open(BASELINE, encoding="utf-8") as handle:
        stored = json.load(handle)
    problems = []
    for name in CAPTURES:
        if name not in stored:
            problems.append("%s has no baseline entry" % name)
            continue
        want, have = stored[name], current[name]
        for field in ("packets", "findings", "files", "flows"):
            if want.get(field) != have.get(field):
                problems.append("%s: %s %s -> %s" % (name, field, want.get(field), have.get(field)))
        for field in ("json_sha256", "html_sha256"):
            if want.get(field) != have.get(field):
                problems.append("%s: %s changed (%s -> %s)"
                                % (name, field, str(want.get(field))[:12], str(have.get(field))[:12]))
    if problems:
        for problem in problems:
            print("DECODER: %s" % problem)
        print("DECODER: the analysis output moved; if the change is intended, re-record with --write")
        return 1
    print("decoder equivalence: %d capture(s) byte-identical to the baseline "
          "(json and html digests, packets, findings, files, flows)"
          % len(CAPTURES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
