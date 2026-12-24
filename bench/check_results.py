#!/usr/bin/env python3
"""Fail when a fresh measurement disagrees with the committed one.

The numbers in docs/MEASUREMENTS.md are only worth what their reproduction is
worth, so the nightly job re-runs bench/measure.py on freshly fetched captures and
this script compares the result against bench/results.json field by field. It is
deliberately strict about the fields a reader is asked to trust - totals, byte
reconciliation and the indicator counts - and quiet about timings, which depend on
the machine.

    python bench/check_results.py --fresh /tmp/results.json
"""

from __future__ import annotations

import argparse
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
COMMITTED = os.path.join(HERE, "results.json")

TOTAL_FIELDS = ("captures", "packets", "bytes", "reconciled_all",
                "indicators_observable", "indicators_surfaced",
                "domains_observable", "domains_surfaced",
                "ips_observable", "ips_surfaced")
CAPTURE_FIELDS = ("packets", "bytes", "reconciled_delta", "gap_percent",
                  "encrypted_percent", "file_bytes")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh", required=True, help="results.json written by bench/measure.py")
    args = ap.parse_args()

    committed = json.load(open(COMMITTED, encoding="utf-8"))
    fresh = json.load(open(args.fresh, encoding="utf-8"))

    drift = []
    for field in TOTAL_FIELDS:
        a, b = committed["totals"].get(field), fresh["totals"].get(field)
        if a != b:
            drift.append("total %s: committed %r, fresh %r" % (field, a, b))

    old = {c["capture"]: c for c in committed["captures"]}
    new = {c["capture"]: c for c in fresh["captures"]}
    for name in sorted(set(old) | set(new)):
        if name not in old:
            drift.append("capture %s is in the fresh run but not committed" % name)
            continue
        if name not in new:
            drift.append("capture %s is committed but missing from the fresh run" % name)
            continue
        for field in CAPTURE_FIELDS:
            if old[name].get(field) != new[name].get(field):
                drift.append("%s %s: committed %r, fresh %r"
                             % (name, field, old[name].get(field), new[name].get(field)))

    if fresh.get("missing"):
        drift.append("captures the manifest lists but the run did not find: %s"
                     % ", ".join(fresh["missing"]))
    if fresh["totals"].get("captures", 0) != len(committed["captures"]):
        drift.append("the fresh run measured %d captures, the committed result has %d"
                     % (fresh["totals"].get("captures", 0), len(committed["captures"])))

    if drift:
        print("the measurement no longer reproduces:")
        for line in drift:
            print("  - %s" % line)
        print("\nEither the captures changed, or the tool did. Both are worth knowing; "
              "neither is worth publishing a stale number about.")
        return 1
    print("the measurement reproduces: %d captures, %d indicators, byte reconciliation %s"
          % (committed["totals"]["captures"], committed["totals"]["indicators_surfaced"],
             "holds" if committed["totals"]["reconciled_all"] else "does NOT hold"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
