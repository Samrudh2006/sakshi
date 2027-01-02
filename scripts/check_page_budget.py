#!/usr/bin/env python3
"""The report page's cost, held to a budget instead of admired once.

bench/profile_page.py measures what the report page costs a browser: bytes, elements, a full
relayout, and how long it takes to reach DOMContentLoaded, at a desktop width and a phone width.
A measurement that is only published is a measurement that drifts - the next feature adds a table,
then a card, then a second copy of the digest, and nobody notices until a reader does. This is the
budget that measurement is held to, and it fails the build when the page grows past it.

Every budget has a reason, and every one has a floor as well as a ceiling: a record that measures
nothing would pass a ceiling-only check, so an empty page must fail this guard as loudly as a
bloated one.

  relayout      16.7 ms at each width - one 60Hz frame. Past that, a scroll or a resize drops frames
  gzip          32,768 bytes - what a reader downloads; a report past it is inlining something it
                should be citing
  elements      4,096 - the widest real capture measured 2,791, so this leaves half again as much
                room as the page uses, and a page that needs more is a page with a rendering problem
  external      0 - the page is one file that works offline; the first external request breaks that
  DOMContentLoaded  200 ms - a page that takes longer to reach its own load event is doing work at
                load that belongs in the scan
  floors        at least 100 elements, 50 cells, one table, 4,096 raw bytes, a positive relayout
                time and three layout samples per width: a measurement that measured nothing is a
                failure, not a pass

The record must have been measured against the report module in this tree. A record that predates
the module is stale by definition - the page it measured is not the page this tree writes - so it
fails with the command to re-measure rather than passing on a number about older code.

    python3 scripts/check_page_budget.py
"""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORD = ROOT / "bench" / "page-profile.json"

FRAME_MS = 16.7
BUDGET = {"gzip_bytes": 32768, "nodes": 4096, "external_requests": 0}
# A page that takes longer than this to reach its own load event is doing work at load that belongs
# in the scan. It is checked per width, because the phone lays the same document out taller.
DCL_CEILING_MS = 200.0
FLOOR = {"nodes": 100, "cells": 50, "tables": 1, "raw_bytes": 4096}
REQUIRED_WIDTHS = ("1440", "390")


def module_sha():
    return hashlib.sha256((ROOT / "sakshi" / "report.py").read_bytes()).hexdigest()[:16]


def problems(record):
    """Every way the record can be out of budget, in the words the failure should be read in."""
    out = []
    if record.get("module") != module_sha():
        out.append("the record was measured against report module %s and this tree writes %s, so it "
                   "is a measurement of a different page: re-measure with "
                   "`python3 bench/profile_page.py`" % (record.get("module"), module_sha()))
    rows = record.get("captures") or []
    if not rows:
        out.append("the record holds no capture, so nothing about the page was measured")
        return out
    for row in rows:
        name = row.get("capture", "an unnamed capture")
        for key, ceiling in BUDGET.items():
            value = row.get(key)
            if value is None:
                out.append("%s: no %s in the record" % (name, key))
            elif value > ceiling:
                out.append("%s: %s is %s against a budget of %s"
                           % (name, key, "{:,}".format(value) if isinstance(value, int) else value,
                              "{:,}".format(ceiling) if isinstance(ceiling, int) else ceiling))
        for key, floor in FLOOR.items():
            value = row.get(key)
            if value is None:
                out.append("%s: no %s in the record" % (name, key))
            elif value < floor:
                out.append("%s: %s is %s, below the floor of %s - a measurement that measured "
                           "nothing is a failure, not a pass"
                           % (name, key, value, floor))
        widths = row.get("widths") or {}
        for width in REQUIRED_WIDTHS:
            measured = widths.get(width)
            if not measured:
                out.append("%s: no measurement at %spx, so this record says nothing about that "
                           "width" % (name, width))
                continue
            layout = measured.get("layout_ms")
            if layout is None:
                out.append("%s at %spx: no relayout time" % (name, width))
            elif layout <= 0:
                out.append("%s at %spx: the relayout measured %r ms, which means the browser never "
                           "laid the document out" % (name, width, layout))
            elif layout > FRAME_MS:
                out.append("%s at %spx: a full relayout is %.1f ms against a one-frame budget of "
                           "%.1f ms" % (name, width, layout, FRAME_MS))
            dcl = measured.get("dcl_ms")
            if dcl is None:
                out.append("%s at %spx: no DOMContentLoaded time" % (name, width))
            elif dcl > DCL_CEILING_MS:
                out.append("%s at %spx: DOMContentLoaded is %.1f ms against a ceiling of %.1f ms"
                           % (name, width, dcl, DCL_CEILING_MS))
            if (measured.get("layout_samples") or 0) < 3:
                out.append("%s at %spx: %s layout sample(s), so the median is of too few runs to "
                           "mean anything" % (name, width, measured.get("layout_samples")))
    return out


def main():
    if not RECORD.exists():
        print("FAIL the page budget has no measurement: %s is missing, so nothing about the report "
              "page's cost is known" % RECORD.relative_to(ROOT))
        return 1
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    failures = problems(record)
    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    rows = record["captures"]
    widest = max(rows, key=lambda r: r["raw_bytes"])
    layouts = " and ".join(
        "%.1f ms at %spx" % (widest["widths"][w]["layout_ms"], w) for w in REQUIRED_WIDTHS)
    print("the report page is inside every budget: %d capture(s) measured, widest %s is %s bytes "
          "(%s gzipped), %s elements in %d tables, a full relayout of %s against a %.1f ms frame, "
          "and %d external request(s) - ceiling %s gzipped, %s elements, %.1f ms per relayout"
          % (len(rows), widest["capture"], "{:,}".format(widest["raw_bytes"]),
             "{:,}".format(widest["gzip_bytes"]), "{:,}".format(widest["nodes"]),
             widest["tables"], layouts, FRAME_MS, widest["external_requests"],
             "{:,}".format(BUDGET["gzip_bytes"]), "{:,}".format(BUDGET["nodes"]), FRAME_MS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
