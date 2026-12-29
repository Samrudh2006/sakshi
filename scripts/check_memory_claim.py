#!/usr/bin/env python3
"""Fail when the page's memory claim is not the memory bench/results.json measured.

Peak resident memory is measured per capture in a child process, because ru_maxrss is a
high-water mark for the whole process and one process would report the largest capture
for every one of them. The page states the largest, and this checks that number against
the file that owns it.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RESULTS = ROOT / "bench" / "results.json"
PAGE = ROOT / "docs" / "index.html"
README = ROOT / "README.md"


def main():
    data = json.loads(RESULTS.read_text(encoding="utf-8"))
    peaks = [c.get("peak_rss_kb") for c in data["captures"] if c.get("peak_rss_kb")]
    if not peaks:
        print("FAIL bench/results.json records no peak_rss_kb: run bench/measure.py")
        return 1
    page = PAGE.read_text(encoding="utf-8")
    peak_mb = max(peaks) / 1024.0
    if "peaks at %.0f MB" % round(peak_mb) not in page:
        print("FAIL the page does not state 'peaks at %.0f MB' from bench/results.json" % round(peak_mb))
        return 1
    m = re.search(r"the largest capture, ([0-9.]+) MB of file, peaks at ([0-9]+) MB", page)
    if not m:
        print("FAIL the page's memory sentence is missing or unreadable")
        return 1
    biggest = max(data["captures"], key=lambda c: c["peak_rss_kb"])
    if abs(float(m.group(1)) - biggest["file_bytes"] / 1e6) > 0.05:
        print("FAIL the page names a %.1f MB file, the measured one is %.1f MB"
              % (float(m.group(1)), biggest["file_bytes"] / 1e6))
        return 1
    readme = README.read_text(encoding="utf-8")
    want = "| memory | %d MB peak on a %.1f MB capture |" % (round(peak_mb),
                                                            biggest["file_bytes"] / 1e6)
    if want not in readme:
        print("FAIL the README does not carry %r: a page and a README that disagree is "
              "the same fault twice" % want)
        return 1
    print("memory claim matches bench/results.json on both surfaces: %.0f MB peak on a "
          "%.1f MB capture" % (round(peak_mb), biggest["file_bytes"] / 1e6))
    return 0


if __name__ == "__main__":
    sys.exit(main())
