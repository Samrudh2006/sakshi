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
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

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
    page = page_text.read(str(PAGE))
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
    # The ratio is the part that says whether a bigger capture fits, so it is checked too,
    # and the unmeasured reassurance that used to follow it is not allowed back.
    # both sides in bytes: the peak is recorded in kB and the file in bytes, and dividing a
    # binary MB by a decimal MB gives a ratio that belongs to neither unit
    ratio = (biggest["peak_rss_kb"] * 1024.0) / biggest["file_bytes"]
    claimed = re.findall(r"([0-9.]+) times the file", page)
    if len(claimed) < 2:
        print("FAIL the page states the memory ratio in %d place(s); the method line and the "
              "limits line both carry it" % len(claimed))
        return 1
    for value in claimed:
        if abs(float(value) - ratio) > 0.05:
            print("FAIL the page states %s times the file; the measured ratio is %.1f"
                  % (value, ratio))
            return 1
    if "runs it without noticing" in page:
        print("FAIL the page claims a laptop runs it without noticing; that is not a measurement")
        return 1
    # The README's limits section states the ratio in words, and it is the sentence a
    # reader uses to decide whether their own capture fits. A ratio stated in two places
    # and checked in one drifts in the other, so both are read here against the same file.
    readme = README.read_text(encoding="utf-8")
    readme_claimed = re.findall(r"([0-9.]+) times the file", readme)
    if not readme_claimed:
        print("FAIL the README states no memory ratio; the limits section says how much "
              "bigger than the file a capture may be")
        return 1
    for value in readme_claimed:
        if abs(float(value) - ratio) > 0.05:
            print("FAIL the README states %s times the file; the measured ratio is %.2f"
                  % (value, ratio))
            return 1
    print("memory claim matches bench/results.json on the page and in the README: "
          "%.0f MB peak on a %.1f MB capture, %.2f times the file"
          % (round(peak_mb), biggest["file_bytes"] / 1e6, ratio))
    return 0


if __name__ == "__main__":
    sys.exit(main())
