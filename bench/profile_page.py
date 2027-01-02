#!/usr/bin/env python3
"""What the report page costs the browser that opens it, measured rather than assumed.

bench/profile_phases.py measures the scan and finds the report is 2% to 6% of a run, which answers
what a scan costs. It does not answer what a reader waits for: the report is a standalone HTML file
that a person opens in a browser, and its cost there is bytes to parse, elements to build and layout
to compute. This measures that on the widest real captures, at a desktop width and a phone width, so
the page a reader opens has numbers of its own.

What is measured, and how each one can be repeated:

  bytes       the file as written, and the same bytes compressed - what a reader downloads
  elements    elements, tables, rows and cells in the built document, not in the source: a count
              from the source is a guess about how a browser expands it
  timing      domInteractive, DOMContentLoaded and load, read from the page's own navigation entry
  layout      a full relayout of the whole document, forced by hiding and showing the body, timed
              in-page; the cost a scroll or a resize pays again
  height      the document height at each width, which is what a reader scrolls through

A last number, the screenshot delta, is wall-clock: the time for a headless browser to write its
first screenshot of the page, minus the same for an empty page, median of the runs. It is a proxy,
not a paint metric: this headless browser reports no paint entries at all (measured, every run:
zero), so a first-paint figure here would be invented. The delta is what is honestly available, and
it carries its min and max so its noise is visible.

The probe that reads these numbers is appended to a copy of the report, so the measured page is the
report plus the probe; its size is recorded so a reader can see how much the measurement adds.

    python3 bench/profile_page.py                        # the three hash-bearing malware captures
    python3 bench/profile_page.py --runs 7 --out bench/page-profile.json
    python3 bench/profile_page.py --from-json bench/page-profile.json   # re-render, do not measure

Written to bench/page-profile.json; the section it contributes to docs/PERFORMANCE.md is rendered
from that file, so the document cannot drift from the measurement.
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402  a killed run leaves a prefix of the file if it writes in place
from sakshi import detect, report                       # noqa: E402
from sakshi.analyzer import Analysis                    # noqa: E402

DEFAULT = [
    "2026-08-10-traffic.pcap",
    "2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap",
    "2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap",
]
# A desktop width and a phone width: the phone lays the same document out 3,000px taller, which is
# the case a desktop-only measurement would miss.
WIDTHS = (1440, 390)
CHROME = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                           "/usr/bin/chromium", "/usr/bin/chromium-browser") if os.path.exists(p)), None)
RUNS = 5

# Read at load. Everything here is a property of the document the browser built.
PROBE = """
<script>
window.addEventListener('load', function () {
  setTimeout(function () {
    function n(t) { return document.getElementsByTagName(t).length; }
    var res = {nodes: n('*'), tables: n('table'), rows: n('tr'), cells: n('td') + n('th')};
    var styles = document.querySelectorAll('style'), sb = 0;
    for (var i = 0; i < styles.length; i++) { sb += styles[i].textContent.length; }
    res.style_bytes = sb;
    res.external = document.querySelectorAll('link[rel=stylesheet],script[src],img[src]').length;
    res.doc_h = document.documentElement.scrollHeight;
    res.inner = window.innerWidth;
    var paint = performance.getEntriesByType('paint');
    res.paint_entries = paint.length;
    var nav = performance.getEntriesByType('navigation')[0];
    if (nav) {
      res.dom_interactive = nav.domInteractive;
      res.dcl = nav.domContentLoadedEventEnd;
      res.load_end = nav.loadEventEnd;
    }
    // A full relayout of the whole document: hiding the body throws the layout away, showing it and
    // reading offsetHeight pays to build it, which is the cost a scroll or a resize pays again.
    // Three times, so one scheduling hiccup is visible rather than averaged away.
    var layout = [];
    for (var k = 0; k < 3; k++) {
      document.body.style.display = 'none'; void document.body.offsetHeight;
      document.body.style.display = '';
      var t0 = performance.now(); void document.body.offsetHeight; layout.push(performance.now() - t0);
    }
    res.layout_ms = layout;
    document.documentElement.setAttribute('data-page-profile', JSON.stringify(res));
  }, 0);
});
</script>
"""


def build_report(path):
    """The page as the tool writes it, plus the probe, and the byte counts of both."""
    analysis = Analysis(path).run()
    findings = detect.build_findings(analysis)
    html = report.render_html(analysis, findings)
    probed = html.replace("</body>", PROBE + "</body>") if "</body>" in html else html + PROBE
    return html, probed, len(findings)


def chrome(args, timeout=120):
    return subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                           "--disable-dev-shm-usage"] + args,
                          capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)


def measure_document(probed_path, width):
    """One run of the probe in a fresh profile, so nothing comes from a previous run's cache."""
    profile = tempfile.mkdtemp()
    try:
        result = chrome(["--user-data-dir=" + profile, "--window-size=%d,1200" % width,
                         "--hide-scrollbars", "--dump-dom", pathlib.Path(probed_path).as_uri()])
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    match = re.search(r'data-page-profile="(.*?)"', result.stdout, re.S)
    if not match:
        raise SystemExit("profile_page: the browser returned no measurement for %s at %dpx"
                         % (probed_path, width))
    raw = match.group(1).replace("&quot;", '"').replace("&amp;", "&").replace("&lt;", "<")
    return json.loads(raw)


def screenshot_seconds(url, runs, width):
    """Wall-clock seconds to first screenshot, which is the closest this harness gets to a paint."""
    times = []
    for _ in range(runs):
        profile = tempfile.mkdtemp()
        out = os.path.join(profile, "shot.png")
        try:
            start = time.perf_counter()
            chrome(["--user-data-dir=" + profile, "--window-size=%d,1200" % width,
                    "--hide-scrollbars", "--screenshot=" + out, url])
            times.append(time.perf_counter() - start)
        finally:
            shutil.rmtree(profile, ignore_errors=True)
    return times


def summarise_width(documents):
    """The per-width numbers, median of the runs, with the layout range kept rather than smoothed."""
    layout = sorted(m for d in documents for m in d["layout_ms"])
    first = documents[0]
    return {
        "inner_px": first["inner"],
        "doc_height_px": first["doc_h"],
        "dom_interactive_ms": round(statistics.median(d["dom_interactive"] for d in documents), 1),
        "dcl_ms": round(statistics.median(d["dcl"] for d in documents), 1),
        "load_ms": round(statistics.median(d["load_end"] for d in documents), 1),
        "layout_ms": round(statistics.median(layout), 2),
        "layout_min_ms": round(layout[0], 2),
        "layout_max_ms": round(layout[-1], 2),
        "layout_samples": len(layout),
    }


def measure(path, runs):
    name = os.path.basename(path)
    html, probed, findings = build_report(path)
    folder = pathlib.Path(tempfile.mkdtemp())
    try:
        # atomic-exempt: temp files handed to the browser, never tracked
        (folder / "report.html").write_text(html, encoding="utf-8")
        # atomic-exempt: the probed copy lives in the same temp folder, never tracked
        (folder / "probe.html").write_text(probed, encoding="utf-8")
        widths = {}
        for width in WIDTHS:
            widths[str(width)] = summarise_width(
                [measure_document(folder / "probe.html", width) for _ in range(runs)])
        desktop = widths[str(max(WIDTHS))]
        shots = screenshot_seconds((folder / "report.html").as_uri(), runs, max(WIDTHS))
        blank = screenshot_seconds("about:blank", runs, max(WIDTHS))
        first = measure_document(folder / "probe.html", max(WIDTHS))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return {
        "capture": name,
        "findings": findings,
        "raw_bytes": len(html.encode()),
        "gzip_bytes": len(gzip.compress(html.encode(), 6)),
        "probe_bytes": len(probed.encode()) - len(html.encode()),
        "nodes": first["nodes"],
        "tables": first["tables"],
        "rows": first["rows"],
        "cells": first["cells"],
        "style_bytes": first["style_bytes"],
        "external_requests": first["external"],
        "paint_entries": first["paint_entries"],
        "screenshot_ms": round(statistics.median(shots) * 1000),
        "screenshot_min_ms": round(min(shots) * 1000),
        "screenshot_max_ms": round(max(shots) * 1000),
        "blank_ms": round(statistics.median(blank) * 1000),
        "screenshot_delta_ms": round((statistics.median(shots) - statistics.median(blank)) * 1000),
        "desktop_doc_height_px": desktop["doc_height_px"],
        "runs": runs,
        "widths": widths,
    }


def module_sha():
    """A hash of the report module, so the record says which code it measured."""
    return hashlib.sha256(pathlib.Path(ROOT, "sakshi", "report.py").read_bytes()).hexdigest()[:16]


def cpu_model():
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--captures", default=os.environ.get("SAKSHI_CAPTURES", "/workspace/corpus"))
    parser.add_argument("--runs", type=int, default=RUNS)
    parser.add_argument("--out", default=os.path.join(ROOT, "bench", "page-profile.json"))
    parser.add_argument("--doc", default=os.path.join(ROOT, "docs", "PERFORMANCE.md"))
    parser.add_argument("--from-json", default=None,
                        help="render the page from this record instead of measuring")
    args = parser.parse_args(argv)
    sys.path.insert(0, os.path.join(ROOT, "bench"))
    import profile_phases  # noqa: E402  one owner renders the page both sections live on

    phases_path = os.path.join(ROOT, "bench", "phase-profile.json")
    phases = json.loads(open(phases_path, encoding="utf-8").read()) if os.path.exists(phases_path) else None
    if args.from_json:
        page = json.loads(open(args.from_json, encoding="utf-8").read())
        atomic_io.write_text(args.doc, profile_phases.render(phases, page=page))
        print("rendered %s from %s (%s)" % (os.path.relpath(args.doc, ROOT),
                                            os.path.basename(args.from_json),
                                            page.get("measured_at") or "no measured_at"))
        return 0
    if not CHROME:
        raise SystemExit("profile_page: no Chrome on this machine - a layout number without a "
                         "browser would be a number about nothing")
    paths = [os.path.join(args.captures, name) for name in DEFAULT]
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        raise SystemExit("profile_page: missing %s - fetch the corpus with bench/fetch_captures.py"
                         % ", ".join(os.path.basename(p) for p in missing))
    page = {"cpu": cpu_model(),
            "python": platform.python_version(),
            "browser": os.path.basename(CHROME),
            "browser_version": (chrome(["--version"]).stdout or "").strip(),
            "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "runs": args.runs,
            "widths": list(WIDTHS),
            "module": module_sha(),
            "captures": [measure(path, args.runs) for path in paths]}
    atomic_io.write_json(args.out, page, indent=2)
    atomic_io.write_text(args.doc, profile_phases.render(phases, page=page))
    for row in page["captures"]:
        print("%-44s %6d findings  %7d bytes (%6d gz)  %5d elements  %5d cells  dcl %5.1f ms  "
              "layout %5.1f/%5.1f ms  delta %4d ms"
              % (row["capture"][:44], row["findings"], row["raw_bytes"], row["gzip_bytes"],
                 row["nodes"], row["cells"], row["widths"][str(max(WIDTHS))]["dcl_ms"],
                 row["widths"]["1440"]["layout_ms"], row["widths"]["390"]["layout_ms"],
                 row["screenshot_delta_ms"]))
    print("wrote %s and %s" % (os.path.relpath(args.out, ROOT), os.path.relpath(args.doc, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
