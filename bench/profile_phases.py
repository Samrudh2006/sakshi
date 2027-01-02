#!/usr/bin/env python3
"""Where a scan spends its time, phase by phase, measured rather than guessed.

The page says a 50 MB capture is read in half a second, which is a number about bytes on disk. The
work is not per byte: it is per packet, and this measures the split so an optimisation can be aimed
at the phase that holds the time rather than at the first thing that looks slow.

Phases, timed separately on a warm cache, median of three:

  read     file I/O and packet framing - capture.read_capture over the whole file
  decode   per-packet decoding - decode.decode for every packet
  handle   protocol parsing, stream reassembly and detection, inside Analysis.run()
  findings detect.build_findings
  html     report.render_html
  json     report.render_json

    python3 bench/profile_phases.py                       # the three hash-bearing malware captures
    python3 bench/profile_phases.py --captures DIR --out bench/phase-profile.json

Written to bench/phase-profile.json; docs/PERFORMANCE.md is rendered from that file by the same
script, so the document cannot drift from the measurement.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import statistics
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# scripts/ holds the atomic writer; the script has to run from a bare checkout, not only from a
# directory that happens to have it on the path.
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402  a killed run leaves a prefix of the file if it writes in place
from sakshi import capture, decode, detect, report          # noqa: E402
from sakshi.analyzer import Analysis                        # noqa: E402
from sakshi.ledger import Ledger                            # noqa: E402

DEFAULT = [
    "2026-08-10-traffic.pcap",
    "2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap",
    "2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap",
]
RUNS = 3


def warm(path):
    """Read the file once so the measurement is of the tool, not of the page cache."""
    with open(path, "rb") as handle:
        while handle.read(1 << 20):
            pass


def timed(fn, runs=RUNS):
    values = []
    result = None
    for _ in range(runs):
        started = time.perf_counter()
        result = fn()
        values.append(time.perf_counter() - started)
    return statistics.median(values), result


def measure(path):
    size = os.path.getsize(path)
    warm(path)

    def read_only():
        stats = capture.CaptureStats(path, size)
        count = 0
        for _packet in capture.read_capture(path, stats):
            count += 1
        return count

    read_s, packets = timed(read_only)

    # The packets are read once into a list so the decode phase measures parsing and nothing else:
    # timing `for pkt in read_capture(...): decode(...)` includes the file I/O and attributes it to
    # the decoder, which overstated decoding and understated handling by the whole read phase.
    stats = capture.CaptureStats(path, size)
    packets_list = list(capture.read_capture(path, stats))

    def decode_only():
        ledger = Ledger()
        for packet in packets_list:
            decode.decode(packet, ledger)
        return None

    decode_s, _ = timed(decode_only)
    run_s, analysis = timed(lambda: Analysis(path).run())
    findings_s, findings = timed(lambda: detect.build_findings(analysis))
    html_s, html = timed(lambda: report.render_html(analysis, findings))
    json_s, payload = timed(lambda: report.render_json(analysis, findings))
    return {
        "capture": os.path.basename(path),
        "bytes": size,
        "packets": packets,
        "bytes_per_packet": size // packets if packets else 0,
        "read_ms": round(1000 * read_s, 1),
        "decode_ms": round(1000 * decode_s, 1),
        "handle_ms": round(1000 * max(0.0, run_s - read_s - decode_s), 1),
        "run_ms": round(1000 * run_s, 1),
        "findings_ms": round(1000 * findings_s, 1),
        "html_ms": round(1000 * html_s, 1),
        "json_ms": round(1000 * json_s, 1),
        "html_bytes": len(html),
        "json_bytes": len(payload),
        "us_per_packet": round(1e6 * run_s / packets, 2) if packets else None,
        "disk_mb_per_s": round(size / 1e6 / run_s, 1) if run_s else None,
    }


def cpu_model():
    """The CPU the numbers came from, because a timing without it is not reproducible."""
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def render_page(page, phases=None):
    """The section bench/profile_page.py measures: what the report page costs the browser.

    Written from the record, like the table above it. A layout number is a fact about one browser on
    one machine, so the browser and its version are printed with the numbers rather than left to the
    reader to assume, and the paint caveat is printed because the absence of a paint figure is a
    property of this harness that a reader would otherwise read as an omission.
    """
    rows = page["captures"]
    widths = [int(w) for w in page.get("widths") or ["1440", "390"]]
    desktop, phone = max(widths), min(widths)
    widest = max(rows, key=lambda r: r["raw_bytes"])
    # The scan time of the same capture, when the phase record is here: a comparison has to be read
    # from a measurement, and without one the bullet is dropped rather than guessed at.
    scan_ms = next((r["run_ms"] for r in (phases or {}).get("captures", [])
                    if r["capture"] == widest["capture"]), None)
    lines = ["## The page a reader opens", "",
             # A figure about a browser is a fact about that browser: the name and version travel
             # with the numbers, because a different engine lays the same document out differently.
             "The section above is what a scan costs. This one is what a reader waits for. The report "
             "is a standalone HTML file, so its cost is bytes to parse, elements to build and layout "
             "to compute, and `bench/profile_page.py` measures all three on the same three captures "
             "by writing the page, opening it in %s at %dpx and at %dpx, and reading the numbers out "
             "of the live document, median of %d runs on %s."
             % (page.get("browser_version") or page.get("browser") or "a headless browser",
                desktop, phone, page.get("runs", 0), page.get("cpu", "an unrecorded machine")), "",
             "| capture | findings | bytes | gzip | elements | tables | rows | cells | height at "
             "%dpx | height at %dpx |" % (desktop, phone),
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        lines.append("| `%s` | %d | %s | %s | %s | %d | %d | %s | %s px | %s px |"
                     % (r["capture"], r["findings"], "{:,}".format(r["raw_bytes"]),
                        "{:,}".format(r["gzip_bytes"]), "{:,}".format(r["nodes"]), r["tables"],
                        r["rows"], "{:,}".format(r["cells"]),
                        "{:,}".format(r["widths"][str(desktop)]["doc_height_px"]),
                        "{:,}".format(r["widths"][str(phone)]["doc_height_px"])))
    lines += ["", "| capture | domInteractive | DOMContentLoaded | load | full relayout at %dpx | "
              "full relayout at %dpx | screenshot delta |" % (desktop, phone),
              "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for r in rows:
        lines.append("| `%s` | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %d ms |"
                     % (r["capture"], r["widths"][str(desktop)]["dom_interactive_ms"],
                        r["widths"][str(desktop)]["dcl_ms"], r["widths"][str(desktop)]["load_ms"],
                        r["widths"][str(desktop)]["layout_ms"], r["widths"][str(phone)]["layout_ms"],
                        r["screenshot_delta_ms"]))
    gzip_share = 100.0 * widest["gzip_bytes"] / widest["raw_bytes"]
    per_cell = widest["raw_bytes"] / widest["cells"] if widest["cells"] else 0
    external = max(r["external_requests"] for r in rows)
    frame = 16.7
    lines += ["", "How each column was measured, because a timing without its method is a number "
              "nobody can repeat:", "",
              "* **bytes** is the file as written; **gzip** is the same bytes compressed, which is "
              "what a reader downloads when the server compresses.",
              "* **elements, tables, rows, cells** are counted in the built document, not in the "
              "source: a count from the source is a guess about how a browser expands it.",
              "* **height** is the document height the browser laid out at that width, which is "
              "what a reader scrolls through. The phone height is larger because the tables and the "
              "digest wrap rather than scroll.",
              "* **domInteractive, DOMContentLoaded, load** are read from the page's own navigation "
              "timing entry, in the browser, on a fresh profile per run.",
              "* **full relayout** is the whole document laid out again - the body is hidden, shown, "
              "and its height read - which is the cost a scroll or a resize pays again. Median of "
              "%d measurements of the widest capture at %dpx, range %.1f to %.1f ms."
              % (widest["widths"][str(desktop)]["layout_samples"], desktop,
                 widest["widths"][str(desktop)]["layout_min_ms"],
                 widest["widths"][str(desktop)]["layout_max_ms"]),
              "* **screenshot delta** is wall-clock: the median time for the browser to write its "
              "first screenshot of the page (%.0f to %.0f ms over the runs) minus the same for an "
              "empty page (%d ms). It is a proxy, not a paint metric: this headless browser reports "
              "no paint entries at all - %d in every run - so a first-paint figure here would be "
              "invented rather than measured. It also carries the browser's own start-up, which is "
              "why it is not a budget."
              % (widest["screenshot_min_ms"], widest["screenshot_max_ms"], widest["blank_ms"],
                 widest["paint_entries"]),
              "* The probe that reads these numbers is appended to a copy of the report, so the "
              "measured page carries %d extra bytes; the byte columns above are the report itself."
              % widest["probe_bytes"],
              "", "What the numbers say, every figure derived from the table:", "",
              "* **The page is one file and %d request(s).** %s bytes compress to %s (%.0f%%), and "
              "nothing else is fetched to draw it: no stylesheet, no script, no font, no image. A "
              "reader pays one round trip, and the page works offline and from a USB stick."
              % (external, "{:,}".format(widest["raw_bytes"]), "{:,}".format(widest["gzip_bytes"]),
                 gzip_share),
              "* **Layout is the cost, and it is under one frame.** A full relayout of the widest page "
              "is %.1f ms at %dpx and %.1f ms at %dpx, against a 60Hz frame budget of %.1f ms, and it "
              "is paid once for the document rather than per element: %s elements and %s cells are "
              "%.1f bytes each, so the page is content rather than markup."
              % (widest["widths"][str(desktop)]["layout_ms"], desktop,
                 widest["widths"][str(phone)]["layout_ms"], phone, frame,
                 "{:,}".format(widest["nodes"]), "{:,}".format(widest["cells"]), per_cell)]
    if scan_ms:
        lines.append("* **The scan is the wait, not the page.** Reaching DOMContentLoaded on the "
                     "widest report takes %.0f ms; the same capture's scan takes %.0f ms in the table "
                     "above, %.0f times as long. Making the page faster would not shorten that wait, "
                     "and this is the number that says so rather than a claim that it would."
                     % (widest["widths"][str(desktop)]["dcl_ms"], scan_ms,
                        scan_ms / widest["widths"][str(desktop)]["dcl_ms"]))
    # The budget is read from the guard that enforces it rather than repeated here: a ceiling printed
    # from a second copy is a ceiling that can disagree with the one the build applies.
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_page_budget  # noqa: E402  the guard owns the ceilings this sentence states
    lines += ["", "`scripts/check_page_budget.py` holds these numbers to a budget - %.1f ms for a "
              "relayout at each width, %s bytes compressed, %s elements, no external request - so a "
              "page that grows past what was measured fails the build instead of being noticed by a "
              "reader, and `scripts/check_performance_doc.py` fails when this section stops matching "
              "the record it is rendered from."
              % (check_page_budget.FRAME_MS,
                 "{:,}".format(check_page_budget.BUDGET["gzip_bytes"]),
                 "{:,}".format(check_page_budget.BUDGET["nodes"])), ""]
    return lines


def render(profile, page=None):
    rows = profile["captures"]
    lines = ["# Where a scan spends its time", "",
             # The date is part of the measurement, not decoration: the numbers below are a fact
             # about one machine at one time, and a reader comparing their own run needs both. A
             # figure from a different CPU is not a faster or slower version of this one, it is a
             # different figure, which is why this line exists rather than a refreshed table.
             "Measured by `bench/profile_phases.py` on %s, Python %s, %s, warm page cache, median of "
             "%d runs per phase. Regenerate with that script; this file is written from its output, "
             "not by hand." % (profile["cpu"], profile["python"],
                               ("on " + profile["measured_at"]) if profile.get("measured_at")
                               else "at a time this record does not carry", profile["runs"]), "",
             "| capture | packets | read | decode | handle | run | findings | html | json |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for row in rows:
        lines.append("| `%s` | %s | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms | %.1f ms |"
                     % (row["capture"], "{:,}".format(row["packets"]), row["read_ms"], row["decode_ms"],
                        row["handle_ms"], row["run_ms"], row["findings_ms"], row["html_ms"], row["json_ms"]))
    lines += ["", "Per packet, which is what the phases actually scale with:", "",
              "| capture | bytes/packet | us/packet | MB/s on disk | decode share of the run |",
              "| --- | ---: | ---: | ---: | ---: |"]
    for row in rows:
        share = 100.0 * row["decode_ms"] / row["run_ms"] if row["run_ms"] else 0
        lines.append("| `%s` | %s | %.2f | %.0f | %.0f%% |"
                     % (row["capture"], "{:,}".format(row["bytes_per_packet"]), row["us_per_packet"],
                        row["disk_mb_per_s"], share))
    # Which phase holds the time is read off the numbers, not asserted: the phase with the largest
    # mean share across the captures is the one named in the first bullet.
    share_of = {"protocol handling": [100.0 * r["handle_ms"] / r["run_ms"] for r in rows if r["run_ms"]],
                "decoding": [100.0 * r["decode_ms"] / r["run_ms"] for r in rows if r["run_ms"]],
                "reading the file": [100.0 * r["read_ms"] / r["run_ms"] for r in rows if r["run_ms"]]}
    biggest = max(share_of, key=lambda name: sum(share_of[name]) / len(share_of[name]))
    decode_share = [100.0 * r["decode_ms"] / r["run_ms"] for r in rows if r["run_ms"]]
    read_share = [100.0 * r["read_ms"] / r["run_ms"] for r in rows if r["run_ms"]]
    handle_share = [100.0 * r["handle_ms"] / r["run_ms"] for r in rows if r["run_ms"]]
    render_ms = [r["findings_ms"] + r["html_ms"] + r["json_ms"] for r in rows]
    render_share = [100.0 * m / r["run_ms"] for m, r in zip(render_ms, rows) if r["run_ms"]]
    us = [r["us_per_packet"] for r in rows]
    mbps = [r["disk_mb_per_s"] for r in rows]
    bpp = [r["bytes_per_packet"] for r in rows]
    lines += ["", "What the split says, every figure derived from the table above:", "",
              "* **%s is the run.** %.0f%% to %.0f%% of a scan; decoding is %.0f%% to %.0f%%; reading "
              "the file %.0f%% to %.0f%%. Findings, the HTML report and the JSON payload together are "
              "%.0f%% to %.0f%% - the report is not what a scan costs."
              % (biggest, min(handle_share), max(handle_share), min(decode_share), max(decode_share),
                 min(read_share), max(read_share), min(render_share), max(render_share)),
              "* **The time scales with packets, not with bytes.** %.1f to %.1f microseconds per packet "
              "across captures whose bytes per packet run %s to %s, while MB/s on disk moves %.0f to "
              "%.0f for the same code: the same work described per byte looks faster on a capture with "
              "larger packets. A 50 MB figure is bytes on disk; the cost is per packet."
              % (min(us), max(us), "{:,}".format(min(bpp)), "{:,}".format(max(bpp)), min(mbps), max(mbps)),
              "* **The report is not the cost.** Findings, HTML and JSON take %.1f to %.1f ms even at "
              "%s bytes of JSON output, so making the report faster would not move a scan."
              % (min(render_ms), max(render_ms), "{:,}".format(max(r["json_bytes"] for r in rows))),
              "",
              "`handle` is a residual - the run minus `read` and `decode` - so it carries the noise of "
              "both, which is why its share moves more between runs than the other two. `read` and "
              "`decode` are measured on their own passes over the same file.",
              ""]
    # The page section is appended from its own record, so each record owns one section and the
    # document is still written by one function: a page that two scripts append to is a page whose
    # sections can end up in the order they were run rather than the order they are read in.
    if page:
        lines = lines[:-1] + render_page(page, profile)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--captures", default=os.environ.get("SAKSHI_CAPTURES", "/workspace/corpus"))
    parser.add_argument("--out", default=os.path.join(ROOT, "bench", "phase-profile.json"))
    parser.add_argument("--doc", default=os.path.join(ROOT, "docs", "PERFORMANCE.md"))
    # Render the committed profile without measuring again. A re-run on a different machine would
    # write different numbers into a page whose value is that they are comparable; this path exists
    # so a wording or date fix can land without pretending to have re-measured.
    parser.add_argument("--from-json", default=None,
                        help="render the page from this profile instead of measuring")
    args = parser.parse_args(argv)
    if args.from_json:
        with open(args.from_json, encoding="utf-8") as handle:
            profile = json.load(handle)
        atomic_io.write_text(args.doc, render(profile))
        print("rendered %s from %s (%s, %d capture(s))"
              % (os.path.basename(args.doc), os.path.basename(args.from_json),
                 profile.get("measured_at") or "no measured_at", len(profile["captures"])))
        return 0
    paths = [os.path.join(args.captures, name) for name in DEFAULT]
    missing = [p for p in paths if not os.path.exists(p)]
    if missing:
        raise SystemExit("profile_phases: missing %s - fetch the corpus with bench/fetch_captures.py"
                         % ", ".join(os.path.basename(p) for p in missing))
    profile = {"cpu": cpu_model(),
               "python": platform.python_version(),
               # when, in UTC: a date derived from a commit depends on the runner's timezone, and a
               # measurement is not a commit
               "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime(
                   "%Y-%m-%dT%H:%M:%SZ"),
               "runs": RUNS,
               "captures": [measure(path) for path in paths]}
    atomic_io.write_json(args.out, profile, indent=2)
    atomic_io.write_text(args.doc, render(profile))
    for row in profile["captures"]:
        print("%-46s %6d pkts  run %6.1f ms  decode %5.1f  read %5.1f  handle %5.1f  render+write %5.1f"
              % (row["capture"][:46], row["packets"], row["run_ms"], row["decode_ms"], row["read_ms"],
                 row["handle_ms"], row["findings_ms"] + row["html_ms"] + row["json_ms"]))
    print("wrote %s and %s" % (os.path.relpath(args.out, ROOT), os.path.relpath(args.doc, ROOT)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
