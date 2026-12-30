#!/usr/bin/env python3
"""Draw the mechanisms chart from bench/results.json, into the page between markers.

The mechanisms section is the longest stretch of prose on the page and its numbers
sat in a right-hand rail with no shape. This draws where the 21 findings come from,
by severity, one bar per capture, straight out of the committed results file, and
writes it between <!--mechchart:start--> and <!--mechchart:end--> in docs/index.html.

scripts/check_mech_chart.py regenerates the block and fails when the page disagrees,
so the picture cannot drift from the numbers that own it. Run this after any change
to bench/results.json.
"""
import json
import pathlib
import re
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
RESULTS = ROOT / "bench" / "results.json"
START, END = "<!--mechchart:start-->", "<!--mechchart:end-->"
SEVERITIES = [("high", "var(--state)"), ("medium", "var(--accent)"),
              ("low", "var(--indigo)"), ("info", "#8fa0a6")]


def rows():
    data = json.loads(RESULTS.read_text(encoding="utf-8"))
    out = []
    for cap in data["captures"]:
        counts = {name: 0 for name, _ in SEVERITIES}
        for finding in cap["findings"]:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        out.append((cap["capture"], counts, len(cap["findings"])))
    return out


def label(name):
    base = name.replace(".pcap", "")
    m = re.match(r"(\d{4}-\d{2}-\d{2})", base)
    if m:
        return m.group(1)
    # a capture named after its publisher keeps only that word: hao123, id1
    return re.split(r"[-_]", base)[0][:12]


def bars(data, width, label_w, bar_w, row_h, title, caption_x=None, caption=None):
    total = sum(r[2] for r in data)
    peak = max(r[2] for r in data) or 1
    scale = bar_w / float(peak)
    out = [f'<svg class="chart" viewBox="0 0 {width} {40 + len(data) * row_h + 46}" role="img" '
           f'aria-label="{title}">',
           f'<text x="0" y="16" class="ct">{title}</text>']
    y = 44
    for name, counts, count in data:
        out.append(f'<text x="4" y="{y + 12}" class="cl">{label(name)}</text>')
        x = label_w
        for sev, colour in SEVERITIES:
            n = counts.get(sev, 0)
            if not n:
                continue
            w = n * scale
            out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="16" fill="{colour}">'
                       f'<title>{label(name)}: {n} {sev}</title></rect>')
            x += w
        out.append(f'<text x="{x + 6:.1f}" y="{y + 12}" class="cv">{count}</text>')
        y += row_h
    lx = label_w
    for sev, colour in SEVERITIES:
        out.append(f'<rect x="{lx}" y="{y + 6}" width="10" height="10" fill="{colour}"/>')
        out.append(f'<text x="{lx + 14}" y="{y + 15}" class="co">{sev}</text>')
        lx += 78
    if caption is None:
        caption = "%d findings across %d captures, from bench/results.json" % (total, len(data))
    out.append(f'<text x="{caption_x if caption_x is not None else label_w}" y="{y + 38}" '
               f'class="cl">{caption}</text>')
    out.append('</svg>')
    return "\n".join(out)


def block():
    data = rows()
    wide = bars(data, 1100, 300, 700, 30, "Where the 21 findings come from")
    narrow = bars(data, 380, 120, 190, 30, "Findings by capture", caption_x=4,
                  caption="%d findings, %d captures" % (sum(r[2] for r in data), len(data)))
    return ("%s\n<div class=\"wide-only\">\n%s\n</div>\n<div class=\"narrow-only\">\n%s\n</div>\n%s"
            % (START, wide, narrow, END))


def main():
    html = PAGE.read_text(encoding="utf-8")
    if START not in html or END not in html:
        raise SystemExit("render_mech_chart: markers missing from docs/index.html")
    i = html.index(START)
    j = html.index(END) + len(END)
    atomic_io.write_text(str(PAGE), html[:i] + block() + html[j:])
    print("mech chart written: %d captures, %d findings"
          % (len(rows()), sum(r[2] for r in rows())))


if __name__ == "__main__":
    sys.exit(main())
