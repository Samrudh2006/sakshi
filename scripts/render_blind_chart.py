#!/usr/bin/env python3
"""Draw where the unread bytes are, against where the encrypted bytes are.

Two facts, one drawing. Unread bytes are coverage no parser reached; encrypted bytes
are opaque by design. The page used to fold them into one sentence and point the
reader at ciphertext; the committed measurement says the blind spot is protocol
coverage (HTTP and unparsed streams) while the encrypted bytes are almost entirely
TLS. Each bar is 100% of its own total and the totals differ by more than two orders
of magnitude, so they are drawn as composition with the absolute counts printed, not
to a shared scale that would make the unread bar invisible.

scripts/check_blind_chart.py regenerates the block and fails when the page disagrees.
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
START, END = "<!--blindchart:start-->", "<!--blindchart:end-->"
COLOURS = {"http": "var(--accent)", "unknown": "var(--state)", "framing": "#8fa0a6",
           "tls": "var(--indigo)"}
LABELS = {"http": "HTTP", "unknown": "no parser", "framing": "framing", "tls": "TLS"}


def totals():
    data = json.loads(RESULTS.read_text(encoding="utf-8"))
    unread, encrypted = {}, {}
    for cap in data["captures"]:
        for proto, counts in (cap.get("unread_by_protocol") or {}).items():
            unread[proto] = unread.get(proto, 0) + counts.get("unread", 0)
            encrypted[proto] = encrypted.get(proto, 0) + counts.get("encrypted", 0)
    return ({k: v for k, v in unread.items() if v}, {k: v for k, v in encrypted.items() if v})


def fmt(n):
    return "{:,}".format(n)


def bar(order, counts, y, width, label_w, title, value_w=130):
    total = sum(counts.values()) or 1
    out = [f'<text x="4" y="{y + 12}" class="cl">{title}</text>']
    x = label_w
    span = width - label_w - value_w
    for proto in order:
        n = counts.get(proto, 0)
        if not n:
            continue
        w = span * n / total
        if w < 2:            # a single byte in a 200 KB bar: draw a hairline, name it below
            w = 2
        out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="18" '
                   f'fill="{COLOURS[proto]}"><title>{LABELS[proto]}: {fmt(n)} bytes</title></rect>')
        x += w
    out.append(f'<text x="{x + 8:.1f}" y="{y + 13}" class="cv">{fmt(total)}</text>')
    return out


def block():
    unread, encrypted = totals()
    order = ["http", "unknown", "framing", "tls"]
    wide = ['<svg class="chart" viewBox="0 0 1100 200" role="img" '
            'aria-label="Where the unread bytes are against where the encrypted bytes are">',
            '<text x="0" y="16" class="ct">Where the unread bytes are, against where the encrypted bytes are</text>']
    wide += bar(order, unread, 40, 1100, 150, "unread")
    wide += bar(order, encrypted, 78, 1100, 150, "encrypted")
    lx = 150
    for proto in order:
        wide.append(f'<rect x="{lx}" y="112" width="10" height="10" fill="{COLOURS[proto]}"/>')
        wide.append(f'<text x="{lx + 14}" y="121" class="co">{LABELS[proto]}</text>')
        lx += 92
    wide.append(f'<text x="150" y="146" class="cl">HTTP {fmt(unread.get("http", 0))} &middot; '
                f'no parser {fmt(unread.get("unknown", 0))} &middot; framing {fmt(unread.get("framing", 0))} '
                f'&middot; TLS {fmt(unread.get("tls", 0))}</text>')
    wide.append(f'<text x="150" y="166" class="cl">each bar is 100% of its own total: unread '
                f'{fmt(sum(unread.values()))} bytes against encrypted {fmt(sum(encrypted.values()))} '
                f'bytes, from bench/results.json</text>')
    wide.append(f'<text x="150" y="186" class="cl">the single unread TLS byte is drawn as a hairline '
                f'and named here rather than rounded away</text>')
    wide.append('</svg>')
    narrow = ['<svg class="chart" viewBox="0 0 380 190" role="img" '
              'aria-label="Where the unread bytes are against where the encrypted bytes are">',
              '<text x="0" y="14" class="ct">Unread against encrypted</text>']
    narrow += bar(order, unread, 30, 380, 92, "unread", value_w=86)
    narrow += bar(order, encrypted, 64, 380, 92, "encrypted", value_w=86)
    narrow.append(f'<text x="0" y="106" class="cl">HTTP {fmt(unread.get("http", 0))} &middot; no parser '
                  f'{fmt(unread.get("unknown", 0))}</text>')
    narrow.append(f'<text x="0" y="124" class="cl">framing {fmt(unread.get("framing", 0))} &middot; '
                  f'TLS {fmt(unread.get("tls", 0))} unread</text>')
    narrow.append(f'<text x="0" y="146" class="cl">unread {fmt(sum(unread.values()))} bytes against '
                  f'encrypted {fmt(sum(encrypted.values()))}</text>')
    narrow.append(f'<text x="0" y="164" class="cl">each bar is 100% of its own total</text>')
    narrow.append('</svg>')
    return ("%s\n<div class=\"wide-only\">\n%s\n</div>\n<div class=\"narrow-only\">\n%s\n</div>\n%s"
            % (START, "\n".join(wide), "\n".join(narrow), END))


def main():
    html = PAGE.read_text(encoding="utf-8")
    if START not in html or END not in html:
        raise SystemExit("render_blind_chart: markers missing from docs/index.html")
    i = html.index(START)
    j = html.index(END) + len(END)
    atomic_io.write_text(str(PAGE), html[:i] + block() + html[j:])
    unread, encrypted = totals()
    print("blind chart written: unread %s bytes, encrypted %s bytes"
          % (fmt(sum(unread.values())), fmt(sum(encrypted.values()))))


if __name__ == "__main__":
    sys.exit(main())
