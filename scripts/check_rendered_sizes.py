#!/usr/bin/env python3
"""Every drawing on the page must be big enough to read, measured in a browser.

Counts and presence are not legibility: three charts once rendered as 240px grid items
inside a header while every guard passed, and a report figure sat at naturalWidth 0 behind
a lazy loader. Nothing static catches that, so this renders the page and reads the sizes.

It uses the browser that is on the machine, with no dependencies: a script appended to a
temporary copy of the page writes each drawing's measured box into the document, and
`--dump-dom` hands the DOM back. With no browser it says so and skips, rather than
pretending to have checked.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGE = ROOT / "docs" / "index.html"
CHROME = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                           "/usr/bin/chromium", "/usr/bin/chromium-browser") if os.path.exists(p)), None)
WIDTHS = (1440, 390)
# The measurement is recorded with the stylesheet it was taken under, so a machine with no browser can
# still answer the question the guard asks: does the page still render the drawings the record says it
# does? A changed stylesheet invalidates the record, and the guard says so rather than passing on a
# measurement of a page that no longer exists. Measured in a browser once, written down, and compared
# against a file from then on - a guard that needs a browser every run is a guard nobody runs.
RECORD = ROOT / "bench" / "rendered-sizes.json"


def stylesheet_sha() -> str:
    """A hash of the page's CSS, so a record can say which styles it measured."""
    text = PAGE.read_text(encoding="utf-8")
    blocks = re.findall(r"<style[^>]*>(.*?)</style>", text, re.S | re.I)
    return hashlib.sha256("".join(blocks).encode("utf-8")).hexdigest()[:16]


def check_record() -> int:
    """The browser-free path: the record must match this stylesheet, and meet the floor."""
    if not RECORD.exists():
        print("SKIPPED rendered-size check: no browser here and no recorded measurement at %s, so "
              "the drawings were not measured" % RECORD.relative_to(ROOT))
        return 3
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if record.get("stylesheet") != stylesheet_sha():
        print("FAIL the recorded measurement predates this stylesheet (record %s, page %s): re-record "
              "with a browser via --record" % (record.get("stylesheet"), stylesheet_sha()))
        return 1
    failures = 0
    for width in WIDTHS:
        sizes = record.get("widths", {}).get(str(width), [])
        shown = [s for s in sizes if not s.get("hidden")]
        if not shown:
            print("FAIL the record holds no drawings at %dpx" % width)
            failures += 1
            continue
        min_w, min_h = FLOOR[width]
        for s in shown:
            if s["w"] < min_w or s["h"] < min_h:
                print("FAIL %s (in .%s) rendered %dx%d at %dpx in the record, under the %dx%d floor"
                      % (s["tag"], s["parent"], s["w"], s["h"], width, min_w, min_h))
                failures += 1
    if failures:
        return 1
    print("the recorded measurement (%s, taken %s) meets the floor at %s and matches this stylesheet"
          % (record.get("head", "unknown")[:7], record.get("measured_at", "unknown"),
             " and ".join("%dpx" % w for w in WIDTHS)))
    return 0
# a chart, a figure: the smallest a drawing can be and still be read at that width
FLOOR = {1440: (300, 120), 390: (280, 120)}

MEASURE = """
<script>
window.addEventListener('load', function () {
  var out = [];
  document.querySelectorAll('main svg, main img, section svg, section img').forEach(function (el) {
    var r = el.getBoundingClientRect();
    var cs = getComputedStyle(el);
    out.push({tag: el.tagName.toLowerCase(), id: el.id || '',
              parent: (el.parentElement && el.parentElement.className) || '',
              w: Math.round(r.width), h: Math.round(r.height),
              display: cs.display, natural: el.naturalWidth === undefined ? -1 : el.naturalWidth,
              hidden: !el.getClientRects().length});
  });
  document.documentElement.setAttribute('data-sizes', JSON.stringify(out));
});
</script>
"""


def render(width):
    page = PAGE.read_text(encoding="utf-8")
    # the copy lives in a temp directory, so relative paths (img/, engine/) need the page's
    # own location as their base or every picture fails to load and measures as empty
    base = '<base href="%s/">' % (ROOT / "docs").as_uri()
    page = page.replace("<head>", "<head>\n" + base, 1)
    page = page.replace("</body>", MEASURE + "</body>")
    tmp = pathlib.Path(tempfile.mkdtemp()) / "index.html"
    # atomic-exempt: a temp file handed to the browser
    tmp.write_text(page, encoding="utf-8")
    result = subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
         "--window-size=%d,%d" % (width, 12000), "--virtual-time-budget=6000", "--dump-dom",
         tmp.as_uri()], capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    match = re.search(r'data-sizes="(.*?)"', result.stdout, re.S)
    if not match:
        raise SystemExit("FAIL the browser returned no measurements at %dpx" % width)
    raw = match.group(1).replace("&quot;", '"').replace("&amp;", "&")
    return json.loads(raw)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--record" in argv:
        measured = {str(width): render(width) for width in WIDTHS}
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
        record = {"measured_at": subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"],
                                                capture_output=True, encoding="utf-8", errors="replace").stdout.strip(),
                  "head": head, "stylesheet": stylesheet_sha(),
                  "widths": measured, "floor": {str(k): v for k, v in FLOOR.items()}}
        RECORD.parent.mkdir(parents=True, exist_ok=True)
        atomic_io.write_text(str(RECORD), json.dumps(record, indent=1, sort_keys=True) + "\n")
        print("recorded %d widths into %s" % (len(measured), RECORD.relative_to(ROOT)))
        return 0
    if not CHROME:
        return check_record()
    failures = 0
    for width in WIDTHS:
        sizes = render(width)
        hidden = [s for s in sizes if s.get("hidden")]
        shown = [s for s in sizes if not s.get("hidden")]
        if not shown:
            print("FAIL no drawings visible at %dpx - the page may not have loaded" % width)
            failures += 1
            continue
        min_w, min_h = FLOOR[width]
        if hidden:
            print("  %d drawing(s) hidden at %dpx by a responsive rule: %s"
                  % (len(hidden), width, ", ".join(sorted({s["parent"] or s["tag"] for s in hidden}))))
        for s in shown:
            if s["display"] == "none":
                print("FAIL %s (in .%s) is display:none at %dpx" % (s["tag"], s["parent"], width))
                failures += 1
                continue
            if s["w"] < min_w or s["h"] < min_h:
                print("FAIL %s (in .%s) renders %dx%d at %dpx, under the %dx%d floor"
                      % (s["tag"], s["parent"], s["w"], s["h"], width, min_w, min_h))
                failures += 1
            if s["tag"] == "img" and s["natural"] == 0:
                print("FAIL img (in .%s) has naturalWidth 0 at %dpx: it has not loaded" % (s["parent"], width))
                failures += 1
    if failures:
        return 1
    print("every drawing renders at or above the floor at %s" % " and ".join("%dpx" % w for w in WIDTHS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
