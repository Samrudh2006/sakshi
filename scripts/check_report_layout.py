#!/usr/bin/env python3
"""The report's file table must fit its box, and its digest must fit its width.

docs/GUARDS.md states the rule and the method: a value that is cut must say it was cut, and the
check that finds a cut is a measurement, not a rule read - render the page, then compare
clientWidth against scrollWidth on the cell, and documentElement.scrollWidth against innerWidth on
the page, at 1440 and at 390. Every one of the four faults that produced that section was in a page
whose stylesheet looked correct, which is why reading the CSS is not the check.

This is that measurement for the report the tool writes, on the fixture with the widest urls in it.
Four things are required at both widths:

  * no cell in the file table is wider than its own box;
  * the file table fits inside the wrapper that holds it, so nothing needs a sideways scroll;
  * the document does not scroll sideways;
  * the digest is the form the width calls for - the whole value above the phone breakpoint, the
    shortened form with its length below it.

A machine with no browser compares against bench/report-layout.json, which records one measured run
against the hash of the report module it measured. A report module that changed since then is a
failure rather than a pass on a stale measurement.

    python3 scripts/check_report_layout.py            # measure, or compare against the record
    python3 scripts/check_report_layout.py --record   # re-record, with a browser
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi import detect, report  # noqa: E402
from sakshi.analyzer import Analysis  # noqa: E402

# The fixture with the most findings and the most evidence rows among those that also carry
# carved files: 4 findings, 8 tables, 818 cells. A comfortable fixture proves the comfortable
# case, which is the one that never breaks.
CAPTURE = ROOT / "tests" / "fixtures" / "smb2-session.pcap"
RECORD = ROOT / "bench" / "report-layout.json"
WIDTHS = (1440, 390)
CHROME = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                           "/usr/bin/chromium", "/usr/bin/chromium-browser") if os.path.exists(p)), None)

MEASURE = """
<script>
setTimeout(function () {
  var f = document.getElementById('page'), w = f.contentWindow, d = f.contentDocument;
  var out = {inner: w.innerWidth, page_scroll: d.documentElement.scrollWidth};
  var t = d.querySelector('table.files');
  if (!t) { out.error = 'no table.files'; }
  else {
    var wrap = t.parentElement, cells = 0, clipped = [];
    var rows = t.querySelectorAll('tr');
    for (var i = 0; i < rows.length; i++) {
      var cs = rows[i].children;
      for (var j = 0; j < cs.length; j++) {
        cells++;
        if (cs[j].scrollWidth > cs[j].clientWidth + 1) {
          clipped.push(i + ':' + j + ' ' + cs[j].scrollWidth + '>' + cs[j].clientWidth);
        }
      }
    }
    out.cells = cells;
    out.clipped = clipped.slice(0, 8);
    out.rows = rows.length;
    out.table_w = Math.round(t.getBoundingClientRect().width);
    out.wrapper_client = wrap.clientWidth;
    out.wrapper_scroll = wrap.scrollWidth;
    var full = t.querySelector('.dg .full'), short = t.querySelector('.dg .short');
    out.digest = !full || !short ? 'missing'
      : (getComputedStyle(full).display === 'none' ? 'short' : 'full');
  }
  // The findings block: cards, their evidence tables, and every cell in every table.
  var cards = d.querySelectorAll('.finding'), card_clipped = [];
  for (var i = 0; i < cards.length; i++) {
    if (cards[i].scrollWidth > cards[i].clientWidth + 1) {
      card_clipped.push(i + ' ' + cards[i].scrollWidth + '>' + cards[i].clientWidth);
    }
  }
  var tables = d.querySelectorAll('table'), cells_all = 0, clipped_all = [], scrolling = 0;
  for (var i = 0; i < tables.length; i++) {
    var tw = tables[i].parentElement;
    if (tw && String(tw.className).indexOf('tw') >= 0 && tw.scrollWidth > tw.clientWidth + 1) {
      scrolling++;
    }
    var rs = tables[i].querySelectorAll('tr');
    for (var r = 0; r < rs.length; r++) {
      var cs = rs[r].children;
      for (var c = 0; c < cs.length; c++) {
        cells_all++;
        if (cs[c].scrollWidth > cs[c].clientWidth + 1 && cs[c].clientWidth > 0) {
          clipped_all.push(i + ':' + r + ':' + c + ' ' + cs[c].scrollWidth + '>' + cs[c].clientWidth);
        }
      }
    }
  }
  out.findings = cards.length;
  out.cards_clipped = card_clipped.slice(0, 6);
  out.tables = tables.length;
  out.tables_scrolling = scrolling;
  out.cells_all = cells_all;
  out.cells_clipped = clipped_all.slice(0, 8);
  document.documentElement.setAttribute('data-layout', JSON.stringify(out));
}, 1200);
</script>
"""


def module_sha() -> str:
    """A hash of the report module, so a record says which code it measured."""
    return hashlib.sha256((ROOT / "sakshi" / "report.py").read_bytes()).hexdigest()[:16]


CAPTURE_OVERRIDE = {"path": None}


def build_report() -> str:
    analysis = Analysis(str(CAPTURE_OVERRIDE["path"] or CAPTURE)).run()
    return report.render_html(analysis, detect.build_findings(analysis))


def render(width: int) -> dict:
    """Measure one width. A 390px viewport is an iframe, because Chrome will not open that narrow."""
    folder = pathlib.Path(tempfile.mkdtemp())
    # atomic-exempt: a temp file handed to the browser, never a tracked one
    (folder / "report.html").write_text(build_report(), encoding="utf-8")
    wrapper = ("<!doctype html><html><body style='margin:0'>"
               "<iframe id='page' src='report.html' style='width:%dpx;height:9000px;border:0'>"
               "</iframe>%s</body></html>" % (width, MEASURE))
    # atomic-exempt: a temp file handed to the browser, never a tracked one
    (folder / "wrapper.html").write_text(wrapper, encoding="utf-8")
    result = subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
         "--allow-file-access-from-files", "--hide-scrollbars",
         "--window-size=%d,1200" % max(width + 40, 640), "--virtual-time-budget=6000", "--dump-dom",
         (folder / "wrapper.html").as_uri()],
        capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    match = re.search(r'data-layout="(.*?)"', result.stdout, re.S)
    if not match:
        raise SystemExit("check_report_layout: the browser returned no measurement at %dpx" % width)
    raw = match.group(1).replace("&quot;", '"').replace("&amp;", "&").replace("&lt;", "<")
    return json.loads(raw)


def problems_at(width: int, m: dict) -> list:
    """Every way one measured width can be wrong, in the words the failure should be read in."""
    out = []
    if "error" in m:
        return ["%dpx: %s, so nothing was measured" % (width, m["error"])]
    # The file table: no cell past its box, the table inside its wrapper, the digest the width calls
    # for. Unchanged from the first version of this guard.
    if m["clipped"]:
        out.append("%dpx: %d of %d file-table cells are wider than their own box (%s) - a value cut "
                   "without a mark" % (width, len(m["clipped"]), m["cells"], ", ".join(m["clipped"])))
    if m["wrapper_scroll"] > m["wrapper_client"] + 1:
        out.append("%dpx: the file table is %dpx inside a %dpx wrapper, so it needs a sideways "
                   "scroll" % (width, m["table_w"], m["wrapper_client"]))
    want = "short" if width <= 700 else "full"
    if m.get("digest") != want:
        out.append("%dpx: the digest renders %r where this width calls for %r - a 64-character value "
                   "cannot fit 350px, and the whole value cannot be shortened on a desktop"
                   % (width, m.get("digest"), want))
    # The rest of the report: a finding card that holds something wider than itself, and any cell in
    # any table past its own box. Both are the same fault as the file table's, one level up.
    if not m.get("findings"):
        out.append("%dpx: no finding card was measured, so this run says nothing about the findings "
                   "block" % width)
    if m.get("cards_clipped"):
        out.append("%dpx: %d finding card(s) hold content wider than the card (%s)"
                   % (width, len(m["cards_clipped"]), ", ".join(m["cards_clipped"])))
    if m.get("cells_clipped"):
        out.append("%dpx: %d of %d cells across %d tables are wider than their own box (%s)"
                   % (width, len(m["cells_clipped"]), m["cells_all"], m["tables"],
                      ", ".join(m["cells_clipped"])))
    # Evidence tables scroll inside their wrapper on a phone by design, and must not on a desktop,
    # where there is room: measured 2026-12-10 at 1440, F01's evidence table was 1242px inside 1103.
    if width > 700 and m.get("tables_scrolling"):
        out.append("%dpx: %d table(s) need a sideways scroll at a width where the page has room for "
                   "them" % (width, m["tables_scrolling"]))
    if m["page_scroll"] > m["inner"] + 1:
        out.append("%dpx: the document scrolls sideways, %d against %d"
                   % (width, m["page_scroll"], m["inner"]))
    return out


def check_record() -> int:
    if not RECORD.exists():
        print("SKIPPED report layout: no browser here and no recorded measurement at %s, so the "
              "file table was not measured" % RECORD.relative_to(ROOT))
        return 3
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if record.get("module") != module_sha():
        print("FAIL the recorded layout predates this report module (record %s, module %s): "
              "re-record with a browser via --record"
              % (record.get("module"), module_sha()))
        return 1
    problems = []
    for width in WIDTHS:
        measured = record.get("widths", {}).get(str(width))
        if measured is None:
            problems.append("%dpx: the record holds no measurement" % width)
        else:
            problems += problems_at(width, measured)
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("the recorded report layout (%s) holds at %s and matches this report module"
          % (record.get("head", "unknown")[:7], " and ".join("%dpx" % w for w in WIDTHS)))
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--record" in argv:
        measured = {str(width): render(width) for width in WIDTHS}
        problems = []
        for width in WIDTHS:
            problems += problems_at(width, measured[str(width)])
        if problems:
            for problem in problems:
                print("FAIL " + problem)
            print("refusing to record a layout that breaks the rule it is meant to hold")
            return 1
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                              encoding="utf-8", errors="replace").stdout.strip()
        record = {"capture": os.path.basename(str(CAPTURE_OVERRIDE["path"] or CAPTURE)),
                  "measured_at": subprocess.run(
                      ["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], capture_output=True,
                      encoding="utf-8", errors="replace").stdout.strip(),
                  "head": head, "module": module_sha(), "widths": measured}
        RECORD.parent.mkdir(parents=True, exist_ok=True)
        atomic_io.write_text(str(RECORD), json.dumps(record, indent=1, sort_keys=True) + "\n")
        print("recorded %d widths into %s" % (len(measured), RECORD.relative_to(ROOT)))
        return 0
    if "--capture" in argv:
        CAPTURE_OVERRIDE["path"] = argv[argv.index("--capture") + 1]
    if not CHROME:
        return check_record()
    problems = []
    for width in WIDTHS:
        problems += problems_at(width, render(width))
    if problems:
        for problem in problems:
            print("FAIL " + problem)
        return 1
    print("report layout: no cell past its box in %s, the tables fit their wrappers, the document "
          "does not scroll sideways, and the digest matches the width - measured on %s at %s"
          % ("every table", os.path.basename(str(CAPTURE_OVERRIDE["path"] or CAPTURE)),
             " and ".join("%dpx" % w for w in WIDTHS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
