#!/usr/bin/env python3
"""Fail when the mechanisms chart is not exactly what bench/results.json draws.

The chart is generated, not hand-written, so the only failure it can have is drift:
results.json re-measured and the picture left behind. This regenerates the block and
compares it byte for byte with the page, then checks that every number drawn in it is
a count the file supports.
"""
import importlib.util
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("render_mech_chart",
                                              ROOT / "scripts" / "render_mech_chart.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def main():
    html = mod.PAGE.read_text(encoding="utf-8")
    if mod.START not in html or mod.END not in html:
        print("FAIL markers missing from docs/index.html")
        return 1
    i = html.index(mod.START)
    j = html.index(mod.END) + len(mod.END)
    on_page = html[i:j]
    expected = mod.block()
    if on_page != expected:
        print("FAIL the chart on the page is not what bench/results.json draws: "
              "run scripts/render_mech_chart.py")
        return 1
    data = mod.rows()
    allowed = {str(r[2]) for r in data} | {str(sum(r[2] for r in data))} | {"0"}
    drawn = set(re.findall(r'class="cv">(\d+)<', on_page))
    stray = drawn - allowed
    if stray:
        print(f"FAIL the chart draws counts no capture supports: {sorted(stray)}")
        return 1
    print("mech chart matches bench/results.json: %d captures, %d findings"
          % (len(data), sum(r[2] for r in data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
