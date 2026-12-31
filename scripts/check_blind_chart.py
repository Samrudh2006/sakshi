#!/usr/bin/env python3
"""Fail when the blind-spot chart is not exactly what bench/results.json draws."""
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("render_blind_chart",
                                              ROOT / "scripts" / "render_blind_chart.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="the blind-spot chart is what results.json draws")
    parser.add_argument("--page", default="", help="check this page instead of docs/index.html")
    args = parser.parse_args(argv)
    page = pathlib.Path(args.page) if args.page else mod.PAGE
    html = page.read_text(encoding="utf-8")
    if mod.START not in html or mod.END not in html:
        print("FAIL markers missing from %s" % page)
        return 1
    on_page = html[html.index(mod.START):html.index(mod.END) + len(mod.END)]
    if on_page != mod.block():
        print("FAIL the chart on the page is not what bench/results.json draws: "
              "run scripts/render_blind_chart.py")
        return 1
    unread, encrypted = mod.totals()
    if sum(unread.values()) <= 0:
        print("FAIL no unread bytes attributed in bench/results.json")
        return 1
    print("blind chart matches bench/results.json: unread %s, encrypted %s bytes"
          % (mod.fmt(sum(unread.values())), mod.fmt(sum(encrypted.values()))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
