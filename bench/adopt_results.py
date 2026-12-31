#!/usr/bin/env python3
"""Adopt a fresh measurement as the committed one, but only if the guards agree.

bench/results.json is written by bench/measure.py against the published corpus; the nightly
job re-measures and compares, and it uploads its fresh file as an artifact. Until this
script existed, adopting that file meant copying it over by hand and hoping the page still
matched, which is how a committed number and a page number drift apart.

So: take the fresh file, check it covers the same captures, write it, then run the guards
that read it. If any guard fails the original file is put back and the script exits non-zero
with the guard's own words, so a bad adoption cannot land.

    python3 bench/adopt_results.py --fresh /path/to/results.json [--dry-run]
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
COMMITTED = os.path.join(HERE, "results.json")

# the guards that read bench/results.json; each must pass before an adoption stands
GUARDS = [
    ("scripts/check_page.py", []),
    ("bench/render_measurements.py", ["--check"]),
    ("scripts/render_figures.py", ["--check"]),
    ("scripts/check_readme_row_numbers.py", ["--repo", "."]),
    ("scripts/check_svg_claims.py", ["--repo", "."]),
]


def run(path, extra):
    return subprocess.run([sys.executable, os.path.join(ROOT, path)] + extra,
                          cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")


def main():
    ap = argparse.ArgumentParser(description="adopt a fresh bench measurement")
    ap.add_argument("--fresh", required=True, help="results.json written by bench/measure.py")
    ap.add_argument("--dry-run", action="store_true", help="say what would change, write nothing")
    args = ap.parse_args()

    committed = json.load(open(COMMITTED, encoding="utf-8"))
    fresh = json.load(open(args.fresh, encoding="utf-8"))

    old = {c["capture"] for c in committed["captures"]}
    new = {c["capture"] for c in fresh["captures"]}
    if old != new:
        print("refusing to adopt: the fresh run covers %d captures, the committed one %d"
              % (len(new), len(old)))
        for name in sorted(old - new):
            print("  missing from the fresh run: %s" % name)
        for name in sorted(new - old):
            print("  not in the committed file: %s" % name)
        return 1

    changed = [k for k in ("captures", "packets", "bytes", "reconciled_all")
               if committed["totals"].get(k) != fresh["totals"].get(k)]
    for c in fresh["captures"]:
        before = next((x for x in committed["captures"] if x["capture"] == c["capture"]), {})
        for field in ("packets", "bytes", "gap_percent", "encrypted_percent"):
            if before.get(field) != c.get(field):
                changed.append("%s %s: %r -> %r" % (c["capture"], field,
                                                    before.get(field), c.get(field)))
    if changed:
        print("this adoption changes: %s" % ", ".join(changed[:10]))
    else:
        print("the fresh run matches the committed file field for field")

    if args.dry_run:
        return 0

    if os.path.samefile(args.fresh, COMMITTED):
        print("the fresh file is the committed one; nothing to adopt")
        return 0
    backup = tempfile.mkstemp(suffix=".json")[1]
    shutil.copy2(COMMITTED, backup)
    shutil.copy2(args.fresh, COMMITTED)
    failures = []
    for path, extra in GUARDS:
        result = run(path, extra)
        print("  %-40s %s" % (path, "ok" if result.returncode == 0 else "FAILED"))
        if result.returncode != 0:
            failures.append((path, (result.stdout or result.stderr).strip().splitlines()[-3:]))
    if failures:
        shutil.copy2(backup, COMMITTED)
        print("rolled back: bench/results.json is unchanged")
        for path, lines in failures:
            print("  %s:" % path)
            for line in lines:
                print("    %s" % line)
        return 1
    os.unlink(backup)
    print("adopted: bench/results.json now holds the fresh measurement, and every guard agrees")
    return 0


if __name__ == "__main__":
    sys.exit(main())
