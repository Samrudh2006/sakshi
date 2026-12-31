#!/usr/bin/env python3
"""Write the coverage block the page shows, from the tool, on a pinned capture.

The page's top block is the ``coverage`` command's own output on one capture. This
runs that command on the capture listed in bench/captures.json, after checking the
sha256, and writes bench/coverage-<capture>.txt so the page has a committed source
for those figures instead of a screenshot.

    python3 bench/make_coverage_fixture.py --dest /tmp/caps
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CAPTURE = "id1-cn_packet-injection.pcap"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", required=True, help="directory holding the fetched capture")
    args = ap.parse_args()

    path = os.path.join(args.dest, CAPTURE)
    if not os.path.exists(path):
        raise SystemExit(f"{path} is not there: run bench/fetch_captures.py first")
    manifest = json.load(open(os.path.join(HERE, "captures.json"), encoding="utf-8"))
    if isinstance(manifest, dict):
        manifest = manifest.get("captures", [])
    entry = next(c for c in manifest if c.get("file") == CAPTURE)
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if digest != entry["sha256"]:
        raise SystemExit(f"{CAPTURE} does not match its pinned sha256")

    out = subprocess.run([sys.executable, "-m", "sakshi", "coverage", CAPTURE],
                         cwd=args.dest, capture_output=True, encoding="utf-8", errors="replace",
                         env=dict(os.environ, PYTHONPATH=ROOT))
    if out.returncode != 0:
        raise SystemExit(f"coverage failed: {out.stderr.strip()[-400:]}")
    target = os.path.join(HERE, f"coverage-{CAPTURE}.txt")
    # atomic-exempt: builds a fixture by hand
    open(target, "w", encoding="utf-8").write(out.stdout)
    print(f"wrote {target} ({len(out.stdout.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
