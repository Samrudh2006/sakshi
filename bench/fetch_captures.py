#!/usr/bin/env python3
"""Fetch the captures this project is measured on, from their publishers.

Nothing here is generated or mocked: every file is the publisher's own capture,
listed in bench/captures.json with its source page and the sha256 this project
measured with. A re-run checks the sha256 and says so, so the numbers in
docs/MEASUREMENTS.md either reproduce byte for byte or the tool tells you the
file changed.

Being a good citizen is part of the contract, because the corpus depends on two
small publishers staying up:

  * one request per second at most, enforced in this script rather than assumed;
  * a descriptive User-Agent with the repository URL;
  * a file already on disk is not downloaded again;
  * malware-traffic-analysis.net zips are password protected with
    ``infected_<YYYY-MM-DD>``; the password comes from the manifest, not from
    guessing at the archive.

Usage:
    python bench/fetch_captures.py --dest captures
    python bench/fetch_captures.py --dest captures --only 2026-11-16
    python bench/fetch_captures.py --dest captures --check   # verify only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import time
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MANIFEST = os.path.join(HERE, "captures.json")
UA = {"User-Agent": "sakshi/1.0 (+https://github.com/Samrudh2006/sakshi; research)"}
POLITE_SECONDS = 1.0

_last_request = [0.0]


def _get(url: str, dest: str) -> None:
    wait = POLITE_SECONDS - (time.time() - _last_request[0])
    if wait > 0:
        time.sleep(wait)
    req = urllib.request.Request(url, headers=UA)
    # atomic-exempt: downloads a capture into a scratch directory
    with urllib.request.urlopen(req, timeout=180) as resp, open(dest, "wb") as fh:
        fh.write(resp.read())
    _last_request[0] = time.time()


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _zip_password(entry: dict) -> bytes:
    return (entry.get("zip_password") or "").encode()


def fetch_one(entry: dict, dest: str, check_only: bool) -> dict:
    target = os.path.join(dest, entry["file"])
    want = entry.get("sha256")
    if os.path.exists(target):
        got = sha256(target)
        if want and got != want:
            return {"file": entry["file"], "status": "sha256-mismatch", "want": want, "got": got}
        return {"file": entry["file"], "status": "have", "sha256": got}
    if check_only:
        return {"file": entry["file"], "status": "missing"}

    fixture = entry.get("fixture")
    if fixture:
        # A capture that ships with the repository: the file is committed under
        # tests/fixtures, so measuring it needs no publisher and no key. It is
        # still sha256-checked, because a fixture edited in place would move a
        # published number without anyone noticing.
        src = os.path.join(ROOT, fixture)
        if not os.path.exists(src):
            return {"file": entry["file"], "status": "fixture-missing", "fixture": fixture}
        shutil.copyfile(src, target)
        got = sha256(target)
        status = "ok" if (not want or got == want) else "sha256-mismatch"
        return {"file": entry["file"], "status": status, "sha256": got, "want": want}

    url = entry.get("download")
    if not url:
        return {"file": entry["file"], "status": "no-source"}
    tmp = target + ".part"
    print("fetch %s" % url)
    _get(url, tmp)
    if url.endswith(".zip"):
        with zipfile.ZipFile(tmp) as zf:
            pwd = _zip_password(entry) or None
            zf.extractall(dest, pwd=pwd)
        os.remove(tmp)
        if not os.path.exists(target):
            names = []
            with zipfile.ZipFile(target + ".zip") if os.path.exists(target + ".zip") else open(os.devnull):
                pass
            return {"file": entry["file"], "status": "not-in-archive", "names": names}
    else:
        os.rename(tmp, target)
    got = sha256(target)
    status = "ok" if (not want or got == want) else "sha256-mismatch"
    return {"file": entry["file"], "status": status, "sha256": got, "want": want}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default=os.environ.get("SAKSHI_CAPTURES", "captures"))
    ap.add_argument("--only", action="append", default=None,
                    help="fetch only entries whose file or date matches this substring")
    ap.add_argument("--check", action="store_true", help="verify what is on disk, download nothing")
    ap.add_argument("--print-manifest", action="store_true", help="write sha256 values back into bench/captures.json")
    args = ap.parse_args()

    with open(MANIFEST) as fh:
        manifest = json.load(fh)
    os.makedirs(args.dest, exist_ok=True)

    results = []
    for entry in manifest["captures"]:
        if args.only and not any(o in entry["file"] for o in args.only):
            continue
        try:
            results.append(fetch_one(entry, args.dest, args.check))
        except Exception as exc:  # noqa: BLE001 - reported, not swallowed
            results.append({"file": entry["file"], "status": "error", "error": str(exc)})
        print("  %s: %s" % (results[-1]["file"], results[-1]["status"]))

    if args.print_manifest:
        by_file = {r["file"]: r for r in results}
        for entry in manifest["captures"]:
            row = by_file.get(entry["file"])
            if row and row.get("sha256"):
                entry["sha256"] = row["sha256"]
        # atomic-exempt: rewrites the manifest only under --print-manifest, by hand
        with open(MANIFEST, "w") as fh:
            json.dump(manifest, fh, indent=1)
            fh.write("\n")
        print("wrote sha256 values into bench/captures.json")

    bad = [r for r in results if r["status"] not in ("ok", "have")]
    if bad:
        print("\n%d of %d captures are not as the manifest describes:" % (len(bad), len(results)))
        for r in bad:
            print("  %s: %s" % (r["file"], r["status"]))
        return 1
    print("\n%d of %d captures verified" % (len(results), len(results)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
