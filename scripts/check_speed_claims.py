#!/usr/bin/env python3
"""Fail when the speed the page and README state is not the speed bench/speed.json measured.

The claim used to read "8.4 MB in 0.26 s, 47 MB in 0.93 s" in both files, carried
over from an ad-hoc run nobody could reproduce: the capture is 8.6 MB and re-running
it here takes 0.15 s. A number that only another document vouches for is not measured,
so bench/speed.json now records the run (file, bytes, three cold times, sha256) and
this guard requires the page and the README to print those figures.
"""
import json
import pathlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEED = ROOT / "bench" / "speed.json"
TARGETS = [ROOT / "docs" / "index.html", ROOT / "README.md"]


def main():
    data = json.loads(SPEED.read_text(encoding="utf-8"))
    env = data.get("environment") or {}
    if not env.get("cpu_model") or not env.get("cpu_count"):
        print("FAIL bench/speed.json records no machine: a parse time without its hardware "
              "is not reproducible")
        return 1
    # A rate without its denominator is a number nobody can act on: the cost of a scan is per
    # packet, so MB/s moves with packet size for identical code. Every claim prints bytes, packets,
    # seconds and the packet rate, and all four are required.
    tokens = []
    for f in data["files"]:
        tokens.append(f"{f['file_bytes'] / 1e6:.1f} MB")
        tokens.append(f"{f['packets']:,} packets")
        tokens.append(f"{f['seconds_median']:.2f} s")
        tokens.append(f"{f['packets_per_second']:,} packets/s")
    failures = []
    for path in TARGETS:
        text = page_text.read(str(path)) if path.suffix == ".html" else path.read_text(encoding="utf-8")
        for tok in tokens:
            if tok not in text:
                failures.append(f"{path.name}: no {tok!r} from bench/speed.json")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        return 1
    print(f"speed claims match bench/speed.json: {', '.join(tokens)} "
          f"on {env['cpu_model']} x{env['cpu_count']} - bytes, packets, seconds and packets/s, "
          f"because the cost is per packet")
    return 0


if __name__ == "__main__":
    sys.exit(main())
