#!/usr/bin/env python3
"""Publish every figure sakshi stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance:
it says where a number came from, and it stops being a useful gate the moment a
history is rewritten or a clone is shallow, because then a correct number looks
untraceable. This file is the gate instead. Each figure names the file it lives in
and the key inside it, so anyone - a person, a hub page, a guard - can read the
value at HEAD and compare it without knowing a single commit id.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees

Nothing here is typed from memory: every value is read out of the file that owns
it, and the check re-reads that file, so a number that moves in the measurement
and not here is a red build rather than a stale page.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

MALWARE = "bench/results.json"
INDUSTRIAL = "bench/results-industrial.json"
MODBUS = "eval/modbus-write.json"
OPCUA = "eval/opcua-securitypolicy-none.json"

# (name, file, keys, format, note). The first key is the figure itself; a second
# key is published beside it and summed only when the note says so.
FIGURES = [
    ("Captures measured", MALWARE, ["totals.captures"], "int",
     "six malware exercises and two benign captures, all public"),
    ("Packets measured", MALWARE, ["totals.packets"], "int", "every packet in the eight captures"),
    ("Bytes measured", MALWARE, ["totals.bytes"], "int", "captured bytes, every one classed"),
    ("Published indicators surfaced", MALWARE, ["totals.indicators_surfaced"], "int",
     "33 domains and 5 IPs from the publishers' own answer files"),
    ("Domains surfaced", MALWARE, ["totals.domains_surfaced"], "int", "of the 33 the answers name"),
    ("IP addresses surfaced", MALWARE, ["totals.ips_surfaced"], "int", "of the 5 the answers name"),
    ("Industrial captures", INDUSTRIAL, ["totals.captures"], "int",
     "OT captures shipped as fixtures, so they reproduce without a publisher"),
    ("Industrial packets", INDUSTRIAL, ["totals.packets"], "int", "across the nine OT captures"),
    ("Industrial bytes", INDUSTRIAL, ["totals.bytes"], "int", "across the nine OT captures"),
    ("Modbus capture inspected", MODBUS, ["coverage.classes.inspected.percent"], "pct",
     "share of the 118-packet Modbus capture's bytes a parser read"),
    ("OPC UA capture inspected", OPCUA, ["coverage.classes.inspected.percent"], "pct",
     "share of the 90-packet OPC UA capture's bytes a parser read"),
]


def read_json(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def resolve(document, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def formatted(number, style: str) -> str:
    if style == "pct":
        return "%.2f%%" % float(number)
    return "{:,}".format(int(number))


def build() -> dict:
    figures = []
    for name, rel, keys, style, note in FIGURES:
        document = read_json(rel)
        computed = [resolve(document, key) for key in keys]
        figures.append({
            "name": name,
            "value": formatted(computed[0], style),
            "file": rel,
            "keys": keys,
            "computed": computed[0] if len(computed) == 1 else sum(computed),
            "format": style,
            "note": note,
            "derivable": True,
        })
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key "
                    "inside it. A citation reads this file at HEAD; a commit is provenance, "
                    "not the gate.",
        "tool": "sakshi",
        "figures": figures,
    }


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)",
              file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        published = json.load(handle)
    wanted = build()
    problems = []
    for figure in wanted["figures"]:
        match = next((f for f in published.get("figures", [])
                      if f["name"] == figure["name"]), None)
        if not match:
            problems.append("%r is not published in results/figures.json" % figure["name"])
            continue
        if match.get("value") != figure["value"]:
            problems.append("%r publishes %s; %s says %s"
                            % (figure["name"], match.get("value"), figure["file"], figure["value"]))
        if match.get("file") != figure["file"] or match.get("keys") != figure["keys"]:
            problems.append("%r cites %s %s; the generator reads %s %s"
                            % (figure["name"], match.get("file"), match.get("keys"),
                               figure["file"], figure["keys"]))
    extra = {f["name"] for f in published.get("figures", [])} - {f["name"] for f in wanted["figures"]}
    for name in sorted(extra):
        problems.append("%r is published but no longer generated" % name)
    if problems:
        for problem in problems:
            print("figures: " + problem, file=sys.stderr)
        return 1
    print("figures: %d published, every value matches its file at HEAD" % len(published["figures"]))
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--check" in argv:
        return check()
    document = build()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=1)
        handle.write("\n")
    print("wrote %s: %d figures" % (os.path.relpath(OUT, ROOT), len(document["figures"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
