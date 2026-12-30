#!/usr/bin/env python3
"""Every published figure carries the conditions a reader needs, or says it has none.

A hub that prints this tool's figures copies each one's note at the pin. A figure with no note
prints bare: the number appears with nothing to say what it counts, what machine produced it or
what its denominator is, and a reader cannot tell it from a number measured another way.

So each entry in results/figures.json must carry a non-empty name, value and note. An empty note
is allowed only when the figure has no condition worth stating - and then the field says so in
words rather than being absent, because an absent field is indistinguishable from an oversight.

Two entries sharing a name, or two sharing a hub_name, are refused: the hub matches by those, and
a duplicate makes the match a coin toss.

    python3 scripts/check_figures_record.py
    python3 scripts/check_figures_record.py --self-test
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join(ROOT, "results", "figures.json")


def problems(figures) -> list:
    found = []
    names, hubs = {}, {}
    for index, figure in enumerate(figures):
        label = figure.get("name") or "figure %d" % index
        for field in ("name", "value", "note"):
            value = figure.get(field)
            if not str(value or "").strip():
                found.append("%s: no %s, so a hub printing it has nothing to say about it"
                             % (label, field))
        hub = figure.get("hub_name")
        if hub is not None and not str(hub).strip():
            found.append("%s: hub_name is present and empty; drop it or name the hub's row"
                         % label)
        if figure.get("name"):
            names.setdefault(figure["name"], []).append(label)
        if hub:
            hubs.setdefault(hub, []).append(label)
    for name, seen in names.items():
        if len(seen) > 1:
            found.append("two figures share the name %r" % name)
    for hub, seen in hubs.items():
        if len(seen) > 1:
            found.append("two figures claim the same hub row %r: the hub's match is a coin toss"
                         % hub)
    return found


def self_test() -> int:
    good = [{"name": "a", "value": "1", "note": "measured on one machine"}]
    if problems(good):
        print("FAIL a well-formed figure was rejected", file=sys.stderr)
        return 1
    if not problems([{"name": "a", "value": "1", "note": ""}]):
        print("FAIL a figure with no note was accepted", file=sys.stderr)
        return 1
    if not problems(good + good):
        print("FAIL two figures with the same name were accepted", file=sys.stderr)
        return 1
    if not problems([{"name": "a", "value": "1", "note": "n", "hub_name": ""}]):
        print("FAIL an empty hub_name was accepted", file=sys.stderr)
        return 1
    print("ok   a missing note, a duplicate name and an empty hub_name are all rejected")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    with open(RECORD, encoding="utf-8") as fh:
        document = json.load(fh)
    figures = document.get("figures") or []
    found = problems(figures)
    for problem in found:
        print("FAIL " + problem, file=sys.stderr)
    if found:
        return 1
    with_hub = len([f for f in figures if f.get("hub_name")])
    print("ok   %d figure(s), every one with a note; %d name a hub row"
          % (len(figures), with_hub))
    return 0


if __name__ == "__main__":
    sys.exit(main())
