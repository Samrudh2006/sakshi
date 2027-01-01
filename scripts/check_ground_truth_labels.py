#!/usr/bin/env python3
"""A published hash is a hash the exercise's notes label as one, and nothing else.

bench/ground-truth/mta-2026.json is the published answer every comparison on the page is measured
against, and it is produced by a regex over prose. A regex that accepts any 64 hex characters
accepts a visitor id in a beacon, a campaign identifier inside a command line, and a URL query
parameter, and each one of those becomes a "published file hash" the tool is then scored against.
The figure on the page was 15 hashes when five of them were not files.

So this guard refuses a ground-truth file where a published hash did not come from a stated label:

  * every entry carries `files` (the labelled records) and `unlabelled` (what was refused);
  * every hash in `sha256` appears in `files`, and every labelled hash appears in `sha256`;
  * no string is counted as published and refused at the same time;
  * every record is 64 lowercase hex characters and says where the notes state it - a section, a
    file name, or a location - because a hash with no label is exactly what this refuses.

Exit 0 when the file obeys the rule, 1 when it does not, 3 when there is nothing to check.

    python3 scripts/check_ground_truth_labels.py
    python3 scripts/check_ground_truth_labels.py --json bench/ground-truth/mta-2026.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRUTH = os.path.join(ROOT, "bench", "ground-truth", "mta-2026.json")

HEX64 = re.compile(r"^[a-f0-9]{64}$")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def check(truth):
    """Return (problems, published, refused, records) for one ground-truth file."""
    problems = []
    published = refused = records = 0
    for exercise in sorted(truth):
        entry = truth[exercise]
        for field in ("files", "unlabelled", "sha256"):
            if field not in entry:
                problems.append("%s: no %s key, so a hash here was counted without a label"
                                % (exercise, field))
        if "files" not in entry or "sha256" not in entry:
            continue
        labelled = []
        for record in entry["files"]:
            records += 1
            digest = record.get("sha256", "")
            if not HEX64.match(digest):
                problems.append("%s: record %r is not 64 lowercase hex characters"
                                % (exercise, digest[:70]))
            if not (record.get("section") or record.get("name") or record.get("location")):
                problems.append("%s: record %s carries no section, name or location, so nothing "
                                "in the notes labels it as that file" % (exercise, digest[:16]))
            labelled.append(digest)
        published += len(entry["sha256"])
        refused += len(entry.get("unlabelled") or [])
        unlabelled = set(entry.get("unlabelled") or [])
        for digest in entry["sha256"]:
            if digest not in labelled:
                problems.append("%s: %s is counted as a published hash but no label in the notes "
                                "states it" % (exercise, digest[:16]))
        for digest in labelled:
            if digest not in entry["sha256"]:
                problems.append("%s: %s is labelled in the notes but not counted as published"
                                % (exercise, digest[:16]))
        both = set(entry["sha256"]) & unlabelled
        for digest in sorted(both):
            problems.append("%s: %s is both published and refused" % (exercise, digest[:16]))
    return problems, published, refused, records


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", default=TRUTH)
    args = parser.parse_args(argv)
    if not os.path.exists(args.json):
        print("SKIP ground truth: %s does not exist" % args.json)
        return 3
    truth = load(args.json)
    if not truth:
        print("SKIP ground truth: %s lists no exercises" % args.json)
        return 3
    problems, published, refused, records = check(truth)
    if problems:
        for problem in problems[:20]:
            print("FAIL %s" % problem)
        if len(problems) > 20:
            print("FAIL ... and %d more" % (len(problems) - 20))
        return 1
    print("ground truth: %d published file hashes across %d exercises, every one labelled in its "
          "notes; %d records carry their section or location; %d unlabelled 64-hex strings refused"
          % (published, len(truth), records, refused))
    return 0


if __name__ == "__main__":
    sys.exit(main())
