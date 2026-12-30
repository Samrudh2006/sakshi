#!/usr/bin/env python3
"""Fail when a threshold published in docs/METHOD.md is not the number the code applies.

docs/METHOD.md is the page a reader trusts when they want to know why a finding fired. It
states the DGA weights, the DGA gate, the tunnelling, NXDOMAIN, beacon and scan thresholds as
prose and as a table. Until now those numbers were written out twice: once in the document and
once as literals inside sakshi/detect.py, with nothing connecting them. A published threshold
that has drifted from the applied one is worse than an unpublished one, because it reads as
the rule.

So the numbers are named constants in sakshi/detect.py, and this builds the sentence each one
has to appear in from the constant itself. It does not parse the document looking for digits;
it requires the exact published form, so a number that changes without the document changing
fails here, and so does a reworded sentence that no longer states the number at all.

    python3 scripts/check_method_thresholds.py
    python3 scripts/check_method_thresholds.py --self-test
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi.detect import (BEACON, DGA_FEATURE, DGA_GATE, DGA_WEIGHT, NXDOMAIN_BURST,  # noqa: E402
                           SCAN, TUNNEL)

METHOD = os.path.join(ROOT, "docs", "METHOD.md")


def expected(constants) -> list:
    """The published form of every threshold, built from the constant, with its name."""
    weight = lambda key: "%.2f" % constants["DGA_WEIGHT"][key]  # noqa: E731
    feature = lambda key: "%g" % constants["DGA_FEATURE"][key]  # noqa: E731
    gate = lambda key: "%g" % constants["DGA_GATE"][key]  # noqa: E731
    out = [
        ("DGA weight, long label",
         "| label length >= %s | +%s |" % (feature("length_long"), weight("length_long"))),
        ("DGA weight, very long label",
         "| label length >= %s | +%s |" % (feature("length_very_long"),
                                           weight("length_very_long"))),
        ("DGA weight, entropy",
         "| entropy >= %s bits | +%s |" % (feature("entropy"), weight("entropy"))),
        ("DGA weight, digit ratio",
         "| digit ratio >= %s | +%s |" % (feature("digit_ratio"), weight("digit_ratio"))),
        ("DGA weight, consonant run",
         "| consonant run >= %s | +%s |" % (feature("consonant_run"),
                                            weight("consonant_run"))),
        ("DGA weight, vowel ratio",
         "| vowel ratio <= %s | +%s |" % (feature("vowel_ratio"), weight("vowel_ratio"))),
        ("DGA weight, no vowels", "| no vowels at all | +%s |" % weight("no_vowels")),
        ("DGA weight, digits with no vowels",
         "| digits with almost no vowels (digit ratio >= %s and vowel ratio <= %s) | +%s |"
         % (feature("digit_ratio"), feature("digits_no_vowels_vowel_ratio"),
            weight("digits_no_vowels"))),
        ("DGA weight, hex-looking label",
         "| hex-looking label, length >= %s | +%s |" % (feature("hex_length"),
                                                        weight("hex_like"))),
        ("DGA penalty, hyphen", "| each hyphen | -%s |" % weight("hyphen")),
        ("DGA gate, score", "score is >= %.2f" % constants["DGA_GATE"]["score"]),
        ("DGA gate, strong indicator",
         "digit ratio >= %s, vowel ratio <= %s, consonant run >= %s, or entropy >= %s"
         % (gate("digit_ratio"), gate("vowel_ratio"), gate("consonant_run"), gate("entropy"))),
        ("DGA gate, label length", "at least %s characters" % gate("label_length")),
        ("tunnelling, unique names",
         "At least %s unique names under one parent domain"
         % "%g" % constants["TUNNEL"]["unique_names"]),
        ("tunnelling, long labels",
         "%g queries with labels of %g+ characters"
         % (constants["TUNNEL"]["long_labels"], constants["TUNNEL"]["long_label"])),
        ("tunnelling, txt queries",
         "%g TXT/NULL/ANY queries" % constants["TUNNEL"]["txt_queries"]),
        ("tunnelling, high severity",
         "High severity when %g+ unique names and %g+ TXT or %g+ long labels"
         % (constants["TUNNEL"]["high_unique_names"], constants["TUNNEL"]["high_txt"],
            constants["TUNNEL"]["high_long_labels"])),
        ("NXDOMAIN burst",
         "%d or more distinct names answered NXDOMAIN" % constants["NXDOMAIN_BURST"]),
        ("beacon, connections and interval",
         "least %g starts and %g inter-arrival deltas with a mean of at least %g seconds"
         % (constants["BEACON"]["connections"], constants["BEACON"]["deltas"],
            constants["BEACON"]["mean_interval"])),
        ("beacon, variation",
         "must be <= %.2f; high severity at <= %.2f with %d+ connections"
         % (constants["BEACON"]["max_cv"], constants["BEACON"]["high_cv"],
            constants["BEACON"]["high_connections"])),
        ("scan, window and thresholds",
         "%g-second sliding window: %g+ distinct ports or %g+ distinct hosts"
         % (constants["SCAN"]["window"], constants["SCAN"]["ports"],
            constants["SCAN"]["hosts"])),
    ]
    return out


def current() -> dict:
    return {"DGA_WEIGHT": DGA_WEIGHT, "DGA_FEATURE": DGA_FEATURE, "DGA_GATE": DGA_GATE,
            "TUNNEL": TUNNEL, "NXDOMAIN_BURST": NXDOMAIN_BURST, "BEACON": BEACON,
            "SCAN": SCAN}


def flat(method: str) -> str:
    """The document with its line wrapping removed, so a sentence is one string.

    The prose wraps at about 100 columns, which puts three of these thresholds across a
    newline. Matching against the wrapped text would fail for a reason that has nothing to
    do with the number, so the comparison is made against the unwrapped text and the guard
    still requires the number, not merely a number.
    """
    return re.sub(r"\s+", " ", method)


def problems(method: str, constants: dict) -> list:
    text = flat(method)
    return ["%s: docs/METHOD.md does not state %r, which is what the code applies"
            % (name, sentence)
            for name, sentence in expected(constants) if sentence not in text]


def self_test(method: str, constants: dict) -> int:
    """The committed pair must pass, then a document edit and a constant edit must both fail.

    Two mutations because there are two directions the drift can come from: someone changes
    the number in the document, or someone changes it in the code. A guard that only proves
    one direction is a guard that only catches half the ways this goes wrong.
    """
    committed = problems(method, constants)
    if committed:
        print("self-test: the committed pair does not pass: %s" % "; ".join(committed[:3]))
        return 1
    name, sentence = expected(constants)[0]
    broken_doc = flat(method).replace(sentence, sentence.replace(">= ", ">= 1", 1), 1)
    found = problems(broken_doc, constants)
    if not found:
        print("self-test: a document stating a different threshold was accepted")
        return 1
    print("self-test: a changed document is rejected - %s" % found[0])

    moved = dict(constants)
    moved["DGA_GATE"] = dict(constants["DGA_GATE"], score=0.61)
    found = problems(method, moved)
    if not found:
        print("self-test: a changed constant was accepted against the unchanged document")
        return 1
    print("self-test: a changed constant is rejected - %s" % found[0])
    print("self-test: the document and the code agree on all %d published thresholds, and a "
          "change on either side fails" % len(expected(constants)))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    with open(METHOD, encoding="utf-8") as fh:
        method = fh.read()
    constants = current()
    if args.self_test:
        return self_test(method, constants)
    found = problems(method, constants)
    if found:
        print("\n".join(found))
        return 1
    print("method: %d published thresholds, each the number sakshi/detect.py applies"
          % len(expected(constants)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
