#!/usr/bin/env python3
"""One resolver: a subject states a number, and this says what it claims and what states it.

Three guards compare a written number against a measurement - the page's fixture count against the
generator, the industrial corpus record against a re-measurement, the inspected-credit record against
the parser's own ledger. They had three case helpers, each a small reimplementation of the guard's
source, and a reimplementation is a second answer waiting to drift from the first.

So there is one entry point. Give it a subject and it answers the same shape every time:

    {"subject": "fixtures",
     "claims": [{"value": "18", "where": "docs/index.html"}],
     "states": [{"value": "18", "where": "bench/make_format_fixtures.py writes 18 files"}, ...]}

`claims` is what the written number says; `states` is what the thing that actually measures says,
asked through the guard's own function - `generated_fixtures()`, `fresh_measurement()`, `record()` -
never through a second implementation of it. `stated_numbers()` is the same answer reduced to the
numbers, which is what a planted-fault case needs: the value it mutates to must be absent from these.

    python3 scripts/claim_resolver.py            # every subject, resolved
    python3 scripts/claim_resolver.py fixtures   # one subject
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?")
SUBJECTS = ("fixtures", "industrial", "inspected")

_CACHE: dict = {}


class CannotDecide(RuntimeError):
    """The subject's own measurement cannot be run here, so the resolver says so.

    A resolver asked about a checkout without an optional extra installed has not found the subject
    wrong; it cannot see it. Saying "cannot decide" with the reason is the answer, and it is not the
    same answer as "the claim is unstated".
    """


def _module(repo: str, name: str):
    """Load a guard module from the repository being resolved, not from this checkout."""
    key = ("module", repo, name)
    if key not in _CACHE:
        path = os.path.join(repo, "scripts", name + ".py")
        spec = importlib.util.spec_from_file_location("resolved_" + name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CACHE[key] = module
    return _CACHE[key]


def _numbers(value) -> set:
    return set(NUMBER.findall(json.dumps(value)))


def _fixtures(repo: str) -> dict:
    written = _module(repo, "check_format_fixtures").generated_fixtures()
    page = os.path.join(repo, "docs", "index.html")
    with open(page, encoding="utf-8") as handle:
        text = handle.read()
    match = re.search(r"(\d[\d,]*)\s+fixture captures", text)
    claims = [{"value": match.group(1), "where": "docs/index.html, the formats paragraph"}] if match else []
    states = [{"value": str(len(written)),
               "where": "bench/make_format_fixtures.py writes %d files" % len(written)}]
    states += [{"value": str(len(body)), "where": "generated %s" % name}
               for name, body in sorted(written.items())]
    return {"claims": claims, "states": states}


def _industrial(repo: str) -> dict:
    committed_path = os.path.join(repo, "bench", "results-industrial.json")
    with open(committed_path, encoding="utf-8") as handle:
        committed = json.load(handle)
    try:
        fresh = _module(repo, "check_industrial_corpus").fresh_measurement()
    except RuntimeError as exc:
        raise CannotDecide("bench/measure.py could not run here: %s" % exc)
    claims = [{"value": str(committed.get("totals", {}).get("captures")),
               "where": "bench/results-industrial.json totals.captures"}]
    claims += [{"value": str(c["capture"] and c.get("bytes", "")),
                "where": "bench/results-industrial.json %s bytes" % c.get("capture")}
               for c in committed.get("captures", [])]
    states = [{"value": str(fresh.get("totals", {}).get("captures")),
               "where": "bench/measure.py --label industrial totals.captures"}]
    states += [{"value": str(c.get("bytes", "")),
                "where": "bench/measure.py measured %s bytes" % c.get("capture")}
               for c in fresh.get("captures", [])]
    return {"claims": claims, "states": states}


def _inspected(repo: str) -> dict:
    guard = _module(repo, "check_inspected_credit")
    recorded_path = os.path.join(repo, "scripts", "inspected_credit.json")
    with open(recorded_path, encoding="utf-8") as handle:
        recorded = json.load(handle)
    try:
        measured = guard.record()
    except Exception as exc:  # the parser needs what the fixtures need
        raise CannotDecide("the parser could not run here: %s" % exc)
    claims = [{"value": str(v.get("inspected")),
               "where": "scripts/inspected_credit.json %s inspected" % name}
              for name, v in sorted(recorded.items())]
    states = [{"value": str(v.get("inspected")),
               "where": "the parser's ledger for %s inspected" % name}
              for name, v in sorted(measured.items())]
    return {"claims": claims, "states": states}


BUILDERS = {"fixtures": _fixtures, "industrial": _industrial, "inspected": _inspected}


def resolve(repo: str, subject: str) -> dict:
    """What this subject claims, and what states it. One answer shape for every subject."""
    if subject not in BUILDERS:
        raise KeyError("unknown subject %r; known: %s" % (subject, ", ".join(SUBJECTS)))
    key = ("resolve", os.path.abspath(repo), subject)
    if key not in _CACHE:
        answer = BUILDERS[subject](repo)
        answer["subject"] = subject
        _CACHE[key] = answer
    return _CACHE[key]


def stated_numbers(repo: str, subject: str) -> set:
    """The numbers the thing that measures states - what a planted fault has to be absent from."""
    answer = resolve(repo, subject)
    found = set()
    for state in answer["states"]:
        found |= _numbers(state["value"])
        found |= _numbers(state["where"])
    return found


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    subjects = argv or list(SUBJECTS)
    failures = 0
    undecided = 0
    for subject in subjects:
        try:
            answer = resolve(ROOT, subject)
        except CannotDecide as exc:
            print("CANNOT DECIDE %s: %s" % (subject, exc))
            undecided += 1
            continue
        claims = {re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", c["value"]) for c in answer["claims"]}
        states = {re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", s["value"]) for s in answer["states"]}
        missing = sorted(claims - states)
        if missing:
            failures += 1
            print("FAIL %s claims %s, which nothing that measures it states (%d claim(s), %d state(s))"
                  % (subject, ", ".join(missing), len(claims), len(states)))
            continue
        print("%s: %d claim(s) and %d state(s), every claimed number stated by the measurement"
              % (subject, len(claims), len(states)))
    if failures:
        return 1
    # 3, not 1: the subject was not found wrong, it could not be seen. The two answers are different
    # and a caller that treats them the same reports a claim as false when nothing checked it.
    return 3 if undecided else 0


if __name__ == "__main__":
    sys.exit(main())
