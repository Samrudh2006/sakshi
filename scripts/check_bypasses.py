#!/usr/bin/env python3
"""Every bypass of a gate is declared in bench/bypasses.json, with its reason and what replaced it.

docs/GUARDS.md records a bypass worked around twice in one night: a guard whose subject is the commit
it checks cannot pass before that commit exists, so the fix is committed on its own, every gate it
belongs to is run by hand against the new HEAD, and the landing message names the commit, says the
gate could not pass before it, and lists what was checked instead. It also says what is not
acceptable - `--no-verify`, editing the guard's own constant, or letting the bypass go unmentioned.

None of that is checkable from a commit: a landing message lives outside the repository, and
`--no-verify` leaves no trace. What is checkable is that a bypass, when one is taken, is written
down with the four things a reader needs: which gate, which commit, why it could not pass, and what
was checked instead. scripts/land.py refuses to skip a gate without them and writes the entry itself
after the commit, so the declaration cannot be forgotten at the moment it is needed - which is the
point, because a rule in a document is a rule nobody reads at the moment they break it.

This refuses:

  * a register with no `bypasses` list, so an empty file cannot pass for a clean one;
  * an entry with no commit, no gate, no reason, or no replacement check;
  * a commit that is not a full sha, or not an ancestor of HEAD;
  * a gate that does not exist, or a reason that does not name the gate it excuses;
  * a replacement that names no file that exists - a coverage claim outliving its script is the
    same silent hole as a guard that never fails.

    python3 scripts/check_bypasses.py
    python3 scripts/check_bypasses.py --self-test   # prove this rejects a planted entry
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTER = os.path.join(ROOT, "bench", "bypasses.json")
SHA = re.compile(r"^[0-9a-f]{40}$")


def load(path=REGISTER):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def known_gate(name: str) -> bool:
    for folder in ("scripts", "bench"):
        if os.path.exists(os.path.join(ROOT, folder, name)) or \
                os.path.exists(os.path.join(ROOT, folder, name + ".py")):
            return True
    return False


def is_ancestor(commit: str) -> bool:
    result = subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", commit, "HEAD"],
                            capture_output=True)
    return result.returncode == 0


def check(document: dict) -> list:
    problems = []
    if "bypasses" not in document:
        return ["the register has no 'bypasses' list, so an empty file would pass for a clean one"]
    entries = document["bypasses"]
    if not isinstance(entries, list):
        return ["'bypasses' is %s, not a list" % type(entries).__name__]
    for index, entry in enumerate(entries):
        where = "entry %d" % index
        if not isinstance(entry, dict):
            problems.append("%s is not an object" % where)
            continue
        commit = str(entry.get("commit") or "")
        if not SHA.match(commit):
            problems.append("%s: commit %r is not a full 40-hex sha" % (where, commit[:12]))
        elif not is_ancestor(commit):
            problems.append("%s: commit %s is not an ancestor of HEAD, so it names a commit this "
                            "history does not contain" % (where, commit[:7]))
        gates = entry.get("gates") or []
        if not gates:
            problems.append("%s: no gate is named, so nothing is being excused" % where)
        reason = str(entry.get("why") or "").strip()
        if not reason:
            problems.append("%s: no reason, and a bypass without one is the silent kind" % where)
        checked = str(entry.get("checked") or "").strip()
        if not checked:
            problems.append("%s: no replacement check is named, so nothing covers the gate that "
                            "did not run" % where)
        else:
            named = [p for p in re.findall(r"[\w./-]+\.py", checked) if os.path.exists(
                os.path.join(ROOT, p))]
            if not named:
                problems.append("%s: the replacement check names no file that exists (%r)"
                                % (where, checked[:60]))
        for gate in gates:
            if not known_gate(str(gate)):
                problems.append("%s: gate %r does not exist, so the entry excuses nothing"
                                % (where, gate))
            elif str(gate) not in reason:
                problems.append("%s: the reason does not name the gate it excuses (%r)" % (where, gate))
    return problems


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description="check the bypass register")
    parser.add_argument("--self-test", action="store_true",
                        help="plant a bad entry in a copy and require a rejection")
    args = parser.parse_args(argv)

    if not os.path.exists(REGISTER):
        print("bypasses: no bench/bypasses.json. It is written by scripts/land.py --bypass; an "
              "absent register means no bypass was ever declared, which is a different claim from "
              "an empty one and has to be made deliberately")
        return 3
    document = load()

    if args.self_test:
        planted = json.loads(json.dumps(document))
        planted.setdefault("bypasses", []).append(
            {"commit": "0" * 40, "gates": ["check_no_such_guard.py"], "why": "planted",
             "checked": "nothing"})
        if not check(planted):
            print("bypasses self-test: FAIL - a planted entry with no real commit, no real gate "
                  "and no replacement check was accepted")
            return 1
        if check(document):
            print("bypasses self-test: FAIL - the real register is rejected, so a rejection is not "
                  "evidence the fault was seen")
            return 1
        print("bypasses self-test: OK - a planted entry is rejected and the real register passes")
        return 0

    problems = check(document)
    if problems:
        print("bypasses: %d problem(s)" % len(problems))
        for problem in problems:
            print("  " + problem)
        return 1
    print("bypasses: %d declared, every one naming a real commit, a real gate, a reason that names "
          "it and a replacement check that exists" % len(document["bypasses"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
