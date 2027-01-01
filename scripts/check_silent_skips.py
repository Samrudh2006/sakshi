#!/usr/bin/env python3
"""Every branch that prints a skip and returns 0 is written down, with a reason.

The fleet lesson, measured on another repository on 2026-12-31: a guard that hunts this defect
by matching one literal ("unverified:") is a list of the cases its author thought of. A branch
that printed "skip repo: bad ref" and returned 0 sat in a guard, unseen, because the word was
different. The shape of the defect is not the word: it is a branch that prints something a
reader would take as "this did not run" and then exits successfully, so the sweep counts it as
a pass.

So this matches the first printed word of the branch against a vocabulary of skip-shaped words,
and reads the print's own string, not the file's text, so this guard describing those branches
is not itself read as one. A branch it finds must be registered in scripts/silent_skips.json
with a reason that says why returning 0 is right there - a probe that could not run, a check
that has nothing to check, or a message that is not a skip at all. A registered branch that no
longer exists fails too: a stale waiver is how a gap becomes permanent.

    python3 scripts/check_silent_skips.py
    python3 scripts/check_silent_skips.py --register   # rewrite the register from today's tree

A sweep that examines nothing is a failure, not a pass. So is a register that decays: an entry
whose branch is gone fails as a stale waiver, which is what makes this a register rather than a
list of excuses.

The fault this tool exists for reproduced inside it while it was being written: the first version
walked `Try.body` and not the except handlers, so it found 3 of the 5 branches and missed
"unverified: could not fetch" - the commonest skip there is. Anyone widening SKIP_WORDS or the set
of blocks walked should assume they are widening it to the shape they thought of, and check the
count moved for the reason they expect.

What this cannot do: it proves a branch is registered, not that its reason is honest. "Known
limitation" would pass. The reason is therefore required to name a route - a script path that
exists in this repository, or one of the words below - so an entry has to say where the check does
run instead. That is the same shape as check_all's ci_exclusions, and it is checked rather than
trusted. Whether the named route is adequate is a judgment no checker here makes. Another lane ported a guard whose single
literal occurred nowhere in its repository: it examined zero branches and read exactly like
coverage. Every run here prints how many branches it examined, and zero exits 1.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402  a register written in place leaves a prefix if the run is killed
import check_all  # noqa: E402  the list of gates, so a route has to be one that runs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
REGISTER = os.path.join(SCRIPTS, "silent_skips.json")

# The first word a print starts with when the branch means "this did not run". Not a list of
# the exact sentences anyone wrote: the words a skip-shaped message begins with.
# Where a skipped check does run instead. A script path must exist; one of these words is the
# declared route for work that happens outside this repository's gates.
ROUTE_WORDS = {"ci", "nightly", "post-deploy", "manual"}


def runs_somewhere(route: str) -> tuple:
    """(ok, why) for a route: it has to be something that actually runs.

    Existence was the whole test, and a path that exists is a token, not a property: naming
    scripts/atomic_io.py, a library no gate imports and no test calls, would have satisfied it while
    the skipped check ran nowhere. So a route must be one of the route words, a gate this repository
    runs (check_all enumerates them), or a test file the suite collects. Measured 2027-01-01 on the
    register as it stood: 13 ci, 2 manual, 1 nightly, 1 scripts/build_build_json.py (a gate), and 4
    tests/test_check_live.py (collected) - every entry already named something that runs, so the
    hardening changed no entry and closes the shape for the next one.
    """
    if route in ROUTE_WORDS:
        return True, ""
    # A register key is a string, so it is compared as one: os.path.relpath answers with backslashes
    # on Windows, and the register holds forward slashes. Comparing them unnormalised passed on Linux
    # and macOS and called a real gate "a route that does not run" on both Windows legs of CI at
    # 50d9bae. check_all already normalises this way for the same reason.
    route = route.replace(os.sep, "/").replace("\\", "/")
    full = os.path.join(ROOT, route)
    if not os.path.exists(full):
        return False, ("which is not a file in this repository and not one of %s"
                       % ", ".join(sorted(ROUTE_WORDS)))
    gates = {os.path.relpath(path, ROOT).replace(os.sep, "/").replace("\\", "/")
             for path, _ in check_all.guards()}
    if route in gates:
        return True, ""
    if os.path.basename(route).startswith("test_") and route.startswith("tests/"):
        return True, ""
    return False, ("which exists but nothing runs: it is neither a gate check_all enumerates nor a "
                   "tests/test_*.py the suite collects, so the check it names runs nowhere")

SKIP_WORDS = {
    "skip", "skipped", "skipping", "unverified", "cannot", "can't", "could", "couldn't",
    "warning", "no", "none", "not", "unable", "missing", "without",
}


def first_word(message: str) -> str:
    """The first word of a printed message, lowercased, without punctuation."""
    words = message.strip().split()
    if not words:
        return ""
    return re.sub(r"[^a-z']+$", "", words[0].lower()).strip(":")


def printed_before(node: ast.AST, body: list) -> str:
    """The literal a print immediately before this return prints, or "".

    Reads the print's own argument, never the file's text: a guard that scans source text for
    these words would find its own docstring and the register it keeps.
    """
    index = body.index(node) if node in body else -1
    if index <= 0:
        return ""
    previous = body[index - 1]
    if not isinstance(previous, ast.Expr) or not isinstance(previous.value, ast.Call):
        return ""
    call = previous.value
    name = getattr(call.func, "id", None) or getattr(call.func, "attr", None)
    if name != "print" or not call.args:
        return ""
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    # "FAIL " + problem and similar: the leading literal still names the branch.
    if isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Constant) and isinstance(arg.left.value, str):
        return arg.left.value
    if isinstance(arg, ast.JoinedStr) and arg.values:
        head = arg.values[0]
        if isinstance(head, ast.Constant) and isinstance(head.value, str):
            return head.value
    return ""


def branches(directory: str = "") -> list:
    """(script, first word, message head) for every skip-shaped print-then-return-0 branch."""
    """(script, first word, message head, path, return value) per skip-shaped branch."""
    found = []
    for name in sorted(os.listdir(directory or SCRIPTS)):
        if not name.endswith(".py") or name == "check_silent_skips.py":
            continue
        path = os.path.join(directory or SCRIPTS, name)
        try:
            tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
        except SyntaxError as exc:
            found.append((name, "syntax-error", str(exc)[:60], path, 1))
            continue
        for func in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
            for node in ast.walk(func):
                if not isinstance(node, ast.Return) or not isinstance(node.value, ast.Constant):
                    continue
                if node.value.value not in (0, 3):
                    continue
                # Every block a return can sit in, including an except handler's body: the
                # first version walked Try.body and missed "unverified: could not fetch", which
                # is the most common skip of all - the probe could not run.
                blocks = [func.body]
                for n in ast.walk(func):
                    for attr in ("body", "orelse", "finalbody"):
                        block = getattr(n, attr, None)
                        if isinstance(block, list):
                            blocks.append(block)
                    for handler in getattr(n, "handlers", []) or []:
                        blocks.append(handler.body)
                for body in blocks:
                    message = printed_before(node, body)
                    if not message:
                        continue
                    word = first_word(message)
                    if word in SKIP_WORDS:
                        found.append((name, word, message.strip()[:60], path, node.value.value))
                    break
    return found


def key_of(script: str, word: str, head: str) -> str:
    return "%s :: %s :: %s" % (script, word, head)


def load() -> dict:
    try:
        return json.load(open(REGISTER, encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="every skip-shaped branch that exits 0 is registered")
    parser.add_argument("--register", action="store_true", help="rewrite the register from this tree")
    parser.add_argument("--scripts", default="", help="a directory of guards to sweep (a test uses a temp one)")
    args = parser.parse_args(argv)

    found = branches(args.scripts)
    keys = {key_of(s, w, h) for s, w, h, _, _ in found}
    passing = sorted(key_of(s, w, h) for s, w, h, _, value in found if value == 0)
    deciding = sorted(key_of(s, w, h) for s, w, h, _, value in found if value == 3)
    if args.register:
        old = load()
        new = {k: old.get(k, "") for k in sorted(keys)}
        atomic_io.write_text(REGISTER, json.dumps(new, indent=2, sort_keys=True) + "\n")
        print("wrote %s: %d branch(es)" % (os.path.relpath(REGISTER, ROOT), len(new)))
        return 0

    if not keys:
        # A sweep that examined nothing is indistinguishable from a sweep whose pattern is wrong.
        # Kavacham's narrow literal matched a phrase that occurred nowhere and reported coverage.
        print("SILENT SKIP: examined no branches at all - this is not a pass", file=sys.stderr)
        return 1

    register = load()
    unregistered = sorted(keys - set(register))
    stale = sorted(set(register) - keys)
    unreasoned = []
    bad_route = []
    for key in sorted(keys & set(register)):
        entry = register[key]
        reason = entry.get("reason") if isinstance(entry, dict) else str(entry or "")
        route = entry.get("route") if isinstance(entry, dict) else ""
        if not str(reason).strip():
            unreasoned.append(key)
            continue
        route = str(route).strip()
        if not route:
            unreasoned.append(key)
            continue
        ok, why = runs_somewhere(route)
        if not ok:
            bad_route.append((key, route, why))
    values = {key_of(s, w, h): v for s, w, h, _, v in found}
    for key in unregistered:
        print("SILENT SKIP: %s prints a skip and returns %d, and is not registered with a reason"
              % (key, values.get(key, 0)), file=sys.stderr)
    for key in stale:
        print("SILENT SKIP: %s is registered and no longer exists - a stale waiver hides the gap "
              "it was written for" % key, file=sys.stderr)
    for key in unreasoned:
        print("SILENT SKIP: %s is registered with no reason and no route" % key, file=sys.stderr)
    for key, route, why in bad_route:
        print("SILENT SKIP: %s names the route %r, %s" % (key, route, why), file=sys.stderr)
    if unregistered or stale or unreasoned or bad_route:
        print("SILENT SKIP: %d unregistered, %d stale, %d without a reason, %d naming a route "
              "that does not run"
              % (len(unregistered), len(stale), len(unreasoned), len(bad_route)), file=sys.stderr)
        return 1
    print("%d skip-shaped branch(es): %d return 3 (cannot decide) and %d still return 0; each is "
          "registered with a reason and a route it runs on instead"
          % (len(keys), len(deciding), len(passing)))
    if passing:
        print("SILENT SKIP: %d branch(es) print a skip and still exit 0: %s"
              % (len(passing), ", ".join(passing[:4])), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
