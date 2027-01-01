#!/usr/bin/env python3
"""Every flag-gated early return must be declared, and declare what it does not run.

The fault this exists for, in another repository on 2026-12-31: a script began `if args.check_states:
... return`, so `--check --check-states` ran the states check and returned before the page comparison.
A planted-fault case proving that comparison went from catching the fault to passing it - not because
the guard weakened but because one flag switched another off. Nobody noticed for as long as the two
flags had existed, because nobody passed both. The same shape was live here in
check_commit_identity.py: `--staged-identity` took the branch that skips the history, so
`--staged-identity --strict-trailers` reported "identity ok" on a history full of co-author trailers.

A comment cannot hold this. So every flag-gated early return in scripts/ and bench/ is declared in
scripts/flag_returns.json with the reason it returns, and this fails when:

  * a site exists that is not declared (a new flag quietly ends the run for others),
  * a declared site no longer exists (a register nobody prunes stops being read),
  * a declaration has no reason,
  * a declaration says it skips another flag's work - that is the defect itself, not a waiver, so it
    is named rather than excused,
  * a declaration names a flag the file does not define.

    python3 scripts/check_flag_returns.py
    python3 scripts/check_flag_returns.py --register   # rewrite the register from this tree
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
BENCH = os.path.join(ROOT, "bench")
REGISTER = os.path.join(SCRIPTS, "flag_returns.json")


def sources(directory: str) -> list:
    return sorted(os.path.join(directory, name) for name in os.listdir(directory)
                  if name.endswith(".py"))


def flags_defined(tree: ast.AST) -> set:
    """Every --flag the file declares through argparse."""
    defined = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "add_argument":
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) \
                        and arg.value.startswith("--"):
                    defined.add(arg.value)
    return defined


def ends_run(statements: list) -> bool:
    """Does this block return or exit anywhere inside it, not only as its first statement?

    The first version looked at a statement list and asked whether a statement *is* a Return. That
    reads the shape its author had in mind, not the shape that ends a run: a return inside a `with`,
    inside a `for`, or in the `else` of the same `if` was invisible to it, and an invisible site is
    an undeclared one - the register said 24 sites while the tree held 25. Measured 2027-01-01 on a
    probe whose flag's return sits in the else branch: the sweep reported 24 and exited 0, which is
    the silent pass this guard exists to catch.
    """
    for statement in statements:
        for node in ast.walk(statement):
            if isinstance(node, ast.Return):
                return True
            if isinstance(node, ast.Raise) and node.exc is not None:
                called = getattr(node.exc, "func", None) or node.exc
                name = getattr(called, "attr", "") or getattr(called, "id", "")
                if name == "SystemExit":
                    return True
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
                name = getattr(node.value.func, "attr", "") or getattr(node.value.func, "id", "")
                if name in ("exit", "quit"):
                    return True
    return False


def sites(path: str) -> list:
    """(flag, line) for every `if args.<flag>:` that can end the run, either branch included."""
    try:
        tree = ast.parse(open(path, encoding="utf-8").read())
    except SyntaxError:
        return []
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        named = [n.attr for n in ast.walk(node.test)
                 if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                 and n.value.id == "args"]
        if not named:
            continue
        if ends_run(list(node.body) + list(node.orelse)):
            for flag in sorted(set(named)):
                found.append((flag, node.lineno))
    return found


def key_path(path: str) -> str:
    """A path as the register writes it: relative to the root, forward slashes."""
    return os.path.relpath(path, ROOT).replace(os.sep, "/").replace("\\", "/")


def key_of(path: str, flag: str) -> str:
    """A register key, always with forward slashes.

    The register is JSON, so its keys are strings: os.path.relpath answers with backslashes on
    Windows, which made every key in a Windows run miss the register and report 24 undeclared sites
    and 24 stale ones. Same defect as the one CI found in check_silent_skips at 50d9bae; fixed here
    before it is found the same way.
    """
    return "%s :: --%s" % (key_path(path), flag.replace("_", "-"))


def load() -> dict:
    try:
        with open(REGISTER, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def survey() -> dict:
    """key -> (path, flag, line) for every site in the tree, and the flags each file defines."""
    found, defined = {}, {}
    for directory in (SCRIPTS, BENCH):
        if not os.path.isdir(directory):
            continue
        for path in sources(directory):
            try:
                tree = ast.parse(open(path, encoding="utf-8").read())
            except SyntaxError:
                continue
            defined[key_path(path)] = flags_defined(tree)
            for flag, line in sites(path):
                found[key_of(path, flag)] = (path, flag, line)
    return {"sites": found, "defined": defined}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="every flag-gated early return is declared")
    parser.add_argument("--register", action="store_true", help="rewrite the register from this tree")
    args = parser.parse_args(argv)

    state = survey()
    found = state["sites"]
    register = load()
    if args.register:
        rewritten = {}
        for key in sorted(found):
            old = register.get(key, {})
            rewritten[key] = {"reason": old.get("reason", ""), "skips": old.get("skips", [])}
        atomic_io.write_text(REGISTER, json.dumps(rewritten, indent=2, sort_keys=True) + "\n")
        print("registered %d flag-gated early return(s) into %s"
              % (len(rewritten), os.path.relpath(REGISTER, ROOT)))
        return 0

    undeclared = sorted(set(found) - set(register))
    stale = sorted(set(register) - set(found))
    problems = []
    for key in undeclared:
        path, flag, line = found[key]
        problems.append("UNDECLARED %s (line %d) returns as soon as --%s is passed and nothing says "
                        "what that leaves unrun: declare it in scripts/flag_returns.json with a "
                        "reason, or make the flags accumulate"
                        % (key, line, flag.replace("_", "-")))
    for key in stale:
        problems.append("STALE %s is declared and no longer exists - a register that keeps entries "
                        "for code that is gone stops being read" % key)
    for key in sorted(set(register) & set(found)):
        entry = register[key]
        reason = (entry.get("reason") or "").strip()
        skips = entry.get("skips") or []
        path = key_path(found[key][0])
        if not reason:
            problems.append("UNEXPLAINED %s has no reason" % key)
        if skips:
            problems.append("SKIPS %s declares that it skips %s - that is the defect this guard "
                            "exists for, not a waiver: make the flags accumulate instead"
                            % (key, ", ".join("--" + s.replace("_", "-") for s in skips)))
        unknown = [s for s in skips if "--" + s.replace("_", "-") not in state["defined"].get(path, set())]
        if unknown:
            problems.append("UNKNOWN %s names %s, which %s does not define"
                            % (key, ", ".join(unknown), path))
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print("FLAG RETURNS: %d undeclared, %d stale, %d declared with a problem"
              % (len(undeclared), len(stale), len(problems) - len(undeclared) - len(stale)),
              file=sys.stderr)
        return 1
    print("%d flag-gated early return(s), each declared with the reason it returns and none of them "
          "switching off another flag's work" % len(found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
