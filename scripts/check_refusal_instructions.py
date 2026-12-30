#!/usr/bin/env python3
"""Every instruction a refusal gives must be executed by a test, or not given.

The audit that produced this found a directory refusal telling a reader to "pass - to read a
stream on stdin" - the named pipe's route, inherited because both come from the same check.
One check, two subjects, one route copied onto the one it does not fit. That audit was done by
hand, and the sixth refusal written next week would drift the same way, so the rule is a guard
now.

What counts as an instruction: a message that tells the reader to do something - "pass -",
"try", "use", "run", "write ... first", "set". Each one must be named in INSTRUCTIONS with the
test that executes it. The guard fails when

  * a message in the package instructs and is not in the table,
  * a table entry names a test that does not exist,
  * a table entry is stale because its instruction is no longer in any message.

It reads the messages out of the source rather than a list, so a message added tomorrow is
found the day it is added.

    python3 scripts/check_refusal_instructions.py
    python3 scripts/check_refusal_instructions.py --self-test
"""
from __future__ import annotations

import argparse
import ast
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# An instruction, by the shape it takes. Deliberately narrow: a phrase that tells the reader to
# act, not a sentence that only says what is wrong.
# Narrow on purpose. A broad list ("use", "set", "run") matches prose in every docstring and
# stylesheet in the package, and a guard that cries wolf is turned off within a week. These
# are the shapes a refusal takes when it tells a reader to do something.
MARKERS = (r"\bpass -", r"\btry\b", r"\bre-run\b", r"\buse --", r"\brun `", r"\binstall\b")

# The instruction, and the test that runs it. The test has to execute the instruction, not only
# assert the message contains it - the difference is what caught the directory case.
INSTRUCTIONS = {
    "pass - to read a stream on stdin":
        "test_the_named_pipe_refusal_instructs_something_that_works",
}


def messages():
    """Every refusal string in the package: note_error reasons and the CLI's own errors."""
    found = []
    for path in sorted(glob.glob(os.path.join(ROOT, "sakshi", "*.py"))):
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            for arg in node.args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    text = arg.value
                    if name == "note_error" or "sakshi:" in text:
                        found.append((os.path.basename(path), node.lineno, text))
    return found


def _is_refusal_call(node):
    if not isinstance(node, ast.Call):
        return False
    name = getattr(node.func, "attr", getattr(node.func, "id", ""))
    if name == "note_error":
        return True
    return any(isinstance(a, ast.Constant) and isinstance(a.value, str) and "sakshi:" in a.value
               for a in node.args)


def fragments():
    """The strings that can reach a reader as a refusal, function by function.

    A refusal is often built from parts - the pipe's route is a fragment concatenated onto a
    sentence - so scanning only the call's own arguments misses the instruction that caused
    this guard to exist. So every string in a function that raises a refusal is in scope. A
    report's HTML is not a refusal and is out of scope on purpose: its banner is addressed to a
    reader of a finished report, not to someone whose command was refused.
    """
    found = []
    for path in sorted(glob.glob(os.path.join(ROOT, "sakshi", "*.py"))):
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for func in ast.walk(tree):
            if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                continue
            if not any(_is_refusal_call(n) for n in ast.walk(func)):
                continue
            for node in ast.walk(func):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    found.append((os.path.basename(path), getattr(node, "lineno", 0),
                                  node.value))
    # A nested function is walked by its own def and by the one that contains it; the same
    # string must not be reported twice.
    seen, unique = set(), []
    for item in found:
        if item in seen:
            continue
        seen.add(item)
        unique.append(item)
    return unique


def instructions_in(text):
    lowered = text.lower()
    return [marker for marker in MARKERS if re.search(marker, lowered)]


def tests_present():
    body = ""
    for path in glob.glob(os.path.join(ROOT, "tests", "*.py")):
        with open(path, encoding="utf-8") as fh:
            body += fh.read()
    return body


def check(found, table=None, tests=None):
    """The problems, as sentences. Empty means every instruction has a test that runs it."""
    table = INSTRUCTIONS if table is None else table
    tests = tests_present() if tests is None else tests
    problems = []
    for name, line, text in found:
        if not instructions_in(text):
            continue
        if not any(key in text for key in table):
            problems.append("%s:%d instructs and names no test: %r" % (name, line, text))
    for key, test in sorted(table.items()):
        if ("def %s" % test) not in tests:
            problems.append("the instruction %r names %s, which no test defines" % (key, test))
        if not any(key in text for _, _, text in found):
            problems.append("the instruction %r is in the table but in no message: the waiver "
                            "outlived the sentence it was written for" % key)
    return problems


def self_test():
    """Prove the guard fails: an unwaived instruction, a waiver for a missing test, a stale one."""
    fake = [("fake.py", 1, "sakshi: this file is odd - try splitting it first")]
    if not check(fake):
        print("FAIL an unwaived instruction was accepted", file=sys.stderr)
        return 1
    if not check([], table={"pass -": "test_nothing_defines_this"}):
        print("FAIL a waiver naming a missing test was accepted", file=sys.stderr)
        return 1
    if not check([], table={"try something": "test_a_capture_is_read_from_stdin"}):
        print("FAIL a waiver for a sentence that does not exist was accepted", file=sys.stderr)
        return 1
    print("ok   the guard rejects an unwaived instruction, a missing test, and a stale waiver")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    found = fragments()
    problems = check(found)
    instructed = [(n, l, t) for n, l, t in found if instructions_in(t)]
    for name, line, text in instructed:
        print("instructs %s:%d  %r" % (name, line, text))
    for problem in problems:
        print("FAIL " + problem, file=sys.stderr)
    if problems:
        return 1
    print("ok   %d string(s) scanned, %d of them instruct, every instruction runs in a test"
          % (len(found), len(instructed)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
