#!/usr/bin/env python3
"""Commit only if every gate passes. The gates are inside this script, not in a shell line.

A gate you run by hand is a habit, and a habit loses to a pipe: `python3 scripts/check_page.py
| tail -2` reports tail's exit status, so a red gate reads as green and a red commit lands.
This runs the gates as subprocesses, reads their return codes in Python, and refuses to stage
or commit anything unless all of them are zero - whatever the caller's shell does afterwards.

    python3 scripts/land.py --message "what changed and why" [--push] [--dry-run]

What it runs: every scripts/check_*.py and bench/check_*.py (the same enumeration
scripts/check_all.py uses), the test suite through both runners' parity check, and the build
stamp. scripts/check_live.py is skipped unless --live is passed, because it compares the
deployed page against the checkout and a change has not been deployed yet.
"""
import argparse
import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHOR = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


# Gates that can only be true after the commit exists: they compare the working tree with
# the index, or the commit's author with the one this repository requires. They run after
# the commit instead, and a failure there is reported before anything is pushed.
POST_COMMIT = {"check_staged.py", "check_worktree_matches_index.py", "check_commit_identity.py"}


def gate_files(live, post=False):
    found = []
    for folder in ("scripts", "bench"):
        found += glob.glob(os.path.join(ROOT, folder, "check_*.py"))
    skip = {"check_all.py"} | (set() if live else {"check_live.py"})
    return sorted(f for f in found
                  if os.path.basename(f) not in skip
                  and (os.path.basename(f) in POST_COMMIT) == post)


def run(path, extra=()):
    result = subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                            capture_output=True, text=True)
    return result.returncode, (result.stdout or "") + (result.stderr or "")


def git(*args, check=True):
    return subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True, text=True,
                          check=check)


def main():
    ap = argparse.ArgumentParser(description="land a change only if the gates pass")
    ap.add_argument("--message", required=True, help="commit message")
    ap.add_argument("--push", action="store_true", help="push to origin main after committing")
    ap.add_argument("--dry-run", action="store_true", help="run the gates, stage nothing")
    ap.add_argument("--live", action="store_true", help="also run scripts/check_live.py")
    args = ap.parse_args()

    dirty = git("status", "--porcelain").stdout.strip()
    if not dirty:
        print("nothing to land: the tree is clean")
        return 1

    failures = []
    gates = [("tests", [os.path.join(ROOT, "scripts", "check_test_parity.py")])]
    gates += [(os.path.relpath(p, ROOT), [p]) for p in gate_files(args.live)]
    skipped = []
    for name, command in gates:
        code, output = run(command[0])
        if code != 0 and "the following arguments are required" in output:
            # a gate that needs a run directory or a fixture cannot be called blind;
            # say so rather than counting it as a pass (check_all does the same)
            skipped.append(name)
            print("skip %s  needs arguments of its own" % name)
            continue
        if code != 0:
            failures.append((name, output))
            print("FAIL %s (exit %d)" % (name, code))
            for line in output.strip().splitlines()[-6:]:
                print("    " + line)
    if failures:
        print("")
        print("REFUSED: %d gate(s) failed. Nothing staged, nothing committed." % len(failures))
        return 1

    print("all %d gates passed%s" % (len(gates) - len(skipped),
                                     "" if not skipped else " (%d skipped: %s)"
                                     % (len(skipped), ", ".join(skipped))))
    if args.dry_run:
        print("dry run: nothing staged")
        return 0

    git("add", "-A")
    commit = git("-c", "user.name=" + AUTHOR, "-c", "user.email=" + EMAIL,
                 "commit", "-m", args.message, check=False)
    if commit.returncode != 0:
        print("commit failed: " + (commit.stderr or commit.stdout))
        return 1
    head = git("log", "-1", "--format=%h %an <%ae>").stdout.strip()
    print("committed " + head)

    post_failures = []
    for path in gate_files(args.live, post=True):
        code, output = run(path)
        if code != 0:
            post_failures.append(os.path.basename(path))
            print("FAIL (post-commit) %s" % os.path.basename(path))
            for line in output.strip().splitlines()[-4:]:
                print("    " + line)
    if post_failures:
        print("")
        print("COMMITTED BUT NOT PUSHED: %d post-commit gate(s) failed: %s"
              % (len(post_failures), ", ".join(post_failures)))
        return 1
    if args.push:
        env = dict(os.environ, GIT_ASKPASS="/tmp/ask.sh")
        pushed = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, env=env,
                                capture_output=True, text=True)
        if pushed.returncode != 0:
            print("push failed: " + (pushed.stderr or pushed.stdout))
            return 1
        print("pushed to origin main")
    return 0


if __name__ == "__main__":
    sys.exit(main())
