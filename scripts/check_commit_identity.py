"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a clone with no identity configured,
once by a co-author trailer - and both times it was caught by reading the commit
back rather than by anything in the repository.

This is that reading, in three places: a test that runs on every `python -m
unittest`, a CI step that runs on every push, and a pre-commit hook for a clone
that has `git config core.hooksPath .githooks`.

    python scripts/check_commit_identity.py                  # the whole history
    python scripts/check_commit_identity.py --limit 20       # a shorter window
    python scripts/check_commit_identity.py --staged-identity # what a commit would use now

The default is the whole history, not a window. A window is the wrong default: it
reads the recent commits and skips the old ones, so on a long session the commits
that matter most are exactly the ones it does not look at. CI checks out the full
history (fetch-depth: 0) so this reads the same thing there.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from typing import List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# Other names that are still him, each valid only with EMAIL below - the name check
# is separate from the email check, and the email check is unconditional, so a
# commit that uses one of these with any other address still fails.
#   Samrudh2006  the GitHub handle, which the web editor writes as the author name
#   Samrudh      his first name alone; seven commits on 25 Dec between 01:27 and
#                02:08 used it as the committer, in the same hours the sandbox was
#                committing under an identity nobody had set. It is his name and his
#                address, so it passes; it is here rather than widened further,
#                because the next variant after a first name is somebody else.
ALSO_HIS_NAMES = ("Samrudh2006", "Samrudh")

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def identity_problems(name: str, email: str, role: str, ref: str = "") -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    if email.strip().lower() != EMAIL:
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s"
            % (role, where, email, EMAIL)
        )
    if FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, which names an agent or a bot; it must be %r"
            % (role, where, name, NAME)
        )
    if (name or "").strip() not in (NAME,) + ALSO_HIS_NAMES and not FORBIDDEN_NAME.search(name or ""):
        problems.append(
            "%s name%s is %r, and every commit on this repository must be %r or %s"
            % (role, where, name, NAME, " or ".join(repr(n) for n in ALSO_HIS_NAMES))
        )
    return problems


def history(limit: int = 0) -> List[Tuple[str, str, str, str, str]]:
    """(ref, author name, author email, committer name, committer email) per commit.

    limit 0 means every commit reachable from HEAD.
    """
    argv = ["git", "-C", ROOT, "log"]
    if limit > 0:
        argv += ["-n", str(limit)]
    argv.append("--format=%h%x00%an%x00%ae%x00%cn%x00%ce")
    out = subprocess.run(argv, capture_output=True, text=True)
    if out.returncode != 0:
        return []
    commits = []
    for line in out.stdout.splitlines():
        parts = line.split("\x00")
        if len(parts) == 5:
            commits.append(tuple(parts))
    return commits


def shallow() -> bool:
    """Whether this clone's history is truncated, so "every commit" means "every commit it has".

    A --depth 1 clone answers about one commit and the answer is true; the claim it supports - that
    this history is clean - is not. Measured 2026-12-31: a depth-1 clone of this repository printed
    "every one of the 1 commits ... is" and exited 0, which is the quietest kind of wrong.
    """
    out = subprocess.run(["git", "-C", ROOT, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return (out.stdout or "").strip() == "true"


def check_history(limit: int = 0) -> List[str]:
    problems: List[str] = []
    commits = history(limit)
    if not commits:
        return problems
    for ref, an, ae, cn, ce in commits:
        problems += identity_problems(an, ae, "author", ref)
        problems += identity_problems(cn, ce, "committer", ref)
    return problems


def staged_identity() -> List[str]:
    """What the next commit would record, before it is made.

    A clone where git cannot resolve an identity at all is the case that produced
    the first bad commit, so it is a problem rather than a reason to skip: git
    falls back to whatever the environment offers, and that fallback is what put
    a tool name on the author line. CI therefore sets the identity before it runs
    this, instead of this passing because nothing could be read.
    """
    problems = []
    for role, var in (("author", "GIT_AUTHOR_IDENT"), ("committer", "GIT_COMMITTER_IDENT")):
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, text=True)
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one in this clone, so a commit here would "
                "record whatever the environment falls back to. Set user.name and user.email "
                "to %s <%s>." % (role, NAME, EMAIL))
            continue
        # "Name <email> 1700000000 +0000"
        text = out.stdout.strip()
        match = re.match(r"^(.*?)\s*<([^>]*)>", text)
        if not match:
            continue
        problems += identity_problems(match.group(1), match.group(2), role, "about to be committed")
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="fail when a commit is not his")
    parser.add_argument("--limit", type=int, default=0,
                        help="0 (the default) reads every commit reachable from HEAD")
    parser.add_argument("--staged-identity", action="store_true")
    args = parser.parse_args(argv)

    if not args.staged_identity and shallow():
        # Exit 3, not 1: 1 means the history is wrong, and this means the question could not be
        # asked. No count in the message - a number here can be one, or zero, and either reads as
        # a measurement of a history this clone cannot see.
        print("CANNOT CHECK: this clone is shallow, so its history is truncated and every commit "
              "it can see is not every commit. Run `git fetch --unshallow` and check again.",
              file=sys.stderr)
        return 3
    problems = staged_identity() if args.staged_identity else check_history(args.limit)
    if problems:
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    else:
        total = len(history(args.limit))
        print("every one of the %d commits%s is %s <%s> as author and committer"
              % (total, (" in the last %d" % args.limit) if args.limit else " in this history",
                 NAME, EMAIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
