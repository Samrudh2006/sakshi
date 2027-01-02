"""Every commit on this repository carries his identity and nothing else.

The rule is his: author *and* committer are Venkata Satya Samrudh Dwivedula
<samrudhdwivedula12@gmail.com>, with no agent, bot or tool name in either field.
It was broken twice by accident - once by a clone that carried no identity of its
own and inherited the agent identity from the system configuration, once by a
co-author trailer - and both times it was caught by reading the commit back rather
than by anything in the repository.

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

# His own addresses besides the gmail: the GitHub handle address the web editor writes
# onto commits made in the browser. Still him, so it is not a foreign identity, and the
# name check below still applies to it. Measured 2026-12-31 on the fleet: a guard that
# accepts only the gmail reports these as foreign, which is a false alarm on his work.
ALSO_HIS_EMAILS = ("samrudh2006@users.noreply.github.com",)

# GitHub's own web-flow identity, which is the committer on every pull-request
# merge made in the browser. It is the forge recording a merge, not a person or
# a tool taking credit for the work, and rewriting merge history to remove it
# would be a worse change than allowing it. Allowed as a committer only: an
# author line with this identity is still refused.
MERGE_COMMITTER = ("GitHub", "noreply@github.com")

# A trailer is part of the commit message, not of the identity fields, so the author/committer checks
# above never see it. Measured on this repository 2026-12-31: twenty-two commits carry
# "Co-Authored-By: Claude <noreply@anthropic.com>". They add no GitHub contributor and every reader of
# `git log` sees them, which is the whole of his rule about who wrote the work.
FORBIDDEN_TRAILER = re.compile(r"(?im)^\s*co-authored-by\s*:")

# Names that mean something other than him wrote the commit. A word-boundary
# match, so "agent" in a subject line is fine and "Instinct Agent" is not.
FORBIDDEN_NAME = re.compile(r"\b(instinct|agent|claude|copilot|openai|anthropic|bot|gpt|llm)\b", re.I)


def is_his_email(email: str) -> bool:
    """His gmail, or his GitHub handle address - the two forms his own commits use."""
    e = (email or "").strip().lower()
    return e == EMAIL or e in ALSO_HIS_EMAILS


def identity_origin() -> Tuple[str, str, str]:
    """Where the identity a commit here would use comes from: (file, name, email).

    The file matters because the answer is never "nothing is configured". This environment
    ships user.name and user.email in /etc/gitconfig, so a clone with no configuration of
    its own inherits Instinct Agent <agent@instinct.com> and commits as the agent. A message
    that said "no identity is configured" would describe a state that does not exist.
    """
    def read(key: str) -> Tuple[str, str]:
        out = subprocess.run(["git", "-C", ROOT, "config", "--show-origin", "--get", key],
                             capture_output=True, encoding="utf-8", errors="replace")
        if out.returncode != 0 or "\t" not in out.stdout:
            return "", ""
        origin, value = out.stdout.rstrip("\n").split("\t", 1)
        return origin.replace("file:", "", 1), value

    origin, email = read("user.email")
    _, name = read("user.name")
    return origin, name, email


def is_repository_local(origin: str) -> bool:
    """Whether an origin path is this clone's own .git/config rather than a shared file."""
    if not origin:
        return False
    return os.path.abspath(os.path.join(ROOT, origin)) == os.path.join(ROOT, ".git", "config")


def inheritance_note() -> str:
    """The sentence that names where an unwanted identity actually came from, or "" if local.

    A refusal that misdescribes the state is the same fault one layer up: "no identity is
    configured in this clone" is false here, and false in the direction that makes a person
    look in the wrong place.
    """
    origin, name, email = identity_origin()
    if is_repository_local(origin):
        return ""
    source = origin or "no configuration file this clone can see"
    return ("this clone has no repository-local user.name/user.email: the identity a commit here "
            "would use comes from %s (%s <%s>), so a commit made here would be authored by the "
            "agent" % (source, name or "unset", email or "unset"))


def identity_problems(name: str, email: str, role: str, ref: str = "") -> List[str]:
    """Everything wrong with one identity, as sentences a person can act on."""
    problems = []
    where = (" (%s)" % ref) if ref else ""
    if role == "committer" and (name.strip(), email.strip().lower()) == MERGE_COMMITTER:
        return problems
    if not is_his_email(email):
        problems.append(
            "%s email%s is %r, and every commit on this repository must be %s or %s"
            % (role, where, email, EMAIL, " or ".join(ALSO_HIS_EMAILS))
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
    out = subprocess.run(argv, capture_output=True, encoding="utf-8", errors="replace")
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
                         capture_output=True, encoding="utf-8", errors="replace")
    return (out.stdout or "").strip() == "true"


# The smallest history this guard is willing to speak about. One commit is a history it can read in
# full; zero is not a clean history, it is a history it cannot see, and the difference is the whole
# point of the two exit codes.
FLOOR_COMMITS = 1


def history_readable() -> Tuple[bool, str]:
    """Whether git can answer about this history at all, and if not, why not in its own words."""
    for argv in (["rev-parse", "--verify", "HEAD"], ["rev-list", "--count", "HEAD"]):
        out = subprocess.run(["git", "-C", ROOT] + argv, capture_output=True, encoding="utf-8",
                             errors="replace")
        if out.returncode != 0:
            reason = (out.stderr or out.stdout or "").strip().splitlines()
            return False, (reason[0] if reason else "git could not answer")
    return True, ""


def check_history(limit: int = 0, commits=None) -> List[str]:
    problems: List[str] = []
    # The commits are passed in when main has already read them, so a guard that is already slow
    # does not pay for the same `git log` twice.
    commits = history(limit) if commits is None else commits
    if not commits:
        return problems
    for ref, an, ae, cn, ce in commits:
        problems += identity_problems(an, ae, "author", ref)
        problems += identity_problems(cn, ce, "committer", ref)
    return problems


def head_message_problems() -> List[str]:
    """A trailer on the commit being checked, which the identity fields cannot show."""
    out = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%B"], capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        return []
    match = FORBIDDEN_TRAILER.search(out.stdout)
    if not match:
        return []
    return ["the commit message carries a co-author trailer (%r). No trailer of any kind belongs on "
            "a commit here: the author and committer fields are his, and a trailer names someone who "
            "did not write it" % out.stdout[match.start():match.end()].strip()]


def range_trailers() -> List[str]:
    """Trailers on every commit being pushed, not only on HEAD.

    A trailer can arrive on a commit that is not the tip: an amend, a rebase, or a cherry-pick from a
    branch. Checking HEAD alone covers a one-commit push and misses the first commit of a two-commit
    one - the same shape as an outer cap that measures itself. The range is origin/main..HEAD, which is
    what a push carries; where there is no origin/main the range is HEAD~1..HEAD, and where there is
    neither, HEAD.
    """
    for base in ("origin/main", "HEAD~1"):
        out = subprocess.run(["git", "-C", ROOT, "rev-list", "%s..HEAD" % base],
                             capture_output=True, encoding="utf-8", errors="replace")
        if out.returncode == 0:
            shas = out.stdout.split()
            break
    else:
        shas = ["HEAD"]
    found = []
    for sha in shas:
        body = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%B", sha],
                              capture_output=True, encoding="utf-8", errors="replace").stdout
        if FORBIDDEN_TRAILER.search(body):
            short = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%h", sha],
                                   capture_output=True, encoding="utf-8", errors="replace").stdout.strip()
            found.append("%s carries a co-author trailer and is being pushed" % short)
    return found


def legacy_trailers() -> int:
    """How many commits in this history carry a co-author trailer. Reported, not failed, until a
    rewrite is authorised: a guard that goes red on history nobody can change today is a guard people
    learn to route around."""
    out = subprocess.run(["git", "-C", ROOT, "log", "--format=%H"], capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        return 0
    count = 0
    for sha in out.stdout.split():
        body = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%B", sha],
                              capture_output=True, encoding="utf-8", errors="replace").stdout
        if FORBIDDEN_TRAILER.search(body):
            count += 1
    return count


def foreign_tags() -> List[str]:
    """Annotated tags whose tagger is not him. A tag carries its own identity, and the commit it
    points at can be clean: measured here on 2026-12-31, v0.1.0 was created by
    Instinct Agent <agent@instinct.com> while the commit under it was his."""
    out = subprocess.run(["git", "-C", ROOT, "for-each-ref", "--format=%(refname:short)|%(taggername)|%(taggeremail)",
                          "refs/tags"], capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        return []
    found = []
    for line in out.stdout.splitlines():
        name, tagger, email = (line.split("|") + ["", ""])[:3]
        if not tagger and not email:
            continue  # a lightweight tag has no tagger to be wrong
        if (tagger.strip(), email.strip().strip("<>").lower()) != (NAME, EMAIL):
            found.append("%s (%s <%s>)" % (name, tagger, email.strip("<>")))
    return found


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
        out = subprocess.run(["git", "-C", ROOT, "var", var], capture_output=True, encoding="utf-8", errors="replace")
        if out.returncode != 0:
            problems.append(
                "%s identity: git cannot resolve one for this clone from any configuration, so "
                "a commit here would record whatever the environment falls back to. Set user.name "
                "and user.email to %s <%s>." % (role, NAME, EMAIL))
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
    parser.add_argument("--strict-trailers", action="store_true",
                        help="fail on any co-author trailer in the history, not only on HEAD")
    args = parser.parse_args(argv)

    # Two flags here add checks and one of them used to switch the other off: --staged-identity took
    # the branch that skips the history, so --staged-identity --strict-trailers reported "identity ok"
    # on a history full of trailers. Flags accumulate: each requested check runs, every finding is
    # collected, and there is one exit path at the end.
    needs_history = (not args.staged_identity) or args.strict_trailers
    if needs_history and shallow():
        # Exit 3, not 1: 1 means the history is wrong, and this means the question could not be
        # asked. No count in the message - a number here can be one, or zero, and either reads as
        # a measurement of a history this clone cannot see.
        print("CANNOT CHECK: this clone is shallow, so its history is truncated and every commit "
              "it can see is not every commit. Run `git fetch --unshallow` and check again.",
              file=sys.stderr)
        return 3
    seen_total = 0
    problems = []
    # The success line says what ran, not what was asked for: when the body above skipped the trailer
    # scan, an args-based message claimed it had found no trailer in a history full of them.
    trailers_checked = False
    if args.staged_identity:
        problems += staged_identity()
    else:
        ok, why = history_readable()
        if not ok:
            # Measured 2027-01-02 by bench/sweep_instruments.py: with .git removed this guard printed
            # "every one of the 0 commits in this history is ... as author and committer" and exited
            # 0. A green over nothing is worse than a red, because a red gets fixed and a vacuous
            # green gets believed. 3 means the question could not be asked; it is not a verdict.
            print("CANNOT CHECK: this tree has no history git can read (%s), so no commit could be "
                  "checked. Run it in a clone with its history: `git fetch --unshallow` if it is "
                  "shallow, or clone the repository again." % why, file=sys.stderr)
            return 3
        commits = history(args.limit)
        seen_total = len(commits)
        if seen_total < FLOOR_COMMITS:
            print("CANNOT CHECK: git answered with %d commit(s) and this guard will not speak about "
                  "a history smaller than %d - zero commits is not a clean history, it is one it "
                  "cannot see." % (seen_total, FLOOR_COMMITS), file=sys.stderr)
            return 3
        problems += check_history(args.limit, commits) + head_message_problems() + range_trailers()
    if args.strict_trailers:
        trailers_checked = True
        legacy = legacy_trailers()
        if legacy:
            problems.append("%d commit(s) in this history carry a co-author trailer" % legacy)
    if problems:
        note = inheritance_note() if args.staged_identity else ""
        if note:
            print("FAIL: %s" % note, file=sys.stderr)
        for problem in problems:
            print("FAIL: %s" % problem, file=sys.stderr)
        if args.staged_identity:
            print("\nSet it before committing:\n  git config user.name \"%s\"\n  git config user.email %s"
                  % (NAME, EMAIL), file=sys.stderr)
        return 1
    if args.staged_identity and not trailers_checked:
        print("identity ok: %s <%s>" % (NAME, EMAIL))
    elif args.staged_identity and trailers_checked:
        print("identity ok: %s <%s>, and no commit in this history carries a co-author trailer"
              % (NAME, EMAIL))
    else:
        total = seen_total
        print("every one of the %d commits%s is %s <%s> as author and committer, and HEAD carries "
              "no co-author trailer"
              % (total, (" in the last %d" % args.limit) if args.limit else " in this history",
                 NAME, EMAIL))
        tags = foreign_tags()
        if tags:
            print("note  %d tag(s) carry a tagger that is not him: %s. A tag is not covered by the "
                  "commit check, and recreating one is a rewrite of that ref"
                  % (len(tags), ", ".join(tags[:5])))
        legacy = legacy_trailers()
        if legacy:
            print("note  %d commit(s) in this history still carry a co-author trailer; they are "
                  "reported here and fail under --strict-trailers, and rewriting them needs an "
                  "authorised rewrite" % legacy)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
