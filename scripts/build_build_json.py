#!/usr/bin/env python3
"""Write docs/build.json: which build a reader of this page is looking at.

A page whose whole argument is that its numbers are checkable should be able to say which build it is.
The record names the commit whose tree the served files match, when it was written, and the sha256 of
every file the site serves, so a reader can check the page with one unauthenticated request.

The one thing it cannot do is name the commit that contains it: a file cannot carry its own commit's
hash. It names the commit whose files it describes, and --check proves that by comparing every listed
hash against that commit's blobs as well as against the disk.

Two commits per docs change is the intended form, not a defect to fix. A commit that changes docs/
leaves the record naming the commit before it, so the gate on that commit is red; the record then
lands in its own commit whose diff is build.json alone. Collapsing the two would put a hash of the
change into the change, which is the one thing a record of that change cannot honestly carry.

    python3 scripts/build_build_json.py           write docs/build.json
    python3 scripts/build_build_json.py --check   verify the served files match the named commit
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE = os.path.join(ROOT, "docs")
OUT = os.path.join(SITE, "build.json")
# The record describes every file the site serves except itself: a file cannot hash itself into its
# own content, and saying so here is better than a reader wondering why it is missing.
SKIP = {"build.json"}


def git(*args) -> str:
    result = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True,
                            encoding="utf-8", errors="replace")
    if result.returncode != 0:
        raise SystemExit("git %s failed: %s" % (" ".join(args), result.stderr.strip()))
    return result.stdout.strip()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def served() -> dict:
    """Every file under docs/, relative to the site root, with its sha256."""
    found = {}
    for base, _, names in os.walk(SITE):
        for name in sorted(names):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, SITE).replace(os.sep, "/")
            if rel in SKIP:
                continue
            found[rel] = sha256_file(full)
    return found


def build() -> dict:
    commit = git("rev-parse", "HEAD")
    document = {
        "commit": commit,
        "short": commit[:7],
        "tree": git("rev-parse", "HEAD^{tree}"),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": served(),
        "note": ("Every file listed here matches commit %s byte for byte, by hash and by blob. This "
                 "record cannot name the commit that carries it - a file cannot contain its own "
                 "commit's hash - and build.json itself is the one served file it does not hash."
                 % commit),
    }
    atomic_io.write_text(OUT, json.dumps(document, indent=2, sort_keys=True) + "\n")
    return document


def have_commit(sha: str) -> bool:
    result = subprocess.run(["git", "-C", ROOT, "cat-file", "-e", sha + "^{commit}"],
                            capture_output=True)
    return result.returncode == 0


def tree_files(commit: str) -> dict:
    """Every file the named commit serves, relative to the site root, with the sha256 of its blob."""
    found = {}
    for entry in git("ls-tree", "-r", "--name-only", commit, "docs/").splitlines():
        entry = entry.strip()
        if not entry.startswith("docs/"):
            continue
        rel = entry[len("docs/"):]
        if rel in SKIP:
            continue
        blob = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", "%s:%s" % (commit, entry)],
                              capture_output=True)
        if blob.returncode != 0:
            raise SystemExit("git cat-file %s:%s failed: %s"
                             % (commit[:7], entry, blob.stderr.decode("utf-8", "replace").strip()))
        found[rel] = hashlib.sha256(blob.stdout).hexdigest()
    return found


def stale_paths(commit: str) -> list:
    """Paths under docs/ that differ between the named commit and HEAD."""
    out = git("diff", "--name-only", "%s..HEAD" % commit, "--", "docs/")
    return [line.strip() for line in out.splitlines() if line.strip()]


def check() -> int:
    if not os.path.exists(OUT):
        print("BUILD: there is no docs/build.json, so nothing names the build this site serves",
              file=sys.stderr)
        return 3
    with open(OUT, encoding="utf-8") as handle:
        document = json.load(handle)
    problems = []
    commit = document.get("commit", "")
    known = False
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        problems.append("commit %r is not a full 40-hex sha" % commit)
    elif not have_commit(commit):
        problems.append("commit %s is not in this clone, so the record's provenance cannot be "
                        "checked" % commit[:7])
    elif subprocess.run(["git", "-C", ROOT, "merge-base", "--is-ancestor", commit, "HEAD"],
                        capture_output=True).returncode != 0:
        problems.append("commit %s is not an ancestor of HEAD, so the record describes a build this "
                        "tree did not come from" % commit[:7])
    else:
        known = True
    listed = document.get("files", {})
    if known:
        # The evidence is the named commit's own blobs, not the disk: this record is committed after
        # the change it describes, so the disk is the place where the two legitimately differ.
        in_commit = tree_files(commit)
        for path, expected in sorted(listed.items()):
            if path not in in_commit:
                problems.append("%s is listed in the record and not in commit %s's tree"
                                % (path, commit[:7]))
            elif in_commit[path] != expected:
                problems.append("%s does not match the sha256 of its blob in commit %s"
                                % (path, commit[:7]))
        for path in sorted(set(in_commit) - set(listed)):
            problems.append("%s is served by commit %s and not in the record: run the generator"
                            % (path, commit[:7]))
        stale = [path for path in stale_paths(commit) if path != "docs/build.json"]
        if stale:
            shown = ", ".join(stale[:6]) + (", and %d more" % (len(stale) - 6) if len(stale) > 6 else "")
            problems.append("the served tree has changed since commit %s: %s; regenerate the record "
                            "and commit it" % (commit[:7], shown))
    on_disk = served()
    for path, expected in sorted(listed.items()):
        if path not in on_disk:
            problems.append("%s is listed in the record and not on disk" % path)
        elif on_disk[path] != expected:
            problems.append("%s does not match the record: the working tree has a change the record "
                            "does not describe" % path)
    for path in sorted(set(on_disk) - set(listed)):
        problems.append("%s is served and not in the record: run the generator" % path)
    if problems:
        for problem in problems:
            print("BUILD: " + problem, file=sys.stderr)
        print("BUILD: run python3 scripts/build_build_json.py and commit docs/build.json with the "
              "change that moved these files", file=sys.stderr)
        return 1
    print("build record: %d file(s) match commit %s's tree, and the served tree has not changed since"
          % (len(listed), commit[:7]))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="the build record this site serves")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.check:
        return check()
    document = build()
    print("docs/build.json: %s, %d file(s)" % (document["short"], len(document["files"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
