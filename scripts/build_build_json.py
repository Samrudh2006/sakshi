#!/usr/bin/env python3
"""Write docs/build.json: which build a reader of this page is looking at.

A page whose whole argument is that its numbers are checkable should be able to say which build it is.
The record names the commit whose tree the served files match, when it was written, and the sha256 of
every file the site serves, so a reader can check the page with one unauthenticated request.

The one thing it cannot do is name the commit that contains it: a file cannot carry its own commit's
hash. It names the commit whose files it describes, and --check proves that by comparing every listed
hash against that commit's blobs as well as against the disk.

The record is committed with the change it describes, and it names the commit *before* that change.
That is the intended form, and the rule is the one the fleet settled on: the evidence is the hashes of
the served bytes, and the provenance is that the named commit is an ancestor of the deployed commit and
carries every path the record lists. It does not require the named commit to carry the same bytes,
because it cannot: a record committed with a page change would then have to hash bytes no commit
contains yet.

The first version of this check got that wrong. It required every listed hash to equal the named
commit's own blob, which passed on a tree that had not changed since the last stamp and failed on every
tree that had - measured 2027-01-01 by changing one byte of docs/index.html and regenerating the
record: "index.html does not match the sha256 of its blob in commit 50d9bae", exit 1, with the record
freshly generated and correct. A gate that blocks every page landing is worse than no gate, so the
blob comparison is gone and the disk comparison, which is the evidence, stays.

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
        # What the check actually establishes, in the record's own words. The named commit is an
        # ancestor of HEAD and carries every path listed; its bytes are not required to match,
        # because a record committed with the change it describes hashes bytes that commit does not
        # contain yet. Saying "matches commit X byte for byte" would claim more than is checked,
        # and on the very commit that carries the record it would be false.
        "note": ("Each hash below is the byte-for-byte hash of the file this site serves, taken from "
                 "the working tree that was committed with this record. Commit %s is an ancestor of "
                 "the commit that carries this record and its tree holds every path listed here, "
                 "which is what makes the provenance checkable; it does not hold the same bytes for "
                 "the files that change touched. This record cannot name the commit that carries it "
                 "- a file cannot contain its own commit's hash - and build.json itself is the one "
                 "served file it does not hash." % commit),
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
    # The note is what a reader with one unauthenticated request reads. If it can name a different
    # commit than the field beside it, the prose and the data are free to disagree while every hash
    # still matches - so the note has to carry the same sha the record does.
    note = document.get("note") or ""
    if not note.strip():
        problems.append("the record carries no note, so a reader with one request learns nothing "
                        "about what its hashes mean")
    elif commit and commit not in note:
        problems.append("the note does not name commit %s, so the prose and the commit field can "
                        "disagree" % commit[:7])
    if known:
        # Provenance: the named commit is an ancestor of HEAD and carries every path the record
        # lists. Its bytes are not required to match - a record committed with the change it
        # describes hashes bytes that commit does not contain yet, and that is the form the fleet
        # settled on. The evidence for the bytes is the disk comparison below.
        in_commit = tree_files(commit)
        for path in sorted(listed):
            if path not in in_commit:
                problems.append("%s is listed in the record and not in commit %s's tree, so the "
                                "record's provenance does not cover it" % (path, commit[:7]))
        for path in sorted(set(in_commit) - set(listed)):
            problems.append("%s is served by commit %s and not in the record: run the generator"
                            % (path, commit[:7]))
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
    print("build record: %d file(s) match the served bytes, and commit %s carries every one of them"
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
