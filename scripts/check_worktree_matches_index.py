#!/usr/bin/env python3
"""A file git calls clean must be the file git holds.

Git decides a file is unchanged from its stat cache: same size, same ctime, same
mtime, and it does not read the bytes. A file edited in place without changing its
size, with its timestamps restored, therefore looks unmodified, and `git add -A` or
`git add <path>` records the old blob. The commit message then describes a change the
commit does not contain, and every guard run from the working tree passes, because
the working tree is the one place the omission cannot be seen.

So: take every tracked file git reports as unmodified, hash it, and compare it with
the blob the index holds. A file with an edit you can see in `git status` is not a
surprise - it is work in progress - so only the files git calls clean are hashed. Two
minutes of hashing for a class of error that is invisible otherwise.

Line endings are not content, and a blob id is not content either. A checkout with
core.autocrlf=true - the default on Windows - writes CRLF for blobs that hold LF, and
a blob can itself hold CRLF; comparing a hash of the working file against the index id
therefore fails on files git is right to call clean. So both sides are read as content
- the working file from disk, the other through `git cat-file` - normalised to LF, and
compared. The cost is stated rather than hidden: a change that only rewrites line
endings is not caught here; a change to content is.

    python3 scripts/check_worktree_matches_index.py
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cannot_decide  # noqa: E402  the third outcome: a guard that could not look

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def normalise(data: bytes) -> bytes:
    """CRLF and LF are the same file. A line-ending-only change is not caught."""
    return data.replace(b"\r\n", b"\n")


def blob_hash(data: bytes) -> str:
    """The hash git gives a blob: sha1 over "blob <len>\\0" followed by the bytes."""
    digest = hashlib.sha1()
    digest.update(b"blob %d\0" % len(data))
    digest.update(data)
    return digest.hexdigest()


def blob_contents(shas: list) -> dict:
    """sha -> stored bytes, in one `git cat-file --batch` call rather than one per file."""
    if not shas:
        return {}
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "--batch"],
                         input=("\n".join(shas) + "\n").encode(),
                         capture_output=True).stdout
    contents, pos = {}, 0
    for sha in shas:
        newline = out.find(b"\n", pos)
        if newline < 0:
            break
        header = out[pos:newline].split()
        if len(header) < 3 or header[1] != b"blob":
            pos = newline + 1
            continue
        size = int(header[2])
        start = newline + 1
        contents[sha] = out[start:start + size]
        pos = start + size + 1
    return contents


def index_entries() -> dict:
    """path -> blob sha, for every file the index tracks."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "-z"],
                         capture_output=True, encoding="utf-8", errors="replace")
    if out.returncode != 0:
        why = out.stderr.strip()
        if "not a git repository" in why:
            raise SystemExit(cannot_decide.cannot_check(
                "this tree has no git index to read", why,
                "Run it in a clone with its history: `git fetch --unshallow` if it is shallow, or "
                "clone the repository again."))
        raise SystemExit("git ls-files failed: %s" % why)
    entries = {}
    for record in out.stdout.split("\0"):
        if not record:
            continue
        meta, path = record.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 2 and parts[2] == "0":   # stage 0: no merge conflict
            entries[path] = parts[1]
    return entries


def dirty_paths() -> set:
    """Paths git itself reports as changed, staged, or untracked.

    Those are edits somebody can see. The hazard is the opposite: a file git calls
    clean whose bytes differ from the blob, which is what the stat cache produces.
    """
    out = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "-z"],
                         capture_output=True, encoding="utf-8", errors="replace")
    dirty = set()
    for record in out.stdout.split("\0"):
        if len(record) > 3:
            dirty.add(record[3:])
    return dirty


def main() -> int:
    entries = index_entries()
    dirty = dirty_paths()
    missing, differing = [], []
    to_check = []
    for path, sha in sorted(entries.items()):
        if path in dirty:
            continue
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            missing.append(path)
            continue
        to_check.append((path, sha))
    stored = blob_contents(sorted({sha for _, sha in to_check}))
    for path, sha in to_check:
        with open(os.path.join(ROOT, path), "rb") as fh:
            data = fh.read()
        if sha not in stored:
            differing.append(path)
            continue
        # Content against content: the blob id is not what is being trusted.
        if normalise(data) != normalise(stored[sha]):
            differing.append(path)
    if differing:
        for path in differing:
            print("FAIL %s differs from the blob in the index: git may call it unmodified "
                  "from its stat cache, so a commit can omit this change" % path)
    if missing:
        for path in missing:
            print("FAIL %s is tracked but not on disk" % path)
    if differing or missing:
        print("%d of %d tracked files do not match the index" % (len(differing) + len(missing),
                                                                 len(entries)))
        return 1
    checked = len(entries) - len([p for p in entries if p in dirty])
    print("all %d tracked files git calls clean match the blobs the index holds "
          "(%d with visible edits skipped)" % (checked, len(entries) - checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
