# Guards: worked examples

Each guard in `scripts/` exists for a failure that happened. This page keeps the ones where the
failure is easy to repeat and hard to see, with the commands that show it.

## A page rewritten with identical bytes, and a commit that omits it

The failure: three renderers rewrote `docs/index.html` with content of the same length, so git's
stat cache called the file unmodified. `git diff` printed nothing. The commit went in without the
page change, and the two post-commit gates went red:

    STAGING: .github/workflows/ci.yml differs from the index   # (the pattern, not this file)
    1 of 222 tracked files do not match the index

What makes it invisible is that the two commands disagree:

    $ git diff --stat
    (nothing)
    $ git hash-object docs/index.html; git rev-parse HEAD:docs/index.html
    43d73f406c504ebb2f736330e37f08e54b3795fb
    f282d1400bc6ea0d9af5784ad2c93c56b36f9693

Different blobs, and git still calls the tree clean: the cache holds the old size and mtime, and
the rewrite produced the same size. `git status` shows `M` for a while and then stops.

The fix is to make git look again:

    touch docs/index.html && git add docs/index.html

Then the index holds the new blob and the gates agree. If the change belongs in the commit that
is already made, amend it rather than adding a second commit:

    git commit --amend --no-edit

Guards that catch it: `scripts/check_staged.py` (before a commit),
`scripts/check_worktree_matches_index.py` and `scripts/check_commit_identity.py` (after one).
`scripts/check_page_complete.py` catches the other half - a page that was cut off mid-write by
checking that it ends with `</html>` and clears a size floor.

The same rule applies to any run that rewrites a tracked page: after it, touch the file and add
it, or the commit will not carry the change.
