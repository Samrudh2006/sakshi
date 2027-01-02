> Fleet-wide rules - the ones that are about how a guard, a landing or an edit goes wrong in any repository - live in the canonical set at https://github.com/Samrudh2006/soc-suite/blob/main/docs/FLEET-NOTES.md. This file carries only the rules specific to this project.

# Guards: worked examples

What this file is for: the rules that keep this repository's gates honest - what a guard must prove before it is trusted, what a landing must carry, and what a green is worth. The line below is this repository's pointer to the fleet's single reference for the last of those; the reference lives in soc-suite and is not copied here.

FLEET-GATE-REFERENCE: docs/check-all-timings.md - the fleet reference for what a gate costs, what a green is worth, and the three outcomes (red, cannot-decide, green). Canonical copy: https://github.com/Samrudh2006/soc-suite/blob/main/docs/check-all-timings.md. This repository carries a pointer, not a copy.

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

### When touch is not enough

The first fix above is `touch` and re-add. It failed on the next landing: `touch docs/index.html
&& git add docs/index.html && git commit --amend` left the worktree blob at 95f5923 and the
committed blob at 04b5f16, so the same two gates went red again. The stat cache survived the
touch - the file's size was unchanged, and git decided it had nothing to re-read.

What works is to make the file genuinely new to git:

    cp docs/index.html /tmp/idx.real && cp /tmp/idx.real docs/index.html
    git add docs/index.html && git commit --amend --no-edit

Then `git hash-object` and `git rev-parse HEAD:<path>` agree, and
`check_worktree_matches_index.py` reports 0 with visible edits skipped rather than 1.

The rule to carry: never trust `git status` about a file a generator just rewrote at the same
size. Compare the two hashes; if they differ, copy the file out and back before adding it.

## A guard whose subject is the commit it is checking

`check_readme_row_numbers.py` reads the README and its result files at HEAD, not at the working
tree, because a number checked against an uncommitted edit proves nothing about what a reader
clones. The consequence is that a commit fixing a row it flagged cannot pass the gate before it
exists: the gate refuses the only change that clears it. The same shape appeared in anveshana's
`check_deployed_assets`, which compares the live site against a commit that the run has not made
yet.

Worked around twice in one night, both times by committing, verifying every gate by hand against
the new HEAD, and saying so in the landing message. That is the bypass this file records, so the
next person does not invent a different one:

* the fix is committed on its own, before anything else rides with it;
* every gate the guard belongs to is run by hand against the new HEAD and its output kept;
* the landing message names the commit, says the gate could not pass before it, and lists what was
  checked instead.

What is not acceptable: passing `--no-verify`, editing the guard's `WORKTREE` constant to point at
the index, or letting the bypass go unmentioned. A guard bypassed silently is a guard that will be
believed when it is not being run.

Most of that is a person's work and no checker can do it: a landing message lives outside this
repository, and `--no-verify` leaves no trace. Two parts can be enforced, and are, at the moment they
are needed rather than in a document:

* `scripts/land.py --bypass <gate> --why <text> --checked <text>` refuses to skip a gate without all
  three. It refuses a gate this run would not have executed, a reason that does not name the gate it
  excuses, and a replacement that was not given - each of those is a bypass that would have been
  invisible in a different way. The skip is printed where the gate would have run;
* after the commit it writes `bench/bypasses.json` and commits that as a record, so the entry names
  the commit the gate could not run against, the gates, the reason and the replacement.
  `scripts/check_bypasses.py` refuses an entry with no commit, no gate, no reason or no replacement,
  a commit that is not an ancestor of HEAD, a gate that does not exist, a reason that does not name
  the gate, or a replacement naming no file that exists. Proved by planting an entry with none of
  them and requiring the rejection, and its self-test does that on every run.

What is left to a person, and is named here as such: committing the fix on its own before anything
rides with it, running the gates by hand against the new HEAD, keeping their output, and writing the
landing message that says the gate could not pass before this commit. No checker sees those, and a
checker that claimed to would be worse than this paragraph.

## A value that is cut must say it was cut

Four rounds of the report's file table came from the same fault in four different columns: a URL
clipped mid-host by the horizontal scroller, a hash clipped with no mark, a header clipped to "B..."
and "D...", and a hash inside a finding card pushing the whole document sideways. Each looked like a
layout problem and each was a truthfulness problem: a reader cannot tell a clipped value from a
complete one, and the one they copy is the one that matters.

Two rules, and they cover both directions:

* **Where a value can be cut, the cut must be visible.** `text-overflow:ellipsis` on the column that
  identifies a row, never a bare clip; the whole value in a `title`; and for anything a reader might
  copy - a hash, an IP, a path - no cut at all, wrapping instead, because a hash that looks complete
  and is four characters short is worse than a clipped URL.
* **Where a value must not be cut, do not give it a rule that can cut it by inheritance.** The hash
  line was clipped because a rule written for the table's other cells - `overflow:hidden;
  text-overflow:ellipsis` - applied to every cell in the table. State the exemption in the CSS
  rather than relying on the value being short enough today.

One exception, measured rather than assumed. At 390px a 64-character digest cannot fit the 350px the
file table has, so wrapping it left four characters alone on the line below - every character
present, and it still read as a mistake, which is the fault this section is about. Below the phone
breakpoint the report therefore shows the first eight and last four characters, states the length
("64 characters, shortened"), and keeps the whole value in the `title`, the same way a clipped url
keeps its own. Above the breakpoint the whole digest is printed whole and wraps. The rule is
unchanged in substance: a cut must be visible and the whole value must remain recoverable. It is
`test_a_whole_digest_is_shortened_at_phone_width_and_says_its_length` that holds it, and it fails
when the length label goes, when the short form is shown at desktop width, or when the whole value
leaves the title.

And the check that finds it is a measurement, not a rule read: render the page, then compare
`clientWidth` against `scrollWidth` on the cell, and `documentElement.scrollWidth` against
`innerWidth` on the page, at 1440 and at 390. A CSS rule being present is not a column being
legible; every one of those four faults was in a page whose stylesheet looked correct.

That measurement is now a gate rather than a habit: `scripts/check_report_layout.py` generates a
report from `tests/fixtures/smb2-session.pcap` - the fixture with the most findings and the most
evidence rows among those that also carry carved files, 4 findings and 818 cells, because a
comfortable fixture proves the comfortable case - renders it at 1440 and at 390 - the narrow width
through a 390px iframe, because a headless browser will not open that narrow - and requires that no
cell in the file table is wider than its own box, that the table fits the wrapper holding it, that
the document does not scroll sideways, and that the digest is the form the width calls for. It
records one measured run in `bench/report-layout.json` against the hash of the report module, so a
machine with no browser compares against the record and a changed module invalidates it. The guard covers the findings block as well as the file table: every card, every table under it, and
every cell in the report, with the rule that an evidence table must fit its wrapper above the phone
breakpoint where the page has room, and may scroll inside it below, which is the documented phone
design. That second rule is not decoration: measured on the 2026-12-10 report at 1440, finding F01's
evidence table was 1242px inside a 1103px box, so its status column sat behind a scroll no desktop
reader expects - the widest real capture, 6 findings and 175 carved files, now fits at 1440 and keeps
its documented scroll at 390.

Proved by planting the faults: the whole digest shown at phone width, the url column squeezed to 14%
with `nowrap` (three cells past their box), the desktop evidence-table rule removed (one table
scrolling where there is room), and evidence cells told not to wrap under fixed layout (8 of 257
cells past their box and 3 tables scrolling). One fault is not caught and the guard does not claim
it: `nowrap` on the file table's hash line at desktop width, where a 64-character digest fits the
1140px the table has.

## A record cannot name the commit that carries it

`docs/build.json` says which build a reader with one unauthenticated request is looking at, and it
cannot name the commit that contains it: a file cannot hold its own commit's hash. So it names an
ancestor, and `scripts/build_build_json.py --check` requires that ancestor to be an ancestor of HEAD
and to carry every path the record lists. Its bytes are compared with the files on disk, not with
that commit's blobs - which is why the record's note says what it establishes and what it does not,
and why the check refuses a note that names a different commit than the field beside it. That
refusal had no test behind it until `tests/test_build_record_note.py`: every run of the check met a
record whose note was right, which is a guard that has only ever passed. The file hands the check a
record with a note naming another commit, one with no note at all, and one whose commit field is not
a sha, and requires each refusal in the words the branch prints - with the committed record as the
control, so a check that refused everything would fail too. Both refusal branches were disabled by
hand to confirm the tests fail without them.

The consequence is a rule about landing order, the same constraint as a stamp written last:

* generate the record as the last step before the commit that carries it, so the ancestor it names
  is the commit the change was built on;
* **never `--amend` a commit to fold a regenerated record into it** - the amend rewrites the sha the
  record names and orphans it, and the next run reads "commit X is not an ancestor of HEAD";
* after a rebase or a patch series applied elsewhere, every sha changes, so the record is stale by
  construction: regenerate it and commit it as a **new** commit on top. A landing recipe that takes
  a patch series therefore ends with `python3 scripts/build_build_json.py` and one more commit, and
  the gate going red between those two steps is the rule working rather than a surprise.

## A guard that has only ever passed has not been tested

`scripts/check_guards_fail.py` plants a fault in a copy of this repository and requires the guard to
reject it. Three failure modes are caught per case, and they are different defects: ACCEPTED (the
guard exits 0 with the fault in place), NO CHANGE (the mutation left the bytes alone, so the case
proves nothing), and CLEAN REJECTED (the guard also fails the unmutated copy, so its rejection is
not evidence it saw the fault).

The copy is a tar of the working tree with a fresh `git init` and one commit, cached per HEAD under
`/tmp/sakshi-guards-fail/`. A `git clone` of this repository cost 94 s on this machine (measured
2026-12-31) - history,
not files - and the guards themselves take under a second, so the copy is made once per commit. Each
case commits its fault in the copy, because several guards read HEAD on purpose.

The count is printed every run: how many of the enumerated guards have a case, against
`guards_fail_floor` in `scripts/check_all.json`. Adding a guard without a case is allowed and the
gap is named; removing a case is a red build.

As of this commit no guard is left unproven: 56 reject a planted fault and six are declared, so the
harness's work queue is empty and its count is a fact rather than a to-do list. The two that closed
last were `build_build_json` - a served file appended to with the record not regenerated - and
`render_compare_table` - a packets count typed one digit off inside the compared table.

A guard whose fault cannot be planted in that copy is **declared**, not left as a printed gap. The
declaration lives in `scripts/check_all.json` under `guards_fail_exemptions`, with three fields: the
reason, a token the reason names that must appear in the guard's code, and what covers the branch
instead - a test file, its own self-test, or `none`. It lives in the repository rather than in the
harness's own dictionary because an exemption kept in one file is a note to whoever opens that file,
and a note nobody opens is a gap that became permanent. Both halves are checked: a token that appears
only in a docstring, and a coverage claim naming a test that does not exist, are each a false
exemption and each fails the run.

Six guards are declared. They were nine until the harness changed: its copy used to be a tar of the
working tree with `git init` and one synthetic commit, so every guard whose subject is a commit sha
read history the copy did not have. The copy is now laid over a `git clone --depth 200` (0.4 s,
measured, against 94 s for a full clone), so the history is there and three of those declarations
became real cases instead: `check_build_json`'s commit field is corrupted in place, `check_build_stamp`'s
content hash is moved one digit, and a test method is renamed out of collection. A declaration is
what is left when no case can be written, not what is written first.

The six that remain are not one cause. `check_commit_identity` reads authors and committers of the
real history, and a planted file cannot change one. `check_staged` and `check_worktree_matches_index`
read the index, which a file mutation does not move - and `check_worktree_matches_index` deliberately
skips an edit that `git status` shows, because the fault it exists for is the same-size rewrite that
`git status` does not show, so a planted visible edit is a case the guard is right to accept.
`check_live` compares the served site, which a copy does not change; `check_results` needs a corpus
measured on the machine; and `check_guards_fail` cannot plant a fault in itself. Where a branch could
be covered another way it is: `check_live` by three cases in `tests/test_check_live.py`, and the
record's note refusal by `tests/test_build_record_note.py`.

### A harness must not write into the repository it checks

The first version of `check_guards_fail.py` ran its cases in a `git worktree` of this repository, so
a guard that reads ancestry would see the real history. It worked, and then one case's commit was
cut short when the sandbox restarted mid-write, leaving a corrupt loose object in `.git/objects`:
`git reset --hard` began failing with `inflate: data stream error`, from a command nobody would
connect to the harness. `git prune --expire=now` cleared it - the object was unreachable - and
`git fsck --connectivity-only` came back clean, so no reachable history was damaged.

The rule: a harness that plants faults copies the tree and never writes into the object store of the
repository it is checking. The cost is a copy - 23 s for this tree on 2026-12-31, cached per tree
state - and that
is cheaper than a damaged store in the thing you are trying to prove things about.

The ancestry-dependent guards are exempt instead, named with their reason: `check_build_stamp`,
`check_commit_identity`, `check_sections`, `check_live`, `check_staged`,
`check_worktree_matches_index`. The count prints every run, so an exemption is visible rather than
implied.

### A copy that shares inodes is not a copy

The 23-second tar copy invites one obvious shortcut: `cp -al`, hardlinks, near-instant. The argument
for it sounds sound - every mutation goes through `atomic_io`, which writes a temporary file and
renames, so a hardlinked original is never written through.

That argument is about the mutations this harness writes. It says nothing about the guards being
tested, and a guard is exactly the thing that might write in place: `check_declared_console` in
beaconhunter wrote three pages inside the repository it was checking, through two subprocesses. In a
hardlinked copy that write goes through the link into the real tree, with no error and no dirty
status, and the harness would report success over a damaged repository.

The asymmetry decides it: 23 seconds out of a 200-second gate against silent corruption of the
product is not a trade. If the gate time becomes a problem, the safe levers are the per-tree-state
reuse, fewer commits per case, or accepting the time and budgeting `land.py` to fit.

## A long test night that dies with "Too many links"

A test run that fails with `cannot create directory '/tmp/...': Too many links`, or any `mkdtemp`
error in that shape, is /tmp exhaustion and not the change under test: enough directories were
created and never removed that the next command cannot start at all. The suite avoids it by making
one temporary root per run (`tests/temp_root.py`, `_RUN_ROOT`) and one numbered directory per case
under it, removed once when the process exits - so a case that calls `tempfile.mkdtemp()` directly
is the thing to fix, not the machine. The guard harness is separate and already caches one sandbox
per tree key (`scripts/check_guards_fail.py -> sandbox()`), not one per case.
