#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --shard 3/4  # the third quarter of the guards, for a capped job
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number
    python3 scripts/check_all.py --profile ci # the guards a build can run, exclusions named
    python3 scripts/check_all.py --profile ci --list  # the plan, without running anything

--shard splits the guard list, it does not weaken it: the shards are computed in one place and
asserted to cover every guard exactly once before anything runs, the guard floor is still checked
against the whole repository, and the test suite runs in the last shard and says so in the others.
With no flag nothing changes, so --shard 1/1 is the full gate and not a smaller thing wearing
its name.

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, encoding="utf-8", errors="replace")


def _supports(path: str, flag: str) -> bool:
    """Whether the guard really declares this flag, not whether its text mentions it.

    A substring test made a docstring or a comment enough: this file's own gate for the self-test
    mentions --page in prose, so it was treated as a page guard, the self-test ran it, and it ran the
    self-test - a loop that hung until it was killed. The same shape would let any guard that talks
    about a flag be treated as taking one.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
    except OSError:
        return False
    return re.search(r"add_argument\(\s*[\"']" + re.escape(flag) + r"[\"']", source) is not None


def guards() -> list:
    """Every check script, plus every renderer that can verify without writing."""
    found = [(p, []) for p in _python_files("check_*.py") if not p.endswith("check_all.py")]
    # Builders as well as renderers: a builder that answers --check verifies the
    # artefact it writes, so it belongs in the run, and a builder added tomorrow is
    # picked up the day it is added rather than the day someone remembers it.
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    return found


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


CONFIG_PATH = CONFIG


def _config() -> dict:
    try:
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def ci_exclusions() -> dict:
    """Guards the build cannot run, each with the reason and the route that runs it instead.

    A guard that is simply absent from CI is invisible: the build is green and a third of
    the suite was never invoked. So an exclusion has to be written down, print by name, and
    name where it does run - nightly, post-deploy, or a fetched dependency - or it fails the
    profile. An exclusion that names a guard which no longer exists fails too, because a
    stale waiver is how a gap becomes permanent.
    """
    return _config().get("ci_exclusions") or {}


def check_exclusions(excluded: dict, enumerated: list) -> None:
    """Refuse a list that names nothing, or names a guard without a reason and a route."""
    known = {_guard_name(path) for path, _ in enumerated}
    unknown = sorted(set(excluded) - known)
    if unknown:
        raise SystemExit("check_all: ci_exclusions names %d guard(s) this repository does not "
                         "have: %s. A waiver for a guard that no longer exists hides the gap it "
                         "was written for." % (len(unknown), ", ".join(unknown)))
    thin = sorted(name for name, entry in excluded.items()
                  if not isinstance(entry, dict)
                  or not str(entry.get("reason") or "").strip()
                  or not str(entry.get("route") or "").strip())
    if thin:
        raise SystemExit("check_all: %d exclusion(s) give no reason and route: %s. Say why the "
                         "build cannot run it and what runs it instead."
                         % (len(thin), ", ".join(thin)))


def _guard_name(path: str) -> str:
    """A guard's name as the config writes it: relative, with forward slashes.

    os.path.relpath answers with backslashes on Windows, so a config key written as
    scripts/check_page.py matched nothing there and every waiver read as a guard that does
    not exist. The name in the config is the name in the report, on every platform.
    """
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, encoding="utf-8", errors="replace").stdout
    except OSError:
        return ""


# Enumerating the guards by glob stops one being dropped from a list; this floor
# stops one being dropped from the repository. It counts guards that ran, and
# deliberately not the test-suite line, which is not a guard file: setting it by
# counting every ok line is how a floor ends up one too high and fails on its author.
GUARD_FLOOR = 14


def shard_range(total: int, index: int, count: int) -> tuple:
    """The half-open range of guards this shard owns: contiguous, balanced, no overlap.

    Balanced rather than fixed-size so the last shard is not a stub, and contiguous so a
    reader can say "guards 26-38" and mean it. Nothing here decides coverage; shards()
    checks that the ranges it produced cover the list exactly once.
    """
    size, remainder = divmod(total, count)
    start = (index - 1) * size + min(index - 1, remainder)
    end = start + size + (1 if index - 1 < remainder else 0)
    return start, end


def aggregate_exit(failures: int, undecided: int) -> int:
    """An aggregate inherits the codes it aggregates.

    1 when something failed - a known fault outranks an unknown; 3 when nothing failed but
    something could not be decided; 0 only when every check decided and agreed. A wrapper can
    then retry on 3, which it cannot do if this flattens both into 1.
    """
    if failures:
        return 1
    if undecided:
        return 3
    return 0


def shards(items: list, count: int) -> list:
    """The shards, after asserting they cover every guard exactly once, in order."""
    pieces = []
    for index in range(1, count + 1):
        start, end = shard_range(len(items), index, count)
        pieces.append(items[start:end])
    covered = [item for piece in pieces for item in piece]
    if covered != items:
        raise SystemExit("check_all: the shards do not cover every guard exactly once "
                         "(%d guard(s) enumerated, %d covered)" % (len(items), len(covered)))
    return pieces


def parse_shard(text: str) -> tuple:
    """--shard K/N, refusing anything that is not a shard of a run rather than guessing."""
    match = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", text or "")
    if not match:
        raise SystemExit("check_all: --shard %s is not a shard of a run: write it as K/N, "
                         "for example 1/4" % text)
    index, count = int(match.group(1)), int(match.group(2))
    if count < 1 or index < 1 or index > count:
        raise SystemExit("check_all: --shard %s is not a shard of a run: index must be 1..%d"
                         % (text.strip(), max(count, 1)))
    return index, count


def run_all(verbose: bool = True, shard=None, profile=None) -> int:
    failures = 0
    guards_run = 0
    undecided = []
    before = _tree_state()
    enumerated = guards()
    excluded = {}
    if profile == "ci":
        excluded = ci_exclusions()
        check_exclusions(excluded, enumerated)
        print("ci profile: %d guard(s) enumerated, %d excluded for the build"
              % (len(enumerated), len(excluded)))
        for name in sorted(excluded):
            entry = excluded[name]
            print("excluded %s  route=%s: %s"
                  % (name, entry.get("route"), entry.get("reason")))
        enumerated = [(p, e) for p, e in enumerated if _guard_name(p) not in excluded]
    if shard is None:
        selected = enumerated
    else:
        index, count = shard
        selected = shards(enumerated, count)[index - 1]
        first, last = shard_range(len(enumerated), index, count)
        print("shard %d of %d: guards %d-%d of %d enumerated (floor %d)"
              % (index, count, first + 1, last, len(enumerated), GUARD_FLOOR))
    for path, extra in selected:
        # A guard whose cost is proportional to the number of cases it proves can be sharded the
        # same way the guard list is: check_guards_fail takes --shard i/n, so the shard of the gate
        # that owns it proves its share of the cases instead of running all of them and timing out.
        # Coverage is unchanged - the shards of the guard list cover every guard once, and the
        # harness's own shards cover every case once across those runs.
        if shard is not None and _supports(path, "--shard"):
            extra = list(extra) + ["--shard", "%d/%d" % (shard[0], shard[1])]
        result = _run(path, *extra)
        name = os.path.relpath(path, ROOT)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            # Cannot be called blind: undecided, not passed. It is named in the total so the
            # reader sees which guard was not decided rather than a number that quietly shrank.
            print("skip %s  needs arguments of its own" % name)
            undecided.append(name)
            continue
        if result.returncode == 3:
            # Three answers, not two. A guard that could not decide is not a guard that failed:
            # calling an outage a disagreement is a false accusation, and flattening it into 1
            # makes a full local gate red for a minute after every push.
            print("undecided %s" % name)
            for line in (result.stdout + result.stderr).strip().splitlines()[-3:]:
                print("     " + line)
            undecided.append(name)
            continue
        if result.returncode != 0:
            failures += 1
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        else:
            guards_run += 1
            if verbose:
                tail = (result.stdout or result.stderr).strip().splitlines()
                print("ok   %s%s" % (name, ("  " + tail[-1]) if tail else ""))
    if shard is not None and shard[0] != shard[1]:
        print("the test suite runs in shard %d of %d only, not in this one" % (shard[1], shard[1]))
    tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                           cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace") if (
        shard is None or shard[0] == shard[1]) else None
    if tests is not None and tests.returncode != 0:
        failures += 1
        print("FAIL the test suite", file=sys.stderr)
        for line in (tests.stderr or tests.stdout).strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    elif tests is not None and verbose:
        ran = re.search(r"Ran (\d+) test", tests.stderr or "")
        # The runner and the count go on the line: "ok 29 tests" and "ok 36 tests"
        # look the same, and a suite that collects fewer tests than CI runs would
        # read as a pass. CI runs unittest (see .github/workflows/ci.yml), so that
        # is what is run here, and check_test_parity.py proves pytest agrees.
        print("ok   the test suite  %s tests (unittest)" % (ran.group(1) if ran else "?"))
    if shard is None:
        if guards_run < GUARD_FLOOR:
            failures += 1
            print("FAIL %d guards ran, and this repository is expected to have at least %d: "
                  "a guard was removed or stopped running"
                  % (guards_run, GUARD_FLOOR), file=sys.stderr)
        print("ok   %d guards ran (floor %d)%s"
              % (guards_run, GUARD_FLOOR,
                 ", %d excluded by the ci profile" % len(excluded) if excluded else ""))
    else:
        # The floor is a fact about the repository, not about this slice, so it is read
        # from the enumeration rather than from what ran here. A shard that ran three
        # guards is not evidence that the other forty-eight exist.
        if len(enumerated) < GUARD_FLOOR:
            failures += 1
            print("FAIL %d guards are enumerated, and this repository is expected to have at "
                  "least %d: a guard was removed" % (len(enumerated), GUARD_FLOOR),
                  file=sys.stderr)
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    where = "shard %d of %d: " % (shard[0], shard[1]) if shard else ""
    code = aggregate_exit(failures, len(undecided))
    if failures:
        print("\n%s%d guard(s) failed, %d passed, %d could not be decided"
              % (where, failures, guards_run, len(undecided)), file=sys.stderr)
    elif undecided:
        print("\n%snothing failed and %d guard(s) could not be decided: %s"
              % (where, len(undecided), ", ".join(undecided[:8])), file=sys.stderr)
    if shard is not None and code == 0:
        index, count = shard
        print("\nshard %d of %d passes (%d of %d guard(s) in this shard, floor %d over the "
              "repository)" % (index, count, guards_run, len(enumerated), GUARD_FLOOR))
        return 0
    if code == 0:
        print("\nall guards pass")
    return code


def _masked(page: str) -> str:
    """The page with stylesheets, scripts and tags blanked to spaces, at the same offsets.

    Same length as the page, so an offset found here is an offset there. That is what makes the
    self-test break a number where a reader sees it: replacing the first textual match of a figure
    broke a CSS value instead - "--card:#ffffff" carries a 6 - so every planted fault landed in a
    stylesheet, no guard had an opinion about it, and the self-test reported 0 of 8 for as long as
    nobody ran it.
    """
    masked = page
    for pattern in (r"<script\b.*?</script>", r"<style\b.*?</style>", r"<[^>]+>"):
        masked = re.sub(pattern, lambda m: " " * len(m.group(0)), masked, flags=re.S | re.I)
    return masked


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = _masked(page)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _visible_positions(page: str, figure: str, limit: int = 1) -> list:
    """Offsets of a figure where it appears in the page's visible text, not in its styles."""
    text = _masked(page)
    return [m.start() for m in re.finditer(r"(?<![\w.])" + re.escape(figure) + r"(?![\w])", text)][:limit]


def _break(page: str, figure: str) -> str:
    """Append a digit to the figure where a reader sees it, never inside a stylesheet."""
    positions = _visible_positions(page, figure)
    if positions:
        insert = positions[0] + len(figure)
        return page[:insert] + "9" + page[insert:]
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def self_test() -> int:
    """Prove the guards can fail: break a number, and require at least one to reject it.

    Two routes. A guard that takes --page is pointed at a broken copy. A repository
    whose guard reads the page at its own path is tested by breaking the real page
    for the length of one run and putting it back in a finally block.
    """
    page = os.path.join(ROOT, "docs", "index.html")
    if not os.path.exists(page):
        page = os.path.join(ROOT, "index.html")
    if not os.path.exists(page):
        print("no page to break", file=sys.stderr)
        return 1
    with open(page, encoding="utf-8") as fh:
        original = fh.read()
    figures = _visible_numbers(original)
    if not figures:
        print("no number in the visible text to break", file=sys.stderr)
        return 1

    page_guards = [p for p, _ in guards() if _supports(p, "--page")]
    if page_guards:
        # A guard that rejects every edit is not evidence that a number is checked - a page stamp
        # rejects a benign comment as surely as a wrong figure. So each candidate is first asked to
        # accept a control edit that changes no number, and only the ones that do can count a catch.
        control_path = os.path.join(tempfile.mkdtemp(), "index.html")
        # atomic-exempt: a benign copy in a temp dir, never a tracked path
        with open(control_path, "w", encoding="utf-8") as fh:
            fh.write(original + "\n<!-- self-test control: a benign edit that changes no number -->\n")
        rejects_anything = [os.path.basename(p) for p in page_guards
                            if _run(p, "--page", control_path).returncode != 0]
        shutil.rmtree(os.path.dirname(control_path), ignore_errors=True)
        counting = [p for p in page_guards if os.path.basename(p) not in rejects_anything]
        caught = 0
        for figure in figures:
            broken_path = os.path.join(tempfile.mkdtemp(), "index.html")
            # atomic-exempt: a broken copy in a temp dir, never a tracked path
            with open(broken_path, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            hit = [os.path.basename(p) for p in counting
                   if _run(p, "--page", broken_path).returncode != 0]
            shutil.rmtree(os.path.dirname(broken_path), ignore_errors=True)
            print("     %s -> %s" % (figure, ", ".join(hit) if hit else "no guard rejects it"))
            if hit:
                caught += 1
        floor = _floor()
        print("%s %d of %d broken numbers rejected by a page guard that also accepts a benign edit "
              "(floor %d); guards exercised: %s; not counted because they reject any edit: %s"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor,
                 ", ".join(os.path.basename(p) for p in counting) or "none",
                 ", ".join(rejects_anything) or "none"))
        return 0 if caught >= floor else 1

    # No --page route: break the real page once, run every guard, restore it.
    caught = 0
    try:
        for figure in figures:
            # atomic-exempt: the self-test breaks the real page on purpose and restores it in a finally block
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(_break(original, figure))
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                caught += 1
    finally:
        # atomic-exempt: the self-test breaks the real page on purpose and restores it in a finally block
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(original)
    if caught:
        floor = _floor()
        print("%s %d of %d broken numbers rejected (page restored, floor %d)"
              % ("ok  " if caught >= floor else "FAIL", caught, len(figures), floor))
        return 0 if caught >= floor else 1

    # Some pages are rendered from a committed results file, so the page carries no
    # literal figure to break. Break the number in the file that owns it instead.
    candidates = []
    for pattern in ("bench/results.json", "results/measurement.json", "results/*.json",
                    "eval/results/*.json", "bench/results/summary.json", "runs/*.json",
                    "bench/data/*.json", "eval/*.json"):
        candidates += sorted(glob.glob(os.path.join(ROOT, pattern)))
    for path in candidates[:4]:
        with open(path, encoding="utf-8") as fh:
            data = fh.read()
        # Scramble every digit at once. A guard that ties the page to this file must
        # fail; if it does not, the file is not what the guard reads.
        broken = re.sub(r"\d", "9", data)
        try:
            # atomic-exempt: scrambles a results file and restores it in a finally block
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(broken)
            if any(_run(p, *extra).returncode != 0 for p, extra in guards()):
                print("ok   a guard rejected a scrambled figure file %s (restored)"
                      % os.path.relpath(path, ROOT))
                return 0
        finally:
            # atomic-exempt: scrambles a results file, writes it to its own path, and restores it in a finally block
            # atomic-exempt: scrambles a results file and restores it in a finally block
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data)
    print("FAIL nothing failed when a number was broken: no guard can fail here",
          file=sys.stderr)
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--profile", choices=("all", "ci"), default="all",
                        help="all: every guard (the default). ci: the guards a build can run, "
                             "with the exclusions named, counted, and required to exist")
    parser.add_argument("--list", action="store_true",
                        help="print what the run would do and exit, running no guard")
    parser.add_argument("--config", metavar="PATH", default=None,
                        help="read check_all.json from PATH instead of the committed one")
    parser.add_argument("--shard", metavar="K/N",
                        help="run only the Kth of N slices of the guard list; 1/1 is the full gate")
    args = parser.parse_args(argv)
    global CONFIG_PATH
    if args.config:
        CONFIG_PATH = args.config
    if args.list:
        enumerated = guards()
        excluded = ci_exclusions() if args.profile == "ci" else {}
        check_exclusions(excluded, enumerated) if args.profile == "ci" else None
        for path, _ in enumerated:
            name = _guard_name(path)
            print(("excluded %s" % name) if name in excluded else ("would run %s" % name))
        print("%d enumerated, %d would run, %d excluded"
              % (len(enumerated), len(enumerated) - len(excluded), len(excluded)))
        return 0
    if args.self_test:
        # Two flags that cannot both mean anything: --shard chooses which gates run and --self-test
        # runs none of them. Refusing the combination is the honest answer; picking one silently is
        # how a flag switches off another flag's work.
        if args.shard:
            # argparse's own exit for a usage error is 2, and this is one: the two flags cannot both
            # mean anything. Asking the parser to refuse keeps the code argparse's rather than
            # inventing a second meaning for it.
            parser.error("--self-test and --shard cannot be combined: the self-test runs no gate, "
                         "so there is nothing to shard")
        return self_test()
    shard = parse_shard(args.shard) if args.shard else None
    return run_all(verbose=not args.quiet, shard=shard,
                   profile=None if args.profile == "all" else args.profile)


if __name__ == "__main__":
    sys.exit(main())
