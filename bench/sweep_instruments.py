#!/usr/bin/env python3
"""Run every guard with each of its instruments taken away, and record what it returns.

The fleet rule (soc-suite docs/check-all-timings.md, pointed at from docs/GUARDS.md) is that a guard
which cannot look returns 3 - cannot-decide - and that only a guard which looked and found the fault
is red. This measures which guards here follow it, rather than assuming they do.

Each guard is run once with nothing removed, then once per instrument taken away:

  baseline     nothing removed, so a guard that fails for an unrelated reason is visible
  no-browser   /opt/google/chrome covered by a tmpfs inside a private mount namespace
  no-network   a network namespace with no interface
  no-git       a copy of the tree with .git removed
  no-corpus    SAKSHI_CAPTURES pointed at a path that does not exist

A record inside the tree is not an instrument: a missing bench/*.json is a fault in the tree, not a
cannot-decide, so it is not a condition here. A guard that does not finish inside --cap seconds is
recorded as timed out rather than as a result - that is this sweep's own cannot-decide, and the
record says so instead of counting it either way.

    python3 bench/sweep_instruments.py                       # every condition, writes bench/cannot-decide.json
    python3 bench/sweep_instruments.py --conditions no-git   # one condition
    python3 bench/sweep_instruments.py --cap 30 --out /tmp/sweep.json

A condition that needs namespaces is skipped when the machine will not give them, and the skip is
recorded per condition, so a partial run cannot read as a complete one.
"""
import argparse
import concurrent.futures
import datetime
import glob
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONDITIONS = ("baseline", "no-browser", "no-network", "no-git", "no-corpus", "slow")
GUARDS = sorted(os.path.basename(p) for p in glob.glob(os.path.join(ROOT, "scripts", "check_*.py")))


def namespaces_work() -> bool:
    """Whether this machine will give an unprivileged user a private mount and network namespace."""
    try:
        return subprocess.run(["unshare", "-rm", "bash", "-c", "true"], capture_output=True,
                              timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def copy_without_git():
    dest = tempfile.mkdtemp(prefix="sakshi-no-git-")
    shutil.copytree(ROOT, os.path.join(dest, "tree"), symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".git"))
    return os.path.join(dest, "tree")


def command(condition, guard, tree):
    run = "python3 scripts/%s" % guard
    if condition == "baseline":
        return ["bash", "-c", run], tree
    if condition == "no-browser":
        return ["unshare", "-rm", "bash", "-c",
                "mount -t tmpfs none /opt/google/chrome 2>/dev/null; " + run], tree
    if condition == "no-network":
        return ["unshare", "-rn", "bash", "-c", run], tree
    if condition == "no-corpus":
        return ["bash", "-c", "SAKSHI_CAPTURES=/nonexistent " + run], tree
    if condition == "no-git":
        return ["bash", "-c", run], tree
    raise SystemExit("sweep_instruments: unknown condition %r" % condition)


def one(job, cap):
    condition, guard, tree = job
    cmd, cwd = command(condition, guard, tree)
    try:
        result = subprocess.run(cmd, cwd=cwd, capture_output=True, encoding="utf-8",
                                errors="replace", timeout=cap)
        rc, out, timed_out = result.returncode, (result.stdout or "") + (result.stderr or ""), False
    except subprocess.TimeoutExpired as exc:
        rc, out, timed_out = None, str(exc), True
    first = next((line for line in out.splitlines() if line.strip()), "")
    # What the guard said about not being able to look, if it said anything: the point of the sweep
    # is the difference between a guard that names its missing instrument and one that does not.
    said = next((line for line in out.splitlines()
                 if "CANNOT DECIDE" in line or "CANNOT CHECK" in line
                 or line.strip().startswith("SKIPPED")), "")
    return {"condition": condition, "guard": guard, "rc": rc, "timed_out": timed_out,
            "first_line": first[:200], "cannot_decide_line": said[:200]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--conditions", default=",".join(CONDITIONS))
    parser.add_argument("--cap", type=int, default=20,
                        help="seconds a single guard run may take before it counts as not finishing")
    parser.add_argument("--slow-cap", type=int, default=180,
                        help="seconds for the slow condition: the guards that did not finish inside "
                             "--cap get one more run here, so the cheap conditions stay cheap rather "
                             "than the whole sweep waiting on the slowest guard")
    parser.add_argument("--workers", type=int, default=10)
    parser.add_argument("--out", default=os.path.join(ROOT, "bench", "cannot-decide.json"))
    args = parser.parse_args(argv)
    wanted = [c.strip() for c in args.conditions.split(",") if c.strip()]
    for condition in wanted:
        if condition not in CONDITIONS:
            raise SystemExit("sweep_instruments: %r is not one of %s"
                             % (condition, ", ".join(CONDITIONS)))
    skipped = {}
    if not namespaces_work():
        for condition in ("no-browser", "no-network"):
            if condition in wanted:
                skipped[condition] = ("this machine does not give an unprivileged user a private "
                                      "namespace, so the instrument could not be taken away")
        wanted = [c for c in wanted if c not in skipped]
    tree = ROOT
    if "no-git" in wanted:
        tree = copy_without_git()
    jobs = [(condition, guard, tree) for condition in wanted if condition != "slow"
            for guard in GUARDS]
    rows = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for index, row in enumerate(pool.map(lambda job: one(job, args.cap), jobs)):
            rows.append(row)
            if index % 50 == 0:
                print("%d/%d %s %s rc=%s" % (index, len(jobs), row["condition"], row["guard"],
                                             row["rc"]), flush=True)
    # The slow condition: only the guards that did not finish at the cheap cap, run once more with a
    # cap that fits them. Raising the cap for all 305 runs would make the sweep take longer than the
    # thing it guards, which is a sweep nobody runs.
    if "slow" in wanted:
        # The guards to re-run come from this run's baseline when it has one, and otherwise from the
        # record on disk: a slow run on its own is the normal case, and it has to know what did not
        # finish without being told twice.
        baseline_rows = [r for r in rows if r["condition"] == "baseline"]
        if not baseline_rows:
            for source in (args.out, os.path.join(ROOT, "bench", "cannot-decide.json")):
                if not os.path.exists(source):
                    continue
                try:
                    candidate = [r for r in json.load(open(source, encoding="utf-8"))["rows"]
                                 if r["condition"] == "baseline"]
                except (ValueError, KeyError):
                    candidate = []
                if candidate:
                    baseline_rows = candidate
                    break
        slow_guards = sorted({r["guard"] for r in baseline_rows if r["timed_out"]})
        print("slow condition: %d guard(s) that did not finish in %ds" % (len(slow_guards), args.cap),
              flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(slow_guards)))) as pool:
            for row in pool.map(lambda job: one(job, args.slow_cap),
                                [("baseline", guard, tree) for guard in slow_guards]):
                row = dict(row, condition="slow")
                rows.append(row)
                print("slow %s rc=%s" % (row["guard"], row["rc"]), flush=True)
    if tree != ROOT:
        shutil.rmtree(os.path.dirname(tree), ignore_errors=True)
    record = {
        "method": ("Each guard is run once with nothing removed, then once per external instrument "
                   "taken away: /opt/google/chrome covered by a tmpfs in a private mount namespace "
                   "(no-browser), a network namespace with no interface (no-network), a copy of the "
                   "tree with .git removed (no-git), and SAKSHI_CAPTURES pointed at a path that does "
                   "not exist (no-corpus). A record inside the tree is not an instrument: a missing "
                   "bench/*.json is a fault in the tree, not a cannot-decide, so it is not a "
                   "condition. Regenerate with bench/sweep_instruments.py."),
        "cpu": next((line.split(":", 1)[1].strip() for line in
                     open("/proc/cpuinfo", encoding="utf-8", errors="replace")
                     if line.lower().startswith("model name")), platform.processor() or platform.machine()),
        "python": platform.python_version(),
        "measured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cap_seconds": args.cap,
        "slow_cap_seconds": args.slow_cap,
        "conditions": wanted,
        "skipped_conditions": skipped,
        "guards": GUARDS,
        "rows": rows,
    }
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import atomic_io  # noqa: E402  a killed sweep leaves a prefix of the record if it writes in place
    atomic_io.write_json(args.out, record, indent=1)
    print("wrote %s: %d guard(s) x %d condition(s) = %d run(s), cap %ds"
          % (os.path.relpath(args.out, ROOT), len(GUARDS), len(wanted), len(rows), args.cap))
    return 0


if __name__ == "__main__":
    sys.exit(main())
