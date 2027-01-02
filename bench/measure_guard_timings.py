#!/usr/bin/env python3
"""Time every guard in scripts/ on this machine, twice each, and write what it cost.

Why this exists: a guard that takes 47 seconds and a guard that is stuck look the same to a person
with a shell timeout, and the difference decides whether you wait, raise a cap, or hunt a loop. The
harness already caps a case and reports cannot-decide naming the guard and the cap in seconds, so
the missing fact is not a rule but a number: what each guard actually costs here.

Three rules, learned by getting them wrong:

  - Two runs per guard. One run of a 47-second guard cannot tell a slow guard from a noisy box.
  - A guard that exits 3 refused to look (no capture, no network, no dependency), so its duration
    says nothing about its real cost. It is recorded as "not timed: exit 3, needs <what>" with no
    number. The same goes for any other non-zero exit: the exit is named, the figure left out.
  - The method is part of the figure: machine, the commit measured, whether the filesystem was cold
    or warm, the cap, and what was excluded and why.

Resume: a guard already recorded is skipped, so a run that outlives the window a lane works in
continues where it stopped instead of paying for the slow guards again.

    python3 bench/measure_guard_timings.py --budget 90
    python3 bench/measure_guard_timings.py            # finishes the rest
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402  a killed run must not leave a prefix of the record

OUT = os.path.join(HERE, "guard-timings.json")
CAP = 120
RUNS = 2
EXCLUDED = {
    "check_all.py": "the aggregate: it runs the guards, so timing it would time the whole set twice",
    "check_guards_fail.py": "the fault harness: it runs a guard per case, so its cost is the guards' "
                            "cost multiplied by the number of cases",
}


def guards():
    names = []
    for path in sorted(glob.glob(os.path.join(ROOT, "scripts", "check_*.py"))):
        base = os.path.basename(path)
        if base in EXCLUDED:
            continue
        names.append(base[:-3])
    return names


def reason(result) -> str:
    """The guard's own words for why it did not look, on one line."""
    text = (result.stdout or "") + (result.stderr or "")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        for word in ("skip", "needs", "No module named", "cannot", "missing", "not available"):
            if word.lower() in line.lower():
                return line[:120]
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1][:120] if lines else "no output"


def time_one(name: str, cap: int = CAP) -> dict:
    entry = {"guard": name, "runs_ms": [], "rc": None, "status": "timed", "cap_seconds": cap}
    for _ in range(RUNS):
        started = time.time()
        try:
            result = subprocess.run([sys.executable, os.path.join("scripts", name + ".py")], cwd=ROOT,
                                    capture_output=True, encoding="utf-8", errors="replace",
                                    timeout=cap)
        except subprocess.TimeoutExpired:
            entry["status"] = "not timed: did not finish at %ds" % cap
            entry["rc"] = "timeout"
            return entry
        entry["runs_ms"].append(int(round((time.time() - started) * 1000)))
        if entry["rc"] is None:
            entry["rc"] = result.returncode
        elif result.returncode != entry["rc"]:
            entry["status"] = "not timed: exit %d then %d on two runs of the same tree" % (
                entry["rc"], result.returncode)
            entry["rc"] = "%d/%d" % (entry["rc"], result.returncode)
            return entry
        if result.returncode != 0:
            word = "exit %d" % result.returncode
            entry["status"] = "not timed: %s, %s" % (word, reason(result))
            return entry
    entry["min_ms"] = min(entry["runs_ms"])
    entry["max_ms"] = max(entry["runs_ms"])
    return entry


def method() -> dict:
    sha = subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True,
                         encoding="utf-8", errors="replace")
    return {
        "machine": platform.processor() or platform.machine(),
        "cpu": _cpu_model(),
        "python": platform.python_version(),
        "commit": sha.stdout.strip() if sha.returncode == 0 else "unknown",
        "filesystem": "warm: the guards were read from the clone at least once before this run",
        "cap_seconds": CAP,
        "runs_per_guard": RUNS,
        "excluded": EXCLUDED,
        "note": "each run is one process, timed around the run alone, on one tree; a guard that "
                "refused to look is recorded without a number because its duration says nothing "
                "about its cost",
    }


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.machine()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--budget", type=float, default=0,
                    help="stop starting new guards after this many seconds, keeping what is recorded")
    ap.add_argument("--only", help="time one guard, for a re-measure")
    ap.add_argument("--cap", type=int, default=CAP,
                    help="seconds one run may take; a guard that needs longer is recorded as not "
                         "timed with this cap in its row")
    ap.add_argument("--skip", action="append", default=[],
                    help="leave this guard for a run of its own, when it alone is slower than the "
                         "window a lane works in")
    args = ap.parse_args(argv)

    payload = {"method": method(), "guards": []}
    done = {}
    if os.path.exists(args.out):
        try:
            with open(args.out, encoding="utf-8") as handle:
                previous = json.load(handle)
            payload["method"] = previous.get("method") or payload["method"]
            for entry in previous.get("guards") or []:
                done[entry["guard"]] = entry
        except ValueError:
            done = {}

    wanted = [args.only] if args.only else [name for name in guards() if name not in args.skip]
    started = time.time()
    for name in wanted:
        if name in done and not args.only:
            continue
        if args.budget and time.time() - started > args.budget:
            print("budget reached: %d of %d guard(s) recorded" % (len(done), len(guards())))
            break
        entry = time_one(name, args.cap)
        done[name] = entry
        # Written after every guard: a run killed at the window loses one guard, not the sweep.
        payload["guards"] = [done[key] for key in sorted(done)]
        atomic_io.write_json(args.out, payload, indent=1)
        shown = entry.get("min_ms", entry["status"])
        print("%-28s %s" % (name, shown), flush=True)
    payload["guards"] = [done[name] for name in sorted(done)]
    atomic_io.write_json(args.out, payload, indent=1)
    remaining = [name for name in guards() if name not in done]
    print("wrote %s: %d guard(s) recorded, %d remaining" % (args.out, len(done), len(remaining)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
