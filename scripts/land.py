#!/usr/bin/env python3
"""Commit only if every gate passes. The gates are inside this script, not in a shell line.

A gate you run by hand is a habit, and a habit loses to a pipe: `python3 scripts/check_page.py
| tail -2` reports tail's exit status, so a red gate reads as green and a red commit lands.
This runs the gates as subprocesses, reads their return codes in Python, and refuses to stage
or commit anything unless all of them are zero - whatever the caller's shell does afterwards.

    python3 scripts/land.py --message "what changed and why" [--push] [--dry-run]

What it runs: every scripts/check_*.py and bench/check_*.py (the same enumeration
scripts/check_all.py uses), the test suite through both runners' parity check, and the build
stamp. scripts/check_live.py is skipped unless --live is passed, because it compares the
deployed page against the checkout and a change has not been deployed yet.
"""
import argparse
import atexit
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402  the bypass register is written through it like every other file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHOR = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


# Gates that can only be true after the commit exists: they compare the working tree with
# the index, or the commit's author with the one this repository requires. They run after
# the commit instead, and a failure there is reported before anything is pushed.
POST_COMMIT = {"check_staged.py", "check_worktree_matches_index.py", "check_commit_identity.py",
               # The test count compares HEAD with HEAD~1, so it can only see this commit once it
               # exists. A fall in the count that nobody named is how thirteen tests disappeared in
               # another repository today.
               "check_test_count_moves.py"}

# A gate run has to fit in one shell call, and the whole gate no longer does: check_palette.py
# takes 25 seconds and check_worktree_matches_index.py 34, so land.py was killed mid-run twice
# on 30 December and once after it had committed but before it pushed. The shape here is the one
# dangle's runner uses, so a lane that knows one knows the other:
#
#   0   landed, and pushed when --push was given
#   1   refused: a gate failed, or the identity was wrong, or the commit failed
#   75  this batch ended inside the time budget; run the same command again to continue
#   76  another land holds the lock; nothing was measured
#   78  the record is stale (the tree or the message changed); nothing was measured, start again
#
# The record is keyed to the tree, not to a timestamp: a cache that survives a tree change would
# serve a pass that no longer describes what is on disk, which is worse than no cache at all.
EXIT_AGAIN = 75
EXIT_LOCKED = 76
EXIT_STALE = 78
EXIT_NO_AUTH = 77
EXIT_TEMP = 79
# A temp root with more than this many entries is not this landing's problem to solve, and the
# failure it causes does not look like a temp problem: mkdir stops with EMLINK, and every guard
# that writes a temp file fails with its own message.
#
# 400 was the first number and it was wrong in the other direction: a full test run leaves about
# 1,100 entries in a healthy /tmp, so the refusal fired on the good case and three tests that expect
# land.py to commit got exit 79 instead. Measured 2027-01-01: the failure it exists for happened at
# 63,820 entries, and a run of this suite leaves ~1,100. 5,000 is far above the second and far below
# the first.
MAX_TEMP_ENTRIES = 5000
PROGRESS = os.path.join(ROOT, ".git", "sakshi-land-progress.json")
LOCK = os.path.join(ROOT, ".git", "sakshi-land.lock")
LOCK_STALE_SECONDS = 1800


def tree_key():
    """A key for what the gates would be run against: HEAD, what changed, and the content of it.

    Hashing the whole working tree with a scratch index was the first version, and it was too
    slow to use: on this repository it took longer than the gates it was protecting. This keys on
    the changed paths and their contents instead, which is exact for the thing that matters - a
    record must stop being reusable the moment any file the gates read is different - and costs
    one status plus a hash of the files that changed.
    """
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                          encoding="utf-8", errors="replace", check=False).stdout.strip()
    status = subprocess.run(["git", "status", "--porcelain=v1", "-z"], cwd=ROOT,
                            capture_output=True, encoding="utf-8", errors="replace", check=False).stdout
    digest = hashlib.sha256()
    digest.update(head.encode())
    digest.update(status.encode())
    for entry in status.split("\0"):
        if not entry:
            continue
        path = entry[3:]
        if " -> " in path:  # a rename lists both names
            path = path.split(" -> ", 1)[1]
        full = os.path.join(ROOT, path)
        if os.path.isfile(full):
            with open(full, "rb") as fh:
                digest.update(hashlib.sha256(fh.read()).digest())
        else:
            digest.update(b"missing")
    return digest.hexdigest()


def message_key(message):
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def load_progress(tree, message):
    """The saved cursor, or None. A record for another tree or another message is not reused."""
    try:
        with open(PROGRESS, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    if record.get("tree") != tree or record.get("message") != message_key(message):
        return None
    done = record.get("done")
    if not isinstance(done, list):
        return None
    return record


def save_progress(tree, message, done, commit=None):
    record = {"tree": tree, "message": message_key(message), "done": done,
              "saved_at": int(time.time())}
    if commit:
        record["commit"] = commit
    # atomic-exempt: the resume cursor lives in .git/ and a truncated one is discarded by load_progress; it is never committed
    with open(PROGRESS, "w", encoding="utf-8") as fh:
        json.dump(record, fh)


def clear_progress():
    try:
        os.remove(PROGRESS)
    except OSError:
        pass


LOCK_NOTE = ""


def display_path(path: str) -> str:
    """The path relative to ROOT when it can be expressed that way, and absolute when it cannot.

    os.path.relpath raises ValueError when the two are on different mounts: a Windows runner keeps
    the checkout on D: and tempfile.gettempdir() on C:, so a message about a lock in temp crashed
    the run with "path is on mount 'C:', start on mount 'D:'". A message is not worth a crash.
    """
    try:
        return os.path.relpath(path, ROOT)
    except ValueError:
        return path


def pid_alive(pid: int) -> bool:
    """Whether a process id is running, asked in the shape each platform answers.

    os.kill(pid, 0) is not a portable liveness test: on POSIX a dead pid raises ProcessLookupError,
    and on Windows the same call for a pid that cannot be opened raises OSError with a different
    errno, so a dead pid reads as alive and a lock is never reclaimed - measured on a Windows runner,
    where the lock test failed with "AssertionError: False is not true" for pid 999999. On Windows the
    question is asked of the kernel: OpenProcess returns 0 with ERROR_INVALID_PARAMETER (87) for a pid
    that does not exist, and ERROR_ACCESS_DENIED (5) for one that exists and is not ours.
    """
    if pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        # A killed process its parent has not reaped is a zombie, and a signal to a zombie succeeds.
        try:
            with open("/proc/%d/stat" % pid, encoding="utf-8") as fh:
                state = fh.read().rsplit(")", 1)[1].split()[0]
            if state == "Z":
                return False
        except (OSError, IndexError):
            pass
        return True
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
    except (AttributeError, ImportError):
        # os.name says "nt" but there is no Windows API here - a test simulating the platform, or a
        # platform that is neither. Cannot decide, so the lock stays held and age takes it over.
        return True
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return kernel32.GetLastError() == 5
    try:
        code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return True
        return code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def take_lock():
    """One land at a time. A lock left by a killed run is not a reason to stop forever.

    Sets LOCK_NOTE to what was actually found when the lock is refused. "Another land is running"
    is a claim about the world, and it is false when the lock holds an unreadable value: measured
    2026-12-31, an empty lock and a lock holding "not-a-pid" were both refused with that sentence,
    which sends a person looking for a process that does not exist.
    """
    try:
        fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return True
    except FileExistsError:
        holder = None
        try:
            with open(LOCK, encoding="utf-8") as fh:
                holder = int((fh.read() or "0").strip())
        except (OSError, ValueError):
            holder = None
        # A lock is held until it is proved abandoned. On a platform where the pid cannot be
        # probed, a fresh lock is treated as held and only age can take it over.
        alive = pid_alive(holder) if holder else True
        try:
            age = time.time() - os.path.getmtime(LOCK)
        except OSError:
            return False
        global LOCK_NOTE
        if not alive or age > LOCK_STALE_SECONDS:
            try:
                os.remove(LOCK)
            except OSError:
                LOCK_NOTE = ("the lock at %s could not be removed, so nothing was measured"
                             % display_path(LOCK))
                return False
            print("reclaimed the lock: %s held %s, and %s"
                  % (display_path(LOCK),
                     ("process %d" % holder) if holder else "no readable process id",
                     "that process is gone" if not alive else "it is older than %d seconds"
                     % LOCK_STALE_SECONDS))
            return take_lock()
        if holder:
            LOCK_NOTE = ("process %d holds it (%d seconds old). If that is not a land you started, "
                         "remove %s" % (holder, int(age), display_path(LOCK)))
        else:
            LOCK_NOTE = ("it holds %r, which is not a process id, and it is %d seconds old. If no "
                         "land is running, remove %s"
                         % ((open(LOCK, encoding="utf-8").read().strip() if os.path.exists(LOCK) else ""),
                            int(age), display_path(LOCK)))
        return False


def drop_lock():
    try:
        os.remove(LOCK)
    except OSError:
        pass


def temp_root_entries(root: str) -> list:
    try:
        return sorted(os.listdir(root))
    except OSError:
        return []


def check_temp_root():
    """Refuse to land when the machine's temp root is already clogged.

    Measured 2027-01-01: 63,820 directories under /tmp, left by gates that called
    tempfile.mkdtemp() and never removed what they made. The symptom was not a disk-space
    message. mkdir failed with OSError 31 "Too many links", and it surfaced as six unrelated
    guards failing - check_guards_fail, check_industrial_corpus, check_input_dependence,
    check_rendered_sizes, check_self_test, check_test_parity - which reads as six code faults
    and sends the next person into correct code. This check names the cause instead.
    """
    root = tempfile.gettempdir()
    entries = temp_root_entries(root)
    if len(entries) <= MAX_TEMP_ENTRIES:
        return True, ""
    return False, ("%d entries in %s, where mkdir starts failing with EMLINK and every guard that "
                   "writes a temp file fails for a reason that is not in the code. Clear it, then "
                   "land again." % (len(entries), root))


def run_scoped_temp():
    """One temp root for this landing, removed when the process ends.

    tempfile.mkdtemp() has no owner. A gate that makes one and exits leaves it behind, the
    suite runs hundreds of times per landing, and the machine ends up in the state above. The
    gates do not change; the root they inherit does. atexit covers every return path in main,
    and a run killed outright leaves one directory rather than thousands.
    """
    path = tempfile.mkdtemp(prefix="sakshi-land-")
    for key in ("TMPDIR", "TEMP", "TMP"):
        os.environ[key] = path
    atexit.register(shutil.rmtree, path, True)
    return path


def gate_files(live, post=False):
    found = []
    for folder in ("scripts", "bench"):
        found += glob.glob(os.path.join(ROOT, folder, "check_*.py"))
    skip = {"check_all.py"} | (set() if live else {"check_live.py"})
    return sorted(f for f in found
                  if os.path.basename(f) not in skip
                  and (os.path.basename(f) in POST_COMMIT) == post)


# Gates whose cost grows with the number of cases they prove. Each shard is recorded as its own
# gate against the same tree, so a landing still asserts everything it asserted before: the parts
# add up because land refuses to commit until every shard of the same tree is in the record. A
# missing shard is a gate that has not run, and the commit does not happen.
# Cases a shard should carry. The shard count is derived from the case count rather than fixed,
# because a fixed count was sized for the set it was built around and stops fitting as the set grows
# - the failure is silent, and it shows up as a landing that keeps timing out. Ten per shard keeps
# the harness's ~107 s (33 cases, 2026-12-31) at about 30 s a shard.
CASES_PER_SHARD = 10
MAX_SHARDS = 8


def bypass_problems(bypasses, why, checked, gates):
    """A skipped gate has to be declared with a reason and a replacement, at the moment it is skipped.

    docs/GUARDS.md says a bypass is acceptable only when the fix is committed on its own, every gate
    it belongs to is run by hand against the new HEAD, and the landing message says which gate could
    not pass and what was checked instead. A landing message is outside this repository, and
    --no-verify leaves no trace, so the two things that CAN be enforced are enforced here: the gate
    is named, and the reason and the replacement are given before anything is staged. The register
    entry that follows the commit is what makes it visible afterwards.

    Returns a list of problems; empty means the declaration is complete enough to skip a gate.
    """
    if not bypasses:
        if why or checked:
            return ["--why/--checked were given with no --bypass, so they excuse nothing"]
        return []
    problems = []
    names = {name for name, _command in gates}
    for wanted in bypasses:
        match = [n for n in names if n == wanted or os.path.basename(n) == wanted
                 or os.path.basename(n).split("#")[0] == wanted]
        if not match:
            problems.append("%s is not a gate this run would have executed, so skipping it skips "
                            "nothing" % wanted)
        elif why and wanted.split("/")[-1].replace(".py", "") not in why:
            problems.append("--why does not name %s, and a reason that names nothing is how a "
                            "bypass becomes invisible" % wanted)
    if not why.strip():
        problems.append("a bypass needs --why: the gate could not pass, and the reason is the part "
                        "a reader needs")
    if not checked.strip():
        problems.append("a bypass needs --checked: what was run by hand instead, because a skipped "
                        "gate with no replacement is a gap with a name")
    return problems


def write_bypass_record(commit, args):
    """Record the skip in bench/bypasses.json and commit it, so the bypass is in the repository.

    A declaration that lives only in the landing message is a declaration the next person cannot
    read. The entry names the commit the gate could not run against, the gates skipped, the reason
    and the replacement, and scripts/check_bypasses.py refuses an entry that is missing any of them
    or that names a commit this history does not contain.
    """
    path = os.path.join(ROOT, "bench", "bypasses.json")
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        document = {}
    document.setdefault("bypasses", []).append({
        "commit": commit,
        "gates": [os.path.basename(g).split("#")[0] for g in args.bypass],
        "why": args.why,
        "checked": args.checked,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    atomic_io.write_text(path, json.dumps(document, indent=1) + "\n")
    git("add", os.path.relpath(path, ROOT))
    result = git("-c", "core.hooksPath=.git/hooks", "commit", "-m",
                 "bypass record for %s: %s" % (commit[:7], ", ".join(document["bypasses"][-1]["gates"])),
                 identity=True, check=False)
    if result.returncode != 0:
        print("FAILED: the bypass record did not commit: %s"
              % (result.stderr or result.stdout).strip()[:200])
        return False
    print("recorded the bypass in bench/bypasses.json (commit %s)" % commit[:7])
    return True


def shard_count(path):
    """How many shards this guard's cases should be split into, asked of the guard itself."""
    result = subprocess.run([sys.executable, path, "--count"], cwd=ROOT, capture_output=True,
                            encoding="utf-8", errors="replace")
    try:
        cases = int((result.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return 1
    return max(1, min(MAX_SHARDS, -(-cases // CASES_PER_SHARD)))


def gates_for(path):
    """(name, command) for one guard, sharded when it advertises --shard."""
    name = os.path.relpath(path, ROOT)
    shards = shard_count(path) if "--shard" in open(path, encoding="utf-8").read() else 1
    if shards == 1:
        return [(name, [path])]
    return [("%s#%d/%d" % (name, index, shards), [path, "--shard", "%d/%d" % (index, shards)])
            for index in range(1, shards + 1)]


def run(path, extra=()):
    result = subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                            capture_output=True, encoding="utf-8", errors="replace")
    return result.returncode, (result.stdout or "") + (result.stderr or "")


# The identity is set in the environment here rather than typed on a command line, so there is
# no place left to get it wrong. Hooks are the weaker half: this environment injects
# core.hooksPath=/dev/null through GIT_CONFIG_PARAMETERS, so a hook runs only when the commit
# command re-enables it with a later -c. Enforcement that depends on remembering a flag is not
# enforcement, which is why the checks below live in the command that commits - and why that
# command passes -c core.hooksPath=.git/hooks, so an installed hook does run here.
IDENTITY_ENV = {
    "GIT_AUTHOR_NAME": AUTHOR, "GIT_AUTHOR_EMAIL": EMAIL,
    "GIT_COMMITTER_NAME": AUTHOR, "GIT_COMMITTER_EMAIL": EMAIL,
}


def required_identity():
    """What the identity guard requires, read from the guard itself.

    Comparing this script's own constants with the identity this script sets would be a check
    that can never fail, which is worse than no check.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "identity_guard", os.path.join(ROOT, "scripts", "check_commit_identity.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.NAME, module.EMAIL, tuple(module.ALSO_HIS_NAMES)


def git(*args, check=True, identity=False):
    env = dict(os.environ, **IDENTITY_ENV) if identity else None
    return subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace",
                          check=check, env=env)


def identity_would_be():
    """What git would write into the commit with this script's environment in place."""
    result = git("var", "GIT_AUTHOR_IDENT", identity=True, check=False)
    return (result.stdout or result.stderr).strip()


def push_env():
    """The environment a push runs with, so a preflight tests what the push will use."""
    return dict(os.environ, GIT_ASKPASS="/tmp/ask.sh", GIT_TERMINAL_PROMPT="0")


def write_access():
    """Can this environment write to origin? A dry-run push, because a read proves nothing.

    `git ls-remote` passes with no credential at all against a public repository, so it cannot
    stand in for this: it answers the wrong question. A dry-run push is the smallest thing that has
    to authenticate for write, and it fails in the same way the real push would. Checking it before
    the gates is the point - a run that measures for two minutes and only then discovers it cannot
    push has spent the time to produce a commit it cannot deliver.
    """
    result = subprocess.run(["git", "push", "--dry-run", "origin", "main"], cwd=ROOT,
                            env=push_env(), capture_output=True, encoding="utf-8", errors="replace")
    return result.returncode == 0, (result.stderr or result.stdout).strip()


def unpushed() -> str:
    """How many commits this branch has that origin/main does not, or "" when unknown."""
    result = git("rev-list", "--count", "origin/main..HEAD", check=False)
    if result.returncode != 0:
        return ""
    return (result.stdout or "").strip()


def commit_outcome(before_head: str, after_head: str, failed: bool) -> tuple:
    """What the repository says about a commit command that may have lied.

    Another repository reported an object error and refused, while the commit had in fact been
    created. A refusal that is not true is worse than a pass: the next run treats the work as not
    done and does it twice. So the verdict comes from reading HEAD back, not from the exit code.

    ("ok", "") when the command succeeded, ("exists", sentence) when it reported failure but HEAD
    moved anyway, ("none", sentence) when it reported failure and HEAD did not move.
    """
    if not failed:
        return "ok", ""
    if after_head and after_head != before_head:
        return "exists", ("the commit command reported failure, but HEAD moved to %s, so the commit "
                          "exists. Reading it back rather than refusing:" % after_head[:7])
    return "none", ("HEAD is unchanged at %s, so no commit was created"
                    % (before_head[:7] or "none"))


def main():
    ap = argparse.ArgumentParser(description="land a change only if the gates pass")
    ap.add_argument("--message", required=True, help="commit message")
    ap.add_argument("--push", action="store_true", help="push to origin main after committing")
    ap.add_argument("--dry-run", action="store_true", help="run the gates, stage nothing")
    ap.add_argument("--live", action="store_true", help="also run scripts/check_live.py")
    ap.add_argument("--bypass", action="append", default=[],
                    help="a gate this landing cannot run, named here with --why and --checked; the "
                         "skip is written to bench/bypasses.json after the commit")
    ap.add_argument("--why", default="", help="why the bypassed gate cannot pass before this commit")
    ap.add_argument("--checked", default="", help="what was run by hand instead")
    ap.add_argument("--budget", type=int, default=70,
                    help="seconds of gates per call before saving progress and exiting %d"
                         % EXIT_AGAIN)
    args = ap.parse_args()

    head_sha = git("rev-parse", "HEAD", check=False).stdout.strip()
    try:
        with open(PROGRESS, encoding="utf-8") as fh:
            saved = json.load(fh)
    except (OSError, ValueError):
        saved = {}
    if (args.push and saved.get("commit") and saved.get("commit") == head_sha
            and not git("status", "--porcelain").stdout.strip()):
        # The gates passed and the commit was made, then the run was killed before the push.
        # The commit is paid for: push it rather than measure the same tree again.
        print("resuming the push for %s: its gates passed in an earlier run" % head_sha[:7])
        env = dict(os.environ, GIT_ASKPASS="/tmp/ask.sh")
        pushed = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, env=env,
                                capture_output=True, encoding="utf-8", errors="replace")
        if pushed.returncode != 0:
            print("push failed: " + (pushed.stderr or pushed.stdout))
            return 1
        clear_progress()
        print("pushed to origin main")
        return 0

    dirty = git("status", "--porcelain").stdout.strip()
    if not dirty:
        ahead = unpushed()
        if ahead and ahead != "0":
            # A run committed and its gates passed, and the record that said so is gone: it
            # was cleared at the end of a run that landed without --push, or the run was
            # killed between the commit and the record. The commit is still the one that
            # passed its gates, and a clean tree is not a reason to leave it on this machine.
            if not args.push:
                print("%s commit(s) are committed here and not pushed; run this command with "
                      "--push to push them" % ahead)
                return 1
            print("pushing %s commit(s) that are committed and unpushed" % ahead)
            env = dict(os.environ, GIT_ASKPASS="/tmp/ask.sh")
            pushed = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, env=env,
                                    capture_output=True, encoding="utf-8", errors="replace")
            if pushed.returncode != 0:
                print("push failed: " + (pushed.stderr or pushed.stdout))
                return 1
            clear_progress()
            print("pushed to origin main")
            return 0
        print("nothing to land: the tree is clean")
        return 1

    if not take_lock():
        print("locked: %s exists and %s. Nothing measured." % (display_path(LOCK), LOCK_NOTE))
        return EXIT_LOCKED
    if args.push and not args.dry_run:
        ok, why = write_access()
        if not ok:
            print("REFUSED: this environment cannot push to origin, so a commit here would sit "
                  "unpushed. Nothing measured, nothing staged.")
            print("    git said: %s" % (why.splitlines()[-1] if why else "no output"))
            drop_lock()
            return EXIT_NO_AUTH
    ok, why = check_temp_root()
    if not ok:
        print("REFUSED: " + why)
        drop_lock()
        return EXIT_TEMP
    run_scoped_temp()
    tree = tree_key()
    record = load_progress(tree, args.message)
    if record is None and os.path.exists(PROGRESS):
        clear_progress()
        print("the saved record is for another tree or another message: nothing was measured, "
              "starting from the first gate")
        drop_lock()
        return EXIT_STALE
    done = list(record["done"]) if record else []
    failures = []
    gates = [("tests", [os.path.join(ROOT, "scripts", "check_test_parity.py")])]
    for path in gate_files(args.live):
        gates += gates_for(path)
    problems = bypass_problems(args.bypass, args.why, args.checked, gates)
    if problems:
        drop_lock()
        print("REFUSED: a bypass has to be declared with its reason and its replacement")
        for problem in problems:
            print("  " + problem)
        return 1
    if args.bypass:
        kept = []
        for name, command in gates:
            base = os.path.basename(name).split("#")[0]
            if any(base == wanted or base == os.path.basename(wanted) for wanted in args.bypass):
                print("BYPASS %s: %s" % (name, args.why))
                print("       checked instead: %s" % args.checked)
                continue
            kept.append((name, command))
        gates = kept
    if done:
        print("resuming: %d of %d gate(s) already passed against tree %s"
              % (len(done), len(gates), tree[:12]))
    started = time.time()
    skipped = []
    for name, command in gates:
        if name in done:
            continue
        if time.time() - started > args.budget:
            save_progress(tree, args.message, done)
            print("")
            print("%d of %d gate(s) passed; the batch ended inside the %d-second budget."
                  % (len(done), len(gates), args.budget))
            print("Run the same command again to continue from here (exit %d)." % EXIT_AGAIN)
            drop_lock()
            return EXIT_AGAIN
        code, output = run(command[0], command[1:])
        if code != 0 and "the following arguments are required" in output:
            # a gate that needs a run directory or a fixture cannot be called blind;
            # say so rather than counting it as a pass (check_all does the same)
            skipped.append(name)
            print("skip %s  needs arguments of its own" % name)
            continue
        if code != 0:
            failures.append((name, output))
            print("FAIL %s (exit %d)" % (name, code))
            for line in output.strip().splitlines()[-6:]:
                print("    " + line)
        else:
            done.append(name)
            save_progress(tree, args.message, done)
    if failures:
        clear_progress()
        drop_lock()
        print("")
        print("REFUSED: %d gate(s) failed. Nothing staged, nothing committed." % len(failures))
        return 1

    print("all %d gates passed%s" % (len(gates) - len(skipped),
                                     "" if not skipped else " (%d skipped: %s)"
                                     % (len(skipped), ", ".join(skipped))))
    if args.dry_run:
        clear_progress()
        drop_lock()
        print("dry run: nothing staged")
        return 0

    git("add", "-A")
    # Before anything is committed: the identity this commit would carry, checked against the
    # rule the identity guard enforces. A caller's GIT_AUTHOR_* wins over .git/config, which is
    # exactly the mistake this catches; this script's own values win over the caller's.
    name_required, email_required, also_his = required_identity()
    allowed_names = (name_required,) + also_his
    who = identity_would_be()
    if not any(n in who for n in allowed_names) or email_required not in who:
        print("REFUSED: this commit would be authored as %r" % who)
        print("         the identity guard requires one of %s with <%s>"
              % (", ".join(repr(n) for n in allowed_names), email_required))
        git("reset", "-q", check=False)
        clear_progress()
        drop_lock()
        return 1
    if AUTHOR not in allowed_names or EMAIL != email_required:
        print("REFUSED: this script is about to commit as %r, which the identity guard does "
              "not accept" % ("%s <%s>" % (AUTHOR, EMAIL)))
        git("reset", "-q", check=False)
        clear_progress()
        drop_lock()
        return 1
    # -c core.hooksPath=.git/hooks re-enables the installed hook for this one command: the
    # environment's /dev/null wins over .git/config, and a later -c wins over both.
    before_head = git("rev-parse", "HEAD", check=False).stdout.strip()
    commit = git("-c", "core.hooksPath=.git/hooks", "commit", "-m", args.message,
                 identity=True, check=False)
    verdict, sentence = commit_outcome(before_head,
                                       git("rev-parse", "HEAD", check=False).stdout.strip(),
                                       commit.returncode != 0)
    if verdict == "exists":
        # A refusal that is not true is worse than a pass: the next run treats the work as not
        # done, does it twice, and the run after that disagrees with both.
        print(sentence)
        print("  " + git("log", "-1", "--format=%h %an <%ae> %s").stdout.strip())
    elif verdict == "none":
        print("commit failed: " + (commit.stderr or commit.stdout))
        print(sentence)
        drop_lock()
        return 1
    head = git("log", "-1", "--format=%h %an <%ae>").stdout.strip()
    print("committed " + head)
    save_progress(tree, args.message, done, commit=git("rev-parse", "HEAD").stdout.strip())
    # read the commit back rather than trusting the flags that made it
    written = git("log", "-1", "--format=%an <%ae>|%cn <%ce>").stdout.strip()
    author, _, committer = written.partition("|")
    if author != "%s <%s>" % (AUTHOR, EMAIL) or committer != "%s <%s>" % (AUTHOR, EMAIL):
        print("STOPPED: the commit was written as author %r committer %r" % (author, committer))
        print("         committed locally, not pushed; amend it by hand")
        drop_lock()
        return 1

    if args.bypass:
        if not write_bypass_record(git("rev-parse", "HEAD").stdout.strip(), args):
            # The change is committed and its gates passed, and the bypass is not written down.
            # A warning here would be the silent kind of bypass this whole mechanism exists for,
            # so the landing reports failure and says what is missing.
            print("STOPPED: committed and gated, but the bypass was not recorded. A bypass nobody "
                  "can read is the silent kind; write it into bench/bypasses.json by hand and commit "
                  "that before pushing.")
            drop_lock()
            return 1
    post_failures = []
    for path in gate_files(args.live, post=True):
        code, output = run(path)
        if code != 0:
            post_failures.append(os.path.basename(path))
            print("FAIL (post-commit) %s" % os.path.basename(path))
            for line in output.strip().splitlines()[-4:]:
                print("    " + line)
    if post_failures:
        print("")
        print("COMMITTED BUT NOT PUSHED: %d post-commit gate(s) failed: %s"
              % (len(post_failures), ", ".join(post_failures)))
        drop_lock()
        return 1
    if args.push:
        env = dict(os.environ, GIT_ASKPASS="/tmp/ask.sh")
        pushed = subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, env=env,
                                capture_output=True, encoding="utf-8", errors="replace")
        if pushed.returncode != 0:
            print("push failed: " + (pushed.stderr or pushed.stdout))
            print("the commit is made and the gates passed; run this command again to push it "
                  "without repeating them")
            drop_lock()
            return 1
        print("pushed to origin main")
        clear_progress()
    else:
        # Keep the record: the commit is paid for, and a later --push must find it rather
        # than answer "nothing to land" over a clean tree with the commit still here.
        print("committed, not pushed: run this command with --push to push it")
    drop_lock()
    return 0


if __name__ == "__main__":
    sys.exit(main())
