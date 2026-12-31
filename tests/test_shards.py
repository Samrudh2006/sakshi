"""The --shard contract: a slice of the gate, never a weaker gate.

A capped CI job wants to run a quarter of the guards. The danger is that "a quarter of
the gate" quietly becomes "a gate that covers a quarter", so each clause of the contract
is asserted here rather than described in a comment:

  * the shards cover every guard exactly once, contiguous and balanced;
  * a bad index is refused before any guard runs, and says what a good one looks like;
  * the test suite runs in the last shard only, and every other shard says so;
  * the guard floor is read over the whole repository, not over the slice.

The runner is driven with a stubbed subprocess and a synthetic guard list, so this test
does not run the guards (which would run this test) and takes no measurable time.
"""
import contextlib
import io
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


class FakeRun:
    """Stands in for subprocess.run: every guard passes, the suite reports 5 tests."""

    def __init__(self, code=0, stderr="Ran 5 tests in 0.001s\n"):
        self.code = code
        self.stderr = stderr
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, stdout="ok\n", stderr=self.stderr)


class ShardCoverageTests(unittest.TestCase):
    def test_the_shards_cover_every_guard_exactly_once(self):
        for total in (0, 1, 2, 7, 20, 35, 51, 100):
            for count in (1, 2, 3, 4, 7, 12):
                items = list(range(total))
                pieces = check_all.shards(items, count)
                self.assertEqual(len(pieces), count, (total, count))
                covered = [item for piece in pieces for item in piece]
                self.assertEqual(covered, items,
                                 "shards of %d into %d do not cover every guard once in order"
                                 % (total, count))

    def test_the_shards_are_balanced_and_contiguous(self):
        items = list(range(35))
        pieces = check_all.shards(items, 4)
        sizes = [len(piece) for piece in pieces]
        self.assertLessEqual(max(sizes) - min(sizes), 1, sizes)
        for piece in pieces:
            self.assertEqual(piece, list(range(piece[0], piece[0] + len(piece))))


class ShardRefusalTests(unittest.TestCase):
    def test_a_bad_index_is_refused_and_names_the_range(self):
        for text, expected in (("5/4", "index must be 1..4"), ("0/4", "index must be 1..4"),
                               ("1", "write it as K/N"), ("abc", "write it as K/N"),
                               ("3/0", "index must be 1..")):
            with self.assertRaises(SystemExit) as caught:
                check_all.parse_shard(text)
            self.assertIn("is not a shard of a run", str(caught.exception))
            self.assertIn(expected, str(caught.exception))

    def test_a_bad_index_exits_one_before_any_guard_runs(self):
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_all.py"),
                                 "--shard", "5/4"], cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
        self.assertEqual(result.returncode, 1)
        self.assertIn("check_all: --shard 5/4 is not a shard of a run: index must be 1..4",
                      result.stdout + result.stderr)
        self.assertNotIn("ok   ", result.stdout)


class ShardRunTests(unittest.TestCase):
    def run_shard(self, index, count, guards):
        fake = FakeRun()
        real_run, real_guards = check_all.subprocess.run, check_all.guards
        check_all.subprocess.run = fake
        check_all.guards = lambda: guards
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = check_all.run_all(verbose=True, shard=(index, count))
        finally:
            check_all.subprocess.run, check_all.guards = real_run, real_guards
        return code, out.getvalue(), fake

    def test_a_non_final_shard_says_the_suite_runs_in_the_last_one(self):
        guards = [("scripts/check_%02d.py" % n, []) for n in range(20)]
        code, out, fake = self.run_shard(1, 4, guards)
        self.assertEqual(code, 0, out)
        self.assertIn("the test suite runs in shard 4 of 4 only, not in this one", out)
        self.assertNotIn("ok   the test suite", out)
        self.assertNotIn([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                         fake.calls)

    def test_the_last_shard_runs_the_suite(self):
        guards = [("scripts/check_%02d.py" % n, []) for n in range(20)]
        code, out, fake = self.run_shard(4, 4, guards)
        self.assertEqual(code, 0, out)
        self.assertIn("ok   the test suite  5 tests", out)
        self.assertIn([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                      fake.calls)

    def test_the_floor_is_read_over_the_whole_repository(self):
        # Twenty guards enumerated, five in this shard: a floor counted over the slice
        # would fail at 5 against 14. The floor is a fact about the repository.
        guards = [("scripts/check_%02d.py" % n, []) for n in range(20)]
        code, out, _fake = self.run_shard(1, 4, guards)
        self.assertEqual(code, 0, out)
        self.assertIn("shard 1 of 4: guards 1-5 of 20 enumerated (floor %d)"
                      % check_all.GUARD_FLOOR, out)
        self.assertIn("shard 1 of 4 passes (5 of 20 guard(s) in this shard, floor %d over the "
                      "repository)" % check_all.GUARD_FLOOR, out)

    def test_a_repository_under_the_floor_fails_every_shard(self):
        guards = [("scripts/check_%02d.py" % n, []) for n in range(3)]
        code, _out, _fake = self.run_shard(2, 2, guards)
        self.assertEqual(code, 1, "a repository with 3 guards must fail the floor in any shard")


if __name__ == "__main__":
    unittest.main()
