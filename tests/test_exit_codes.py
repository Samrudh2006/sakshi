"""The four exit codes, and the aggregate that must not flatten them.

0 verified, 1 wrong and named, 2 argparse only, 3 cannot decide. The aggregate rule is the part
that has to hold here: 1 when something failed, 3 when nothing failed but something could not be
decided, 0 only when every check decided and agreed. A caller can retry on 3; it cannot if the
aggregate flattens 3 into 1, and a gate that is red for a known reason on every push teaches
people to ignore red.

There is no retrying wrapper in this repository, so there is no wrapper behaviour to test: land.py
and check_all.py call a guard once and read its code. What is tested is the code they read.
"""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_all  # noqa: E402


class TheAggregate(unittest.TestCase):
    def test_a_fault_outranks_an_unknown(self):
        self.assertEqual(check_all.aggregate_exit(1, 2), 1)

    def test_undecided_alone_is_three(self):
        self.assertEqual(check_all.aggregate_exit(0, 2), 3)

    def test_all_agreed_is_zero(self):
        self.assertEqual(check_all.aggregate_exit(0, 0), 0)


class TwoBelongsToArgparse(unittest.TestCase):
    def test_no_script_invents_exit_two(self):
        offenders = []
        for name in sorted(os.listdir(os.path.join(ROOT, "scripts"))):
            if not name.endswith(".py"):
                continue
            text = open(os.path.join(ROOT, "scripts", name), encoding="utf-8").read()
            for pattern in (r"return 2\b", r"sys\.exit\(2\)", r"SystemExit\(2\)"):
                if re.search(pattern, text):
                    offenders.append("%s: %s" % (name, pattern))
        self.assertEqual(offenders, [], "2 belongs to argparse; cannot-decide is 3")


class SkipShapedBranchesDecide(unittest.TestCase):
    """Every branch that prints a skip answers 3, and check_silent_skips proves the register."""

    def test_the_guard_passes_on_this_tree(self):
        import subprocess
        result = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_silent_skips.py")],
                                capture_output=True, encoding="utf-8", errors="replace")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 still return 0", result.stdout)


if __name__ == "__main__":
    unittest.main()


class ARefusalReadsTheStateBack(unittest.TestCase):
    """A refusal that is not true is worse than a pass: the next run does the work twice."""

    def test_a_failed_commit_that_moved_head_exists(self):
        import land
        verdict, sentence = land.commit_outcome("aaa111", "bbb222", True)
        self.assertEqual(verdict, "exists")
        self.assertIn("bbb222", sentence)
        self.assertIn("exists", sentence)

    def test_a_failed_commit_that_did_not_move_head_created_nothing(self):
        import land
        verdict, sentence = land.commit_outcome("aaa111", "aaa111", True)
        self.assertEqual(verdict, "none")
        self.assertIn("aaa111", sentence)
        self.assertIn("no commit was created", sentence)

    def test_a_successful_commit_says_nothing(self):
        import land
        self.assertEqual(land.commit_outcome("aaa111", "bbb222", False), ("ok", ""))
