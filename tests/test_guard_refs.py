"""A guard that reads this repository must read the commit being checked, not the base branch.

check_readme_row_numbers.py read the repository's own README at origin/main. On a push that is
the commit before the one under test, so a commit that fixes a stale row could never pass the
guard that checks it - the fix and the check would always be one commit apart. Sibling
repositories are different: they are read at the pin this repository recorded, because what is
true of a sibling is true of that commit, not of whatever it has pushed since.
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_readme_row_numbers.py")


class OwnRepositoryRefTest(unittest.TestCase):
    def test_the_default_ref_is_the_commit_being_checked(self):
        result = subprocess.run([sys.executable, SCRIPT, "--help"], cwd=ROOT,
                                capture_output=True, encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("default HEAD", result.stdout,
                      "the guard must read the commit being checked, not origin/main")

    def test_it_runs_against_this_repository_with_no_problem(self):
        result = subprocess.run([sys.executable, SCRIPT, "--repo", "."], cwd=ROOT,
                                capture_output=True, encoding="utf-8", errors="replace", timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 problem(s)", result.stdout)


if __name__ == "__main__":
    unittest.main()
