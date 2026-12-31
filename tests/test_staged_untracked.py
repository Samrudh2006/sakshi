"""A new file that HEAD does not have must be seen by the staging check.

The defect this covers, measured 2026-12-31: `--intends-all` built its list from
`git diff HEAD --name-only`, which cannot name a file HEAD does not have. With one staged
edit beside an untracked new module the check printed "1 file(s) intended, each staged" and
exited 0, while `git status --porcelain` reported `?? new_module.py`. A check that derives
the file set from a diff against HEAD shares the writer's assumption, and a new file breaks
it silently.

Each case builds a throwaway repository and runs the real script against it with --root.
"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_staged.py")


def run(cwd, *args):
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, encoding="utf-8", errors="replace")


class UntrackedIsVisible(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run(self.repo, "init", "-q", ".")
        run(self.repo, "config", "user.name", "Venkata Satya Samrudh Dwivedula")
        run(self.repo, "config", "user.email", "samrudhdwivedula12@gmail.com")
        self.write("a.txt", "one\n")
        run(self.repo, "add", "-A")
        run(self.repo, "commit", "-qm", "init")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = os.path.join(self.repo, name)
        os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) else None
        with open(path, "w") as handle:
            handle.write(text)

    def check(self):
        return subprocess.run([sys.executable, SCRIPT, "--root", self.repo, "--intends-all"],
                              capture_output=True, encoding="utf-8", errors="replace")

    def test_an_untracked_new_file_beside_a_staged_edit_fails(self):
        self.write("a.txt", "two\n")
        run(self.repo, "add", "a.txt")
        self.write("new_module.py", "print('hi')\n")
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("new_module.py", result.stderr)
        self.assertIn("is new and not staged", result.stderr)

    def test_an_untracked_new_file_alone_is_named_not_called_a_clean_tree(self):
        self.write("new_module.py", "print('hi')\n")
        result = self.check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("new_module.py", result.stderr)
        # The old sentence claimed the tree matched HEAD while the file sat there untracked.
        self.assertNotIn("the tree matches HEAD and holds no untracked", result.stderr)

    def test_staging_the_new_file_passes(self):
        self.write("a.txt", "two\n")
        self.write("new_module.py", "print('hi')\n")
        run(self.repo, "add", "-A")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("2 file(s) intended", result.stdout)

    def test_a_clean_tree_passes_and_says_so(self):
        # The settled rule: on a clean tree there is nothing to check, which is not a fault. A
        # guard that is red on a clean tree is one people learn to ignore.
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("nothing staged, nothing to check", result.stdout)

    def test_an_ignored_file_is_not_named(self):
        self.write(".gitignore", "scratch/\n")
        run(self.repo, "add", ".gitignore")
        self.write("scratch/junk.txt", "junk\n")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("junk.txt", result.stderr)


if __name__ == "__main__":
    unittest.main()
