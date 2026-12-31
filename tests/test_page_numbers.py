import os
import subprocess
import sys
import unittest


class PageNumberTests(unittest.TestCase):
    def test_the_page_numbers_match_the_committed_bench(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_page.py")],
                                cwd=root, capture_output=True, encoding="utf-8", errors="replace")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
