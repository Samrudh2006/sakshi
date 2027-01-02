"""Adopting a fresh measurement must be safe to get wrong.

bench/adopt_results.py is the only path that changes the committed measurement, and it runs
from a nightly job whose artifact is produced by a machine nobody watches. The two cases that
matter are the cheap ones: adopting the file you already have must be a no-op, and a fresh
run that covers a different set of captures must be refused before anything is written.
"""
import json
import pathlib
import subprocess
import sys
import unittest
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMITTED = ROOT / "bench" / "results.json"
SCRIPT = ROOT / "bench" / "adopt_results.py"


class AdoptResultsTests(unittest.TestCase):
    def run_adopt(self, fresh):
        return subprocess.run([sys.executable, str(SCRIPT), "--fresh", str(fresh)],
                              capture_output=True, encoding="utf-8", errors="replace", cwd=str(ROOT))

    def test_adopting_the_committed_file_changes_nothing(self):
        before = COMMITTED.read_bytes()
        result = self.run_adopt(COMMITTED)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(COMMITTED.read_bytes(), before)

    def test_a_run_covering_other_captures_is_refused(self):
        fresh = json.loads(COMMITTED.read_text(encoding="utf-8"))
        fresh["captures"] = fresh["captures"][:-1]
        path = pathlib.Path(mkcase()) / "results.json"
        path.write_text(json.dumps(fresh), encoding="utf-8")
        before = COMMITTED.read_bytes()
        result = self.run_adopt(path)
        self.assertEqual(result.returncode, 1, "a short run must not be adopted")
        self.assertIn("refusing to adopt", result.stdout)
        self.assertEqual(COMMITTED.read_bytes(), before, "the committed file must be untouched")


if __name__ == "__main__":
    unittest.main()
