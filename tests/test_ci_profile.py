"""The ci profile: what a build runs, what it cannot, and what happens to a stale waiver.

The hole this closes: check_all.py enumerated 39 guards while .github/workflows/ci.yml
invoked 15 of them by name, so a green build covered about a third of the suite and the
other 24 ran only where a person typed the runner. The profile makes the gap visible -
every guard runs unless it is named in scripts/check_all.json with a reason and a route -
and these tests hold the three ways that can go wrong: a waiver for a guard that does not
exist, a waiver with nothing behind it, and a profile that quietly drops a guard nobody
waived.
"""
import json
import os
import re
import subprocess
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check_all.py")
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")


def _plan(config_path=None):
    cmd = [sys.executable, SCRIPT, "--profile", "ci", "--list"]
    if config_path:
        cmd += ["--config", config_path]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=120)


def _config_with(exclusions):
    with open(CONFIG, encoding="utf-8") as fh:
        data = json.load(fh)
    data["ci_exclusions"] = exclusions
    path = os.path.join(mkcase(), "check_all.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path


class CiProfileTest(unittest.TestCase):
    def test_a_waiver_for_a_guard_that_does_not_exist_fails(self):
        path = _config_with({"scripts/check_nothing_here.py": {
            "reason": "invented", "route": "nowhere"}})
        result = _plan(path)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("check_nothing_here.py", result.stderr)

    def test_a_waiver_with_no_route_fails(self):
        with open(CONFIG, encoding="utf-8") as fh:
            real = json.load(fh)["ci_exclusions"]
        name = sorted(real)[0]
        path = _config_with({name: {"reason": "because"}})
        result = _plan(path)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("no reason and route", result.stderr)

    def test_every_guard_either_runs_or_is_named_in_the_plan(self):
        result = _plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(CONFIG, encoding="utf-8") as fh:
            waived = set(json.load(fh).get("ci_exclusions") or {})
        listed = [line.split(None, 1)[1] for line in result.stdout.splitlines()
                  if line.startswith("excluded ")]
        self.assertEqual(set(listed), waived, result.stdout)
        self.assertIn("%d excluded" % len(waived), result.stdout)

    def test_guard_names_use_forward_slashes_on_every_platform(self):
        """The config writes scripts/check_page.py; relpath answers scripts\\check_page.py on Windows.

        That mismatch made every waiver read as a guard that does not exist, and the Windows
        jobs caught it on the first push of the profile. The name in the config is the name
        in the report, on every platform.
        """
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import check_all
        self.assertEqual(check_all._guard_name(os.path.join(ROOT, "scripts", "check_page.py")),
                         "scripts/check_page.py")

    def test_the_plan_names_what_the_build_will_run(self):
        result = _plan()
        match = re.search(r"(\d+) enumerated, (\d+) would run, (\d+) excluded",
                          result.stdout)
        self.assertIsNotNone(match, result.stdout)
        total, running, excluded = (int(match.group(n)) for n in (1, 2, 3))
        self.assertEqual(total, running + excluded, result.stdout)
        self.assertGreaterEqual(running, 30,
                                "a profile that runs fewer than thirty of thirty-nine guards "
                                "is the hole this exists to close, not the fix")


if __name__ == "__main__":
    unittest.main()
