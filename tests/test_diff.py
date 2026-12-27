"""Two captures, one comparison: what changed, and what did not."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
MIXED = os.path.join(FIXTURES, "mixed-http-tls-dns.pcap")
INJECTION = os.path.join(FIXTURES, "http-injection.pcap")


def run(*args):
    return subprocess.run([sys.executable, "-m", "sakshi"] + list(args),
                          capture_output=True, text=True, cwd=ROOT)


class DiffTests(unittest.TestCase):
    def test_a_capture_diffed_against_itself_reports_no_change(self):
        result = run("diff", MIXED, MIXED)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 only in before, 0 only in after", result.stdout)
        self.assertIn("0 added, 0 gone", result.stdout)

    def test_two_different_captures_report_a_difference(self):
        result = run("diff", MIXED, INJECTION)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("0 only in before, 0 only in after", result.stdout)
        self.assertIn("hosts", result.stdout)

    def test_the_difference_is_symmetric(self):
        forward = run("diff", MIXED, INJECTION, "--json", os.path.join(tempfile.mkdtemp(), "f.json"))
        back_dir = tempfile.mkdtemp()
        back = run("diff", INJECTION, MIXED, "--json", os.path.join(back_dir, "b.json"))
        self.assertEqual(forward.returncode, 0, forward.stderr)
        self.assertEqual(back.returncode, 0, back.stderr)
        with open(os.path.join(os.path.dirname(forward.args[-1]), "f.json")) as fh:
            f = json.load(fh)
        with open(os.path.join(back_dir, "b.json")) as fh:
            b = json.load(fh)
        self.assertEqual([x["id"] for x in f["new"]], [x["id"] for x in b["gone"]])
        self.assertEqual(f["hosts"]["added"], b["hosts"]["gone"])

    def test_fail_on_turns_a_new_finding_into_an_exit_code(self):
        clean = run("diff", MIXED, MIXED, "--fail-on", "info")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        # the injection capture has no finding the mixed capture lacks; going the
        # other way adds one, which is the direction this test needs
        changed = run("diff", INJECTION, MIXED, "--fail-on", "info")
        self.assertEqual(changed.returncode, 1, changed.stdout)

    def test_a_missing_file_is_an_input_error(self):
        result = run("diff", MIXED, os.path.join(FIXTURES, "nope.pcap"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("no such file", result.stderr)


if __name__ == "__main__":
    unittest.main()
