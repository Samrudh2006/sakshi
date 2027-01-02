"""Two captures, one comparison: what changed, and what did not."""

import json
import os
import subprocess
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")
MIXED = os.path.join(FIXTURES, "mixed-http-tls-dns.pcap")
INJECTION = os.path.join(FIXTURES, "http-injection.pcap")


def run(*args):
    return subprocess.run([sys.executable, "-m", "sakshi"] + list(args),
                          capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT)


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
        forward = run("diff", MIXED, INJECTION, "--json", os.path.join(mkcase(), "f.json"))
        back_dir = mkcase()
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

    def test_findings_are_compared_by_what_they_are_not_by_their_label(self):
        """F01 is a display label assigned after sorting, so two captures were being
        compared finding-by-position: a DNP3 control operation in one read as the same
        finding as a DNP3 write in the other, because both happened to be F01."""
        select_operate = os.path.join(FIXTURES, "dnp3-select-operate.pcap")
        write = os.path.join(FIXTURES, "dnp3-write.pcap")
        result = run("diff", select_operate, write)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 only in before, 1 only in after", result.stdout)
        self.assertIn("DNP3 control operation", result.stdout)
        self.assertIn("DNP3 write to an outstation", result.stdout)

    def test_the_coverage_line_is_the_same_finding_in_both_captures(self):
        select_operate = os.path.join(FIXTURES, "dnp3-select-operate.pcap")
        write = os.path.join(FIXTURES, "dnp3-write.pcap")
        out = os.path.join(mkcase(), "d.json")
        result = run("diff", "--json", out, select_operate, write)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.load(open(out, encoding="utf-8"))
        self.assertEqual(payload["common"], 1, "only the coverage line is common")
        self.assertEqual(len(payload["new"]), 1)
        self.assertEqual(len(payload["gone"]), 1)
        self.assertIn("DNP3 write", payload["new"][0]["title"])
        self.assertIn("DNP3 control operation", payload["gone"][0]["title"])


if __name__ == "__main__":
    unittest.main()


class DiffDoesNotAlignPacketsTests(unittest.TestCase):
    """The page says sakshi diff compares what appeared and what went, and does not align
    packets across the two files. That is a claim about the shape of the comparison, so it is
    tested as one: the JSON carries findings, hosts and a common count, and nothing that pairs
    a packet in one file with a packet in the other. Adding packet pairing would have to change
    this list, and therefore the sentence on the page.
    """

    def test_the_diff_payload_has_no_packet_alignment(self):
        out = os.path.join(mkcase(), "d.json")
        result = run("diff", MIXED, INJECTION, "--json", out)
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(out, encoding="utf-8") as fh:
            payload = json.load(fh)
        self.assertEqual(sorted(payload), ["after", "before", "common", "gone", "hosts", "new"],
                         "the diff payload is findings, hosts and a count - not packet pairs")
        self.assertNotIn("packets", payload)
        self.assertNotIn("pairs", payload)
        self.assertNotIn("aligned", payload)
