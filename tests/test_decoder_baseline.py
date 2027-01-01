"""The decoder baseline has to be re-recordable, or the guard cannot be answered.

check_decoder_equivalence.py's own message says "if the change is intended, re-record with
--write". That route called atomic_io.write_json(..., sort_keys=True), a keyword atomic_io did
not accept, so every intended change to the renderer ended in a TypeError instead of a new
baseline. A guard whose documented way out crashes is a guard that can only ever be red.

This pins the round trip: record, then check, and the check passes on what was just recorded.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_decoder_equivalence as guard  # noqa: E402


class ReRecordRoute(unittest.TestCase):
    def test_write_then_check_is_green(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = os.path.join(folder, "decoder-baseline.json")
            kept, guard.BASELINE = guard.BASELINE, baseline
            try:
                self.assertEqual(guard.main(["--write"]), 0, "--write must record a baseline")
                self.assertTrue(os.path.exists(baseline), "--write must leave the file it named")
                self.assertEqual(guard.main([]), 0, "a baseline just recorded must satisfy the check")
            finally:
                guard.BASELINE = kept

    def test_recorded_baseline_is_key_sorted(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = os.path.join(folder, "decoder-baseline.json")
            kept, guard.BASELINE = guard.BASELINE, baseline
            try:
                guard.main(["--write"])
                text = open(baseline, encoding="utf-8").read()
            finally:
                guard.BASELINE = kept
        for name in guard.CAPTURES:
            self.assertIn('"%s"' % name, text)
        # top-level keys sorted: mixed-http-tls-dns.pcap before smb2-session.pcap
        self.assertLess(text.index('"mixed-http-tls-dns.pcap"'), text.index('"smb2-session.pcap"'))


if __name__ == "__main__":
    unittest.main()
