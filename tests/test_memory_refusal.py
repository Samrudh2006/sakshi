#!/usr/bin/env python3
"""A scan refuses a capture it cannot hold, before it reads a byte, and says what it would need.

The old refusal compared the file against a fixed 1 GiB ceiling and named only that ceiling. Two
things were wrong with it as a message and one as a rule: a reader on a 2 GiB box was told 1 GiB was
fine when holding it needs about 2.5 GiB, and a reader on a 64 GiB box was refused a 1.1 GiB file
that would have scanned. The estimate is measured - the largest corpus capture is 50.5 MB and peaks
at 122 MB resident, 2.5 times the file - and the comparison is against the memory free right now.

These cases are the rule, both directions, with the free memory injected so the result does not
depend on the machine running the test.
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi import capture  # noqa: E402

MiB = 1 << 20
GiB = 1 << 30


class MemoryRefusal(unittest.TestCase):
    def test_the_estimate_is_the_measured_ratio(self):
        self.assertEqual(capture.memory_estimate(100 * MiB), 250 * MiB)

    def test_a_file_under_the_ceiling_that_does_not_fit_is_refused_with_the_estimate(self):
        refuse, why = capture.memory_refusal(800 * MiB, available=1500 * MiB)
        self.assertTrue(refuse)
        self.assertIn("about 2000.0 MiB", why)
        self.assertIn("1500.0 MiB free", why)
        self.assertIn("2.5 times the file", why)

    def test_a_file_that_fits_is_not_refused(self):
        self.assertEqual(capture.memory_refusal(100 * MiB, available=2 * GiB), (False, ""))

    def test_the_ceiling_still_refuses_whatever_the_machine_has(self):
        refuse, why = capture.memory_refusal(2 * GiB, available=64 * GiB)
        self.assertTrue(refuse)
        self.assertIn("reads at most 1.0 GiB", why)
        self.assertIn("2.5 times the file", why)

    def test_without_a_free_memory_figure_the_ceiling_is_the_only_rule(self):
        # The kernel does not always report MemAvailable. The check then cannot run, and the
        # refusal does not invent a comparison it could not make.
        self.assertEqual(capture.memory_refusal(900 * MiB, available=None), (False, ""))
        self.assertTrue(capture.memory_refusal(2 * GiB, available=None)[0])

    def test_the_available_figure_is_bytes_or_none(self):
        available = capture.available_memory_bytes()
        self.assertTrue(available is None or available > 0, available)
        if available is not None:
            # A machine reporting free memory in kilobytes must not be read as bytes.
            self.assertGreater(available, 1 << 20)


if __name__ == "__main__":
    unittest.main()
