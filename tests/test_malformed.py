"""A file that is not a capture is reported, never crashed on.

The tool's whole claim is that every byte is accounted for, which only means something if
it survives the inputs that are not captures at all: an empty file, a header that stops
half way, a file with the wrong magic, a frame longer than the file, a caplen past the
end, a pcapng with no blocks. Each of these is a file an analyst will hand it by accident.

The property is not "parses" - it is "does not raise, reports what it could not read, and
reconciles the bytes it did read".
"""
import os
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi.analyzer import Analysis      # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

PCAP_HEADER = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")

CASES = {
    "empty": b"",
    "short-header": b"\xd4\xc3\xb2\xa1\x02\x00",
    "bad-magic": b"NOTAPCAP" + b"\x00" * 40,
    "header-only": PCAP_HEADER,
    "truncated-frame": PCAP_HEADER + bytes.fromhex("0100000001000000ffff0000") + b"\x00" * 8,
    "caplen-past-eof": PCAP_HEADER + bytes.fromhex("0100000001000000ffffffff") + b"\x00" * 20,
    "pcapng-no-blocks": bytes.fromhex("0a0d0d0a1c0000004d3c2b1a01000000ffffffffffffffff1c000000"),
}


class MalformedInputTests(unittest.TestCase):
    def _run(self, blob):
        directory = mkcase()
        path = os.path.join(directory, "case.pcap")
        with open(path, "wb") as fh:
            fh.write(blob)
        return Analysis(path).run()

    def test_no_malformed_input_raises(self):
        for name, blob in CASES.items():
            with self.subTest(case=name):
                a = self._run(blob)          # the assertion is that this returns at all
                self.assertEqual(a.stats.packets, 0,
                                 "a file with no readable frames must report no packets")

    def test_malformed_input_reports_what_it_could_not_read(self):
        for name in ("empty", "short-header", "bad-magic", "truncated-frame",
                     "caplen-past-eof"):
            with self.subTest(case=name):
                a = self._run(CASES[name])
                problems = a.stats.to_dict().get("errors") or []
                self.assertTrue(problems, "a malformed file must name what went wrong")

    def test_a_well_formed_empty_capture_is_not_an_error(self):
        a = self._run(CASES["header-only"])
        self.assertEqual(a.stats.packets, 0)
        self.assertEqual(a.stats.reconciliation_delta(), 0)

    def test_bytes_after_a_bad_magic_are_counted_rather_than_dropped(self):
        a = self._run(CASES["bad-magic"])
        self.assertGreater(a.stats.reconciliation_delta() + a.stats.trailing_bytes, 0,
                           "the bytes of a file that is not a capture must be accounted for")


if __name__ == "__main__":
    unittest.main()
