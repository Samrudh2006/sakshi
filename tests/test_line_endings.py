"""Comparing files by content, not by the bytes a checkout happens to hold.

Measured in another repository: a guard compared served bytes with a commit's blob, and on Windows
every text file "differed" because the tree held CRLF and the blob held LF - green on Linux and
macOS, red on the leg nobody runs locally. The same author fixed it once and reintroduced it in new
code the same day, so it is tested here rather than remembered.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import file_content  # noqa: E402

LF = b"line one\nline two\n"
CRLF = b"line one\r\nline two\r\n"
PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"


class ContentNotBytes(unittest.TestCase):
    def test_crlf_and_lf_are_the_same_content(self):
        self.assertTrue(file_content.same_content(LF, CRLF))
        self.assertIn("line endings", file_content.describe(LF, CRLF))

    def test_a_real_difference_is_still_a_difference(self):
        self.assertFalse(file_content.same_content(LF, b"line one\nline 2\n"))
        self.assertIn("different content", file_content.describe(LF, b"line one\nline 2\n"))

    def test_a_binary_is_compared_as_bytes(self):
        self.assertFalse(file_content.same_content(PNG, PNG.replace(b"\r\n", b"\n")))
        self.assertIn("different bytes", file_content.describe(PNG, PNG.replace(b"\r\n", b"\n")))

    def test_a_binary_is_never_normalised(self):
        self.assertEqual(file_content.normalise(PNG), PNG)

    def test_identical_files_say_so(self):
        self.assertEqual(file_content.describe(LF, LF), "identical")


if __name__ == "__main__":
    unittest.main()
