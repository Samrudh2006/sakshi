"""The served-page comparison is about words, not bytes, so line endings cannot move it.

Measured 2026-12-31 on this repository's own page: text_of() and figures() return the same answer for
the page with LF and with CRLF, while the raw bytes differ. That is why check_live has no Windows
fault of the kind the served-bytes-versus-blob comparison had elsewhere - it never compares bytes. The
tests exist so a later change to text_of, which is the tempting place to add a byte comparison, fails
here instead of on a Windows runner.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_live  # noqa: E402


class WordsNotBytes(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8", newline="") as handle:
            self.page = handle.read()

    def test_line_endings_do_not_change_the_words(self):
        crlf = self.page.replace("\n", "\r\n")
        self.assertNotEqual(self.page.encode(), crlf.encode(), "the bytes must differ for this test")
        self.assertEqual(check_live.text_of(self.page), check_live.text_of(crlf))

    def test_line_endings_do_not_change_the_figures(self):
        crlf = self.page.replace("\n", "\r\n")
        self.assertEqual(check_live.figures(check_live.text_of(self.page)),
                         check_live.figures(check_live.text_of(crlf)))

    def test_a_real_change_is_still_a_change(self):
        edited = self.page.replace("</body>", "a sentence a reader would see</body>")
        self.assertNotEqual(check_live.text_of(self.page), check_live.text_of(edited))


if __name__ == "__main__":
    unittest.main()
