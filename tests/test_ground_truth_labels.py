#!/usr/bin/env python3
"""A published hash comes from a label in the notes, and keeps what the notes say beside it.

The extractor used to take every 64-hex run in the prose as a published file hash. On the 2026
corpus that counted a visitor id from a beacon, a campaign identifier inside a command line and a
URL query parameter as files the exercise had published, and the page was scored against them.

These cases are the rule, both ways round: a labelled hash is published with the fields the notes
give it, and a 64-hex string with no label is refused and recorded as refused rather than dropped.
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))

import extract_ground_truth  # noqa: E402

LABELLED = "4fdf90a8fad9791d3ed886f20ebe7cbe1d00da0ebcb9d3127b26becdc743a43a"
VISITOR = "1e6bea63b3ed0f122ae231ef5b1acf1002321d06dad30cd13eb59062b64595a0"

NOTES = """
DOWNLOADED FILE:

- SHA256 hash: %s
- File name: SETUP_FILE_(PASS_KEY=2113).zip

CLICKFIX TEXT:

 echo 'eval ... "visitorId":"%s" ...'

FILE INFORMATION:

- SHA-256 hash: %s
- File size: 4,697 bytes
- File type: Bourne-Again shell script text executable
- File location: http://2.56.127.220/7b5b0547a6391d
""" % (LABELLED, VISITOR, VISITOR)


class LabelledHashTest(unittest.TestCase):
    def test_a_labelled_hash_is_published_with_its_fields(self):
        out = extract_ground_truth.extract(NOTES)
        self.assertIn(LABELLED, out["sha256"])
        record = [r for r in out["files"] if r["sha256"] == LABELLED][0]
        self.assertEqual(record["section"], "DOWNLOADED FILE")
        self.assertEqual(record["name"], "SETUP_FILE_(PASS_KEY=2113).zip")

    def test_a_file_information_block_keeps_size_type_and_location(self):
        out = extract_ground_truth.extract(NOTES)
        record = [r for r in out["files"] if r["sha256"] == VISITOR][0]
        self.assertEqual(record["section"], "FILE INFORMATION")
        self.assertEqual(record["size"], "4,697 bytes")
        self.assertEqual(record["location"], "http://2.56.127.220/7b5b0547a6391d")

    def test_an_unlabelled_64_hex_string_is_refused_and_still_reported(self):
        """The visitor id above is 64 hex characters and no label calls it a hash."""
        out = extract_ground_truth.extract(NOTES.replace("SHA-256 hash: %s" % VISITOR, ""))
        self.assertNotIn(VISITOR, out["sha256"])
        self.assertIn(VISITOR, out["unlabelled"])

    def test_nothing_is_published_and_refused_at_once(self):
        out = extract_ground_truth.extract(NOTES)
        self.assertEqual(set(out["sha256"]) & set(out["unlabelled"]), set())


if __name__ == "__main__":
    unittest.main()
