#!/usr/bin/env python3
"""A request now says what came back: status, type, body size, and whether the body was carved.

The parser had always produced both halves of an HTTP/1.x exchange - `analyze_http` returns
transactions whose kind is "request" or "response" - and the analysis used the responses only inside
the file-carving branch, and only when the body was at least 64 bytes. So a request that was answered
404, redirected, or given an eight-byte JSON acknowledgement said nothing about it: the report listed
what the client asked for and never what the server sent.

Measured on the corpus before this: 260 requests, 259 responses, 229 with a body, and 101 of those
bodies under the 64-byte carve floor, so 101 answers were parsed and then dropped.

These cases are the rule both ways round: a paired request carries the answer, an unpaired one says
so rather than carrying a made-up one, and a small body is visible as a size even though it is not a
carved file.
"""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi.analyzer import Analysis  # noqa: E402

INJECTION = os.path.join(ROOT, "tests", "fixtures", "http-injection.pcap")


class Pairing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analysis = Analysis(INJECTION).run()

    def test_every_request_says_whether_it_was_answered(self):
        self.assertTrue(self.analysis.http)
        for entry in self.analysis.http:
            self.assertIn("paired", entry)
            if entry["paired"]:
                self.assertIsInstance(entry["status"], int)
                self.assertIsNotNone(entry["response_body_bytes"])
            else:
                # An unanswered request must not borrow a status from anywhere.
                self.assertIsNone(entry["status"])
                self.assertIsNone(entry["response_body_bytes"])

    def test_the_fixture_holds_both_an_answer_and_a_request_without_one(self):
        paired = [e for e in self.analysis.http if e["paired"]]
        unpaired = [e for e in self.analysis.http if not e["paired"]]
        self.assertTrue(paired, "no request in the fixture was answered")
        self.assertTrue(unpaired, "no unanswered request in the fixture: this case proves nothing")
        self.assertEqual(len(paired) + len(unpaired), len(self.analysis.http))

    def test_a_status_and_a_content_type_land_on_the_request(self):
        statuses = {e["status"] for e in self.analysis.http if e["paired"]}
        self.assertIn(200, statuses)
        self.assertIn(403, statuses)
        typed = [e for e in self.analysis.http if e["paired"] and e["content_type"]]
        self.assertTrue(typed, "no paired request carries a content type")

    def test_a_body_under_the_carve_floor_is_still_visible_as_a_size(self):
        # http-injection.pcap answers in 200, 594, 744, 1,315 and 7,468 bytes, so it holds no body
        # under the floor; http-basic-auth.pcap answers in 2 bytes. A separate capture rather than a
        # made-up one: the point is that a real two-byte answer is reported, not that the code can be
        # handed a body it will never see.
        basic = Analysis(os.path.join(ROOT, "tests", "fixtures", "http-basic-auth.pcap")).run()
        small = [e for e in basic.http
                 if e["paired"] and e["response_body_bytes"] is not None
                 and 0 < e["response_body_bytes"] < 64]
        self.assertTrue(small, "no small answered body in the fixture: this case proves nothing")
        for entry in small:
            self.assertFalse(entry["carved"], "a body under 64 bytes was reported as carved")

    def test_a_carved_body_says_so_on_its_request(self):
        carved = [e for e in self.analysis.http if e["carved"]]
        self.assertTrue(carved, "no carved body in the fixture")
        downloads = [f for f in self.analysis.files if f.get("direction") == "download"]
        self.assertEqual(len(carved), len(downloads),
                         "the carved flag on the requests and the carved files disagree")


if __name__ == "__main__":
    unittest.main()
