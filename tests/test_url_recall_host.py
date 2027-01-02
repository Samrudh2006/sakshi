#!/usr/bin/env python3
"""A parsed request is credited to the URL it answered, even when the Host header carries a port.

The URL recall rule asks whether the report named a published URL's host, and it compared that host
with the names the parsed sections produce. An HTTP Host header carries the port whenever it is not
the scheme's default - the 2026-12-10 exercise sent `Host: 83.141.88.113:8133` - while a URL's host is
the address alone, so three requests the tool had parsed were counted as "listed only as a
conversation endpoint", and the page explained them with a claim that was not true: that their paths
were never in the capture.

These cases are the rule both ways round: a Host header with a port names the address through the
same `surface()` the measurement uses, and a name that is not in the parsed sections is still not
credited to anything. The detectors are stubbed out here, because what is under test is the wiring
between a parsed HTTP record and the recall record, not the findings.
"""
from __future__ import annotations

import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "bench"))

import measure  # noqa: E402

URL = "http://83.141.88.113:8133/api/t"


class Analysis:
    """The parts of an analysis `surface()` reads, and nothing else."""

    def __init__(self, http):
        self.dns, self.tls, self.files, self.http = [], [], [], http

    class Flows:
        flows: dict = {}

    flows = Flows()


def names_from(http):
    with mock.patch.object(measure, "build_findings", lambda a: []):
        names, _ips, _findings = measure.surface(Analysis(http))
    return names


class HostWithAPort(unittest.TestCase):
    def test_a_host_header_with_a_port_names_the_address(self):
        names = names_from([{"host": "83.141.88.113:8133", "target": "/api/t", "method": "POST"}])
        record = measure.url_recall(b"", names, [URL], endpoints={"83.141.88.113"})[0]
        self.assertTrue(record["surfaced_in_parsed_section"])
        self.assertFalse(record["surfaced_as_flow_endpoint_only"])
        self.assertEqual(record["where"], "parsed section")

    def test_the_control_a_host_the_report_never_parsed_is_not_credited(self):
        names = names_from([{"host": "other.example:8133", "target": "/api/t", "method": "POST"}])
        record = measure.url_recall(b"", names, [URL], endpoints={"83.141.88.113"})[0]
        self.assertFalse(record["surfaced_in_parsed_section"])
        self.assertTrue(record["surfaced_as_flow_endpoint_only"])
        self.assertEqual(record["where"], "flow endpoint only")

    def test_a_bracketed_ipv6_host_keeps_its_address(self):
        self.assertEqual(measure._host_only("[2001:db8::1]:8080"), "[2001:db8::1]")
        self.assertEqual(measure._host_only("Example.COM.:8080"), "example.com")
        self.assertEqual(measure._host_only("example.com"), "example.com")


if __name__ == "__main__":
    unittest.main()
