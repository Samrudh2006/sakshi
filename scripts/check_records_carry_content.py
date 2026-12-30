#!/usr/bin/env python3
"""Fail when a parser turns a frame into a record that decoded nothing.

The RDP defect, in the shape it had: parse_rdp framed the session's data PDUs, and each one became
an 'RDP message' whose only content was the unnamed X.224 type - 0xf0 - beside a length. The
caller credited those bytes to the inspected column, so the tool reported traffic it had not read.
The record looked like a record; nothing about it said "this frame was not understood".

So every record a parser produces has to carry at least one field that is neither framing (packet,
stream, addresses, lengths) nor a placeholder for a value the parser could not name (0x.., unknown,
pdu 0x..). A record that cannot pass that is a frame the parser walked past, and the honest place
for its bytes is the unread column with a reason.

This is not a claim that the record is complete. It is the smallest rule that would have failed
when the RDP frame was framed, and it holds for every parser without knowing any parser's schema:
the framing keys are named here, and everything else in a record counts as content.

    python3 scripts/check_records_carry_content.py
    python3 scripts/check_records_carry_content.py --self-test
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi.analyzer import Analysis  # noqa: E402

# Keys that describe where a record came from or how long its frame was, never what it said.
FRAMING = {
    "ts", "src", "dst", "sport", "dport", "direction", "packet", "packets", "stream",
    "stream_id", "key", "flow", "length", "bytes", "offset", "tpkt_length", "header_bytes",
}
# A value that names nothing: the parser recognised a type byte and had no name for it.
PLACEHOLDER = re.compile(r"^(0x[0-9a-fA-F]+|unknown|pdu 0x[0-9a-fA-F]+|area 0x[0-9a-fA-F]+)$")

CASES = (
    ("modbus", "modbus-write.pcap"),
    ("s7", "s7comm-download-db1.pcap"),
    ("iec104", "iec104-interrogation.pcap"),
    ("dnp3", "dnp3-select-operate.pcap"),
    ("bacnet", "bacnet-array-elements.pcap"),
    ("opcua", "opcua-securitypolicy-none.pcap"),
    ("smb", "smb2-session.pcap"),
    ("rdp", "rdp-downgrade.pcap"),
    ("rdp", "rdp-standard-security.pcap"),
    ("kerberos", "kerberos-kinit.pcap"),
)


def content(record: dict) -> list:
    """The values in a record that say something about the traffic, not about the frame."""
    out = []
    for key, value in record.items():
        if key in FRAMING:
            continue
        if value in (None, "", [], {}, 0, False):
            continue
        if isinstance(value, str) and PLACEHOLDER.match(value):
            continue
        out.append((key, value))
    return out


def problems(records: list, where: str) -> list:
    out = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            continue
        if not content(record):
            bare = {k: v for k, v in record.items() if k not in FRAMING}
            out.append("%s: record %d carries no decoded content, only %r - a frame the parser "
                       "walked past belongs in the unread column with a reason"
                       % (where, index, bare))
    return out


def measure() -> dict:
    out = {}
    for proto, fixture in CASES:
        analysis = Analysis(os.path.join(ROOT, "tests", "fixtures", fixture)).run()
        out[(proto, fixture)] = [r for r in (getattr(analysis, proto) or []) if isinstance(r, dict)]
    return out


def self_test(found: dict) -> int:
    """The committed records must pass, and a bare record must be rejected."""
    for (proto, fixture), records in found.items():
        if not records:
            print("self-test: %s produced no records from %s, so there is nothing to check"
                  % (proto, fixture))
            return 1
        bad = problems(records, "%s on %s" % (proto, fixture))
        if bad:
            print("self-test: the committed tree fails: %s" % bad[0])
            return 1
    caught = problems([{"x224": "0xf0", "tpkt_length": 19, "packet": 4}], "a bare frame")
    if not caught:
        print("self-test: a record whose only content is an unnamed type was accepted")
        return 1
    print("self-test: a bare frame is rejected - %s" % caught[0])
    kept = problems([{"x224": "connection request", "tpkt_length": 19}], "a read frame")
    if kept:
        print("self-test: a record that names its message was rejected: %s" % kept[0])
        return 1
    print("self-test: %d parser/fixture pairs checked, a bare frame fails and a read frame passes"
          % len(found))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    found = measure()
    if args.self_test:
        return self_test(found)
    out = []
    total = 0
    for (proto, fixture), records in found.items():
        total += len(records)
        bad = problems(records, "%s on %s" % (proto, fixture))
        # Three lines and a count, not fifty: a guard that prints a screenful is a guard
        # people pipe, and a piped guard returns the pipe's status.
        out += bad[:3]
        if len(bad) > 3:
            out.append("%s on %s: and %d more record(s) with no decoded content"
                       % (proto, fixture, len(bad) - 3))
    if out:
        print("\n".join(out))
        return 1
    print("records: %d across %d parser/fixture pairs, every one carries decoded content"
          % (total, len(found)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
