#!/usr/bin/env python3
"""Pin the inspected column of every protocol fixture, so a parser cannot quietly credit more.

The defect this exists for: parse_rdp framed the data PDUs of an RDP session as messages and
its caller credited their bytes to the inspected column. On tests/fixtures/rdp-downgrade.pcap
that was 28,726 bytes the tool had never decoded, and the page said 21.49% inspected for that
capture where the honest figure is 0.08%. Nothing failed, because no number was written down
for anyone to compare against: the accounting still reconciled, the tests still passed, and the
coverage cards quote other captures.

So every fixture's ledger is recorded here, class by class, and this fails when one moves. It
does not prove the bytes were decoded - that is a per-parser question, and it needs the parser's
own schema. What it does is make the inspected column deliberate: a change that moves it has to
update this file in the same commit, and the diff then says which capture changed and by how
much, which is the moment someone can ask whether the new bytes were actually read.

    python3 scripts/check_inspected_credit.py
    python3 scripts/check_inspected_credit.py --record   # after a deliberate change
    python3 scripts/check_inspected_credit.py --self-test
"""
from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi.analyzer import Analysis  # noqa: E402

RECORD = os.path.join(ROOT, "scripts", "inspected_credit.json")
CLASSES = ("header", "inspected", "encrypted", "unread")

# Every fixture that carries a protocol parser's traffic, plus the mixed captures the general
# accounting is measured on. A fixture added to tests/fixtures without being added here is not
# covered, which is why the record is a committed file and not a glob: the list is the decision.
FIXTURES = (
    "modbus-write.pcap",
    "s7comm-download-db1.pcap",
    "iec104-interrogation.pcap",
    "dnp3-read.pcap",
    "dnp3-select-operate.pcap",
    "dnp3-write.pcap",
    "bacnet-array-elements.pcap",
    "bacnet-ip-mstp-mix.pcap",
    "opcua-securitypolicy-none.pcap",
    "kerberos-kinit.pcap",
    "kerberos-tgs.pcap",
    "rdp-to-tls.pcap",
    "rdp-downgrade.pcap",
    "rdp-standard-security.pcap",
    "smb2-session.pcap",
    "smb2-file-copy.pcap",
    "mixed-http-tls-dns.pcap",
    "http-injection.pcap",
)


def measure(fixture: str) -> dict:
    path = os.path.join(ROOT, "tests", "fixtures", fixture)
    analysis = Analysis(path).run()
    counts = analysis.ledger.counts
    out = {name: int(counts.get(name, 0)) for name in CLASSES}
    out["delta"] = int(analysis.stats.reconciliation_delta())
    return out


def record() -> dict:
    return {fixture: measure(fixture) for fixture in FIXTURES}


def problems(measured: dict, recorded: dict) -> list:
    out = []
    for fixture in FIXTURES:
        if fixture not in recorded:
            out.append("%s is measured but has no recorded credit: run --record" % fixture)
            continue
        now, was = measured[fixture], recorded[fixture]
        for name in CLASSES:
            if now[name] != was[name]:
                out.append("%s: %s moved %d -> %d (%+d); if the parser now decodes these bytes, "
                           "record it, and if it does not, that is the defect"
                           % (fixture, name, was[name], now[name], now[name] - was[name]))
        if now["delta"] != 0:
            out.append("%s: the accounting no longer reconciles, delta %d" % (fixture, now["delta"]))
    return out


def self_test(measured: dict, recorded: dict) -> int:
    """The committed record must pass, and a moved number and a missing row must both fail."""
    committed = problems(measured, recorded)
    if committed:
        print("self-test: the committed record does not match: %s" % "; ".join(committed[:3]))
        return 1
    fixture = FIXTURES[0]
    moved = {k: dict(v) for k, v in recorded.items()}
    moved[fixture]["inspected"] += 1
    found = problems(measured, moved)
    if not found:
        print("self-test: an inspected count one byte out was accepted")
        return 1
    print("self-test: one byte of inspected credit is rejected - %s" % found[0])
    missing = {k: v for k, v in recorded.items() if k != fixture}
    found = problems(measured, missing)
    if not found:
        print("self-test: a fixture with no recorded credit was accepted")
        return 1
    print("self-test: a fixture with no recorded credit is rejected - %s" % found[0])
    print("self-test: %d fixtures pinned, and a moved class or a missing row fails" % len(FIXTURES))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--record", action="store_true", help="write the measured credit to the record")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.record:
        data = record()
        with open(RECORD, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print("recorded the credit of %d fixtures in scripts/inspected_credit.json" % len(data))
        return 0
    if not os.path.exists(RECORD):
        print("no scripts/inspected_credit.json: run --record once, then commit it")
        return 1
    with open(RECORD, encoding="utf-8") as fh:
        recorded = json.load(fh)
    measured = record()
    if args.self_test:
        return self_test(measured, recorded)
    found = problems(measured, recorded)
    if found:
        print("\n".join(found))
        return 1
    total = sum(v["inspected"] for v in recorded.values())
    print("inspected credit: %d fixtures, %d inspected bytes, every class as recorded"
          % (len(recorded), total))
    return 0


if __name__ == "__main__":
    sys.exit(main())
