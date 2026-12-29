#!/usr/bin/env python3
"""Re-measure the numbers the coverage cards quote, from the captures in this repository.

The cards in section#coverage make numeric claims: "on a real 118-packet Modbus capture it
moved 6.36% of the bytes", "11 principals in VLADG.NET", "98 messages over 2 shares". Those
numbers are not in a results file - they are the summary the scanner produces when it runs.
A figure that no longer matches what the scanner measures today is a stale claim, and it
reads as a measurement to anyone who does not run the tool.

So this runs the scanner on the capture each card names, takes its summary and its findings,
and requires every number in the card's prose to appear there. Ports are allowed as they are
written, because a port is not a measurement.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi.analyzer import Analysis          # noqa: E402
from sakshi.detect import build_findings      # noqa: E402
from sakshi.report import render_json         # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"

# card title -> the captures whose measurement the card quotes
CLAIMS = {
    "Modbus/TCP": ["modbus-write.pcap"],
    "S7comm": ["s7comm-download-db1.pcap"],
    "IEC 60870-5-104": ["iec104-interrogation.pcap"],
    "DNP3": ["dnp3-read.pcap", "dnp3-select-operate.pcap", "dnp3-write.pcap"],
    "BACnet/IP": ["bacnet-array-elements.pcap", "bacnet-ip-mstp-mix.pcap"],
    "OPC UA": ["opcua-securitypolicy-none.pcap"],
    "Kerberos": ["kerberos-kinit.pcap"],
    "RDP": ["rdp-to-tls.pcap", "rdp-downgrade.pcap"],
    "SMB": ["smb2-session.pcap", "smb2-file-copy.pcap"],
    "Measured": ["modbus-write.pcap", "s7comm-download-db1.pcap", "iec104-interrogation.pcap",
                 "dnp3-read.pcap", "dnp3-select-operate.pcap", "dnp3-write.pcap",
                 "bacnet-array-elements.pcap", "bacnet-ip-mstp-mix.pcap",
                 "opcua-securitypolicy-none.pcap"],
}

# a port is not a measurement: "port-102", "TCP 4840", "UDP 47808"
PORTS = {53.0, 88.0, 102.0, 443.0, 445.0, 502.0, 623.0, 3389.0, 4840.0, 20000.0, 44818.0, 47808.0}

# the number, not a number inside an identifier: X.224, FTBCO\A70, s7_payload, 60870-5-104
NUMBER = re.compile(r"(?<![A-Za-z0-9_.\\/-])(\d[\d,]*(?:\.\d+)?)")


def claims_in(text):
    return [float(t.replace(",", "")) for t in NUMBER.findall(text)]


def measured(captures):
    """Every number the scanner produces for these captures, re-measured now."""
    allowed, packets, high, findings, total_bytes = set(), 0, 0, 0, 0
    for name in captures:
        path = FIXTURES / name
        if not path.exists():
            raise SystemExit("FAIL fixture %s is not in the repository" % name)
        a = Analysis(str(path)).run()
        found = build_findings(a)
        doc = json.loads(render_json(a, found))
        stats = a.stats.to_dict()
        packets += stats["packets"]
        total_bytes += stats["packet_bytes"]
        findings += len(found)
        high += sum(1 for f in found if f.severity == "high")
        for value in doc["summary"].values():
            if isinstance(value, (int, float)):
                allowed.add(round(float(value), 2))
        for value in (stats["packets"], stats["packet_bytes"], stats["file_size"]):
            allowed.add(round(float(value), 2))
        for value in (doc["summary"].get("unread_percent"), doc["summary"].get("inspected_percent")):
            if isinstance(value, (int, float)):
                allowed.add(round(float(value), 2))
        for f in found:
            for n in claims_in(f.title):
                allowed.add(n)
        for value in (a.ledger.to_dict(stats["packet_bytes"]).get("classes") or {}).values():
            allowed.add(round(float(value["bytes"]), 2))
            allowed.add(round(float(value.get("percent", 0)), 2))
    allowed.add(float(packets))
    allowed.add(float(findings))
    allowed.add(float(high))
    allowed.add(float(total_bytes))
    allowed.add(float(len(captures)))
    return allowed


def main():
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    area = re.search(r'<div class="area">(.*?)\n    </div>', page, re.S)
    if not area:
        print("FAIL the coverage grid is not on the page")
        return 1
    cards = {m.group(1): m.group(2) for m in
             re.finditer(r"<div><h3>(.*?)</h3><p>(.*?)</p></div>", area.group(1), re.S)}
    failures = 0
    checked = 0
    for title, captures in CLAIMS.items():
        body = cards.get(title)
        if body is None:
            print("FAIL card %r is gone from the page" % title)
            failures += 1
            continue
        allowed = measured(captures)
        loose = set()
        for value in allowed:
            loose.add(round(value))
            loose.add(round(value, 1))
        for value in claims_in(body):
            checked += 1
            if value in allowed or value in loose or value in PORTS:
                continue
            print("FAIL %s claims %s, which the scanner does not measure on %s"
                  % (title, value, ", ".join(captures)))
            failures += 1
    if failures:
        return 1
    print("re-measured: %d numbers across %d coverage cards all match the captures they name"
          % (checked, len(CLAIMS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
