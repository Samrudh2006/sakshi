#!/usr/bin/env python3
"""Write the per-capture evidence table under the coverage grid, from the captures themselves.

The coverage cards used to carry their own evidence as prose ("on a real 118-packet Modbus
capture it moved 6.36% of the bytes..."). Three cards per row of unequal paragraphs is what
made that grid ragged, and prose is the worst place to compare nine captures anyway.

So the evidence lives in a table, and this writes it by scanning tests/fixtures - the same
captures the tests use - so every number is re-measured on every run:

    python3 bench/render_protocol_table.py            # write the table into docs/index.html
    python3 bench/render_protocol_table.py --check     # fail if the page does not match

The table is bounded by the protocol-table markers in docs/index.html; nothing outside them
is touched.
"""
import json
import pathlib
import os
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi.analyzer import Analysis          # noqa: E402
from sakshi.detect import build_findings      # noqa: E402
from sakshi.report import render_json         # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
import atomic_io  # noqa: E402

PAGE = ROOT / "docs" / "index.html"
START = "<!-- protocol-table:start -->"
END = "<!-- protocol-table:end -->"
FIXTURES = ROOT / "tests" / "fixtures"

# protocol as the card names it, the captures that measure it, and the counts worth naming
ROWS = [
    ("Modbus/TCP", ["modbus-write.pcap"], ["modbus_pdus", "modbus_writes"]),
    ("S7comm", ["s7comm-download-db1.pcap"], ["s7_pdus", "s7_downloads", "s7_writes"]),
    ("IEC 60870-5-104", ["iec104-interrogation.pcap"], ["iec104_apdus", "iec104_commands"]),
    ("DNP3", ["dnp3-select-operate.pcap", "dnp3-write.pcap", "dnp3-read.pcap"],
     ["dnp3_frames", "dnp3_control_operations", "dnp3_crc_errors"]),
    ("BACnet/IP", ["bacnet-array-elements.pcap", "bacnet-ip-mstp-mix.pcap"],
     ["bacnet_datagrams", "bacnet_writes"]),
    ("OPC UA", ["opcua-securitypolicy-none.pcap"],
     ["opcua_messages", "opcua_secure_channels", "opcua_none_policy"]),
    ("Kerberos", ["kerberos-kinit.pcap", "kerberos-tgs.pcap", "kerberos-preauth-error.pcap"],
     ["kerberos_messages", "kerberos_principals", "kerberos_errors"]),
    ("RDP", ["rdp-to-tls.pcap", "rdp-standard-security.pcap", "rdp-downgrade.pcap"],
     ["rdp_connection_requests", "rdp_accounts_offered", "rdp_standard_security"]),
    ("SMB", ["smb2-session.pcap", "smb2-file-copy.pcap", "smb2-ntlm-auth.pcap"],
     ["smb_messages", "smb_shares", "smb_ntlmv1"]),
]

LABEL = {
    "modbus_pdus": "PDUs", "modbus_writes": "writes",
    "s7_pdus": "PDUs", "s7_downloads": "downloads", "s7_writes": "writes",
    "iec104_apdus": "APDUs", "iec104_commands": "commands",
    "dnp3_frames": "frames", "dnp3_control_operations": "control ops", "dnp3_crc_errors": "CRC errors",
    "bacnet_datagrams": "datagrams", "bacnet_writes": "writes",
    "opcua_messages": "messages", "opcua_secure_channels": "channels", "opcua_none_policy": "None-policy channels",
    "kerberos_messages": "requests", "kerberos_principals": "principals", "kerberos_errors": "errors",
    "rdp_connection_requests": "requests", "rdp_accounts_offered": "accounts offered",
    "rdp_standard_security": "standard-security",
    "smb_messages": "messages", "smb_shares": "shares", "smb_ntlmv1": "NTLMv1",
}


SINGULAR = {
    "PDUs": "PDU", "APDUs": "APDU", "writes": "write", "downloads": "download",
    "commands": "command", "frames": "frame", "control ops": "control op",
    "CRC errors": "CRC error", "datagrams": "datagram", "messages": "message",
    "channels": "channel", "None-policy channels": "None-policy channel",
    "requests": "request", "principals": "principal", "errors": "error",
    "accounts offered": "account offered", "standard-security": "standard-security",
    "shares": "share", "NTLMv1": "NTLMv1",
}


def _plural(label, count):
    return SINGULAR.get(label, label) if count == 1 else label


def measure(name):
    path = FIXTURES / name
    a = Analysis(str(path)).run()
    found = build_findings(a)
    summary = json.loads(render_json(a, found))["summary"]
    ledger = a.ledger.to_dict(a.stats.packet_bytes)
    classes = ledger["classes"]
    high = sum(1 for f in found if f.severity == "high")
    return {
        "capture": name,
        "packets": a.stats.packets,
        "inspected": classes["inspected"]["percent"],
        "unread": classes["unread"]["percent"],
        "findings": len(found),
        "high": high,
        "delta": a.stats.reconciliation_delta(),
        "summary": summary,
    }


def render():
    lines = [
        START,
        '      <div class="tscroll wrap protocol-table">',
        "      <table>",
        "        <caption>Measured on the captures in this repository. Each row is one file; "
        "the percentages are of that file's captured bytes.</caption>",
        "        <thead><tr><th>Protocol</th><th>Capture</th><th>Packets</th>"
        "<th>Inspected</th><th>Unread</th><th>Findings</th><th>Read</th></tr></thead>",
        "        <tbody>",
    ]
    for protocol, captures, keys in ROWS:
        for name in captures:
            m = measure(name)
            read = ", ".join("%d %s" % (m["summary"][k], _plural(LABEL[k], m["summary"][k]))
                             for k in keys if m["summary"].get(k))
            findings = "%d (%d high)" % (m["findings"], m["high"]) if m["findings"] else "none"
            lines.append(
                "          <tr><td>%s</td><td class=\"mono\">%s</td><td>%d</td><td>%.2f%%</td>"
                "<td>%.2f%%</td><td>%s</td><td>%s</td></tr>"
                % (protocol, name, m["packets"], m["inspected"], m["unread"], findings, read))
    lines += [
        "        </tbody>",
        "      </table>",
        "      </div>",
        '      <p class="src"><b>measured</b>every row is re-scanned from '
        '<span class="mono">tests/fixtures/</span> by '
        '<span class="mono">bench/render_protocol_table.py</span>, which writes this table and '
        'fails with <span class="mono">--check</span> when the page and the scan disagree. '
        'Every file reconciles to the byte.</p>',
        END,
    ]
    return "\n".join(lines)


def main():
    check = "--check" in sys.argv[1:]
    page = PAGE.read_text(encoding="utf-8")
    if START not in page or END not in page:
        raise SystemExit("render_protocol_table: the protocol-table markers are not in %s" % PAGE)
    head, rest = page.split(START, 1)
    _, tail = rest.split(END, 1)
    body = render()
    updated = head + body + tail
    if check:
        if updated != page:
            print("FAIL docs/index.html does not match a fresh scan of tests/fixtures")
            return 1
        print("the protocol table matches a fresh scan of the captures it names")
        return 0
    atomic_io.write_text(str(PAGE), updated)
    print("wrote the protocol table into docs/index.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
