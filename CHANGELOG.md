# Changelog

## Unreleased

- The console ships the engine beside itself: `scripts/sync_engine.py` copies `sakshi/` into
  `docs/engine/` and the page fetches `./engine/`, so a visitor runs the code in the commit
  that served the page. `scripts/check_engine_sync.py` fails on any byte of drift. `.nojekyll`
  at the root and in `docs/` so Pages serves `__init__.py` and `__main__.py`.
- The console loads its runtime on first use: 6.6 KB on load, 5,437 KB of Pyodide only when
  a visitor runs a scan, and 48 KB of engine from the page's own origin.
- The console takes the visitor's own capture: drop a `.pcap` or `.pcapng` (or choose a
  file) and the shipped package scans those bytes in the tab, with the report offered as a
  download. The two captures carried in the page are still there for a reader who has none.
- Modbus/TCP is parsed: unit id, function code, register address and value, writes
  separated from reads, exception responses. On a real 118-packet capture it moved 6.36% of
  the bytes from unread to inspected and the accounting still reconciled.
- S7comm is parsed: TPKT and COTP framing, PDU type and service, Read Var and Write Var
  items with area, data block and address, userdata function groups, PLC control PI
  services. On a real 93-packet Siemens capture a block download and a PLC control
  command moved 36.41% of the bytes from unread to inspected with the accounting still
  reconciled. A port-102 payload that is not S7 stays unread as s7_payload_not_decoded.
- `scripts/check_input_dependence.py` proves the result follows the input: three different
  captures must produce three different verdicts, and the console must accept a file.

## 0.1.0 - 2026-12-24

First release.

- `sakshi scan capture.pcap` writes a single self-contained HTML report and optional JSON.
- Byte accounting: every captured byte is header, inspected, encrypted or unread with a
  reason; the report reconciles the classes against the packet bytes and prints the delta.
- Parsers: Ethernet, VLAN, Linux cooked, raw IP, IPv4 with fragment reassembly, IPv6 with
  extension headers, TCP with stream reassembly and gap tracking, UDP, ICMP, GRE, ESP.
  DNS, TLS (SNI, ALPN, JA3, certificates), HTTP/1.x, FTP, SMTP, POP3, IMAP, Telnet, SNMP.
- Detectors: cleartext credentials, SNMP community strings, executables and archives over
  cleartext HTTP, DGA-like domains, DNS tunnelling shape, DNS failure bursts, beaconing with
  interval statistics, port scans and host sweeps, TLS to bare IPs, cleartext submissions.
- File carving with SHA-256 and MD5 for objects carried over cleartext HTTP.
- `sakshi coverage capture.pcap` prints only the accounting.
- No dependencies outside the Python standard library. Python 3.8 and newer.
