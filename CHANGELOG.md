# Changelog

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
