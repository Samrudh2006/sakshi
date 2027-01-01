#!/usr/bin/env python3
"""Sakshi against the tool anyone can run today, on the same bytes.

The claim this measures is narrow: sakshi classifies every captured byte and names the ones it could
not read, and it cites the packets behind each finding. The peer is scapy, which is not the category
leader and is not presented as one - it is what a stranger with Python and no Docker already has.
Zeek and tshark are the leaders; neither is installed here and neither can be (no root), so the
method note carries the commands a reader runs on a machine that has them, run once here to record
that they answer "command not found".

Two things this file is careful about, because both flatter the wrong side:

  * the page cache. The first read of a capture is the disk, not the tool. Every timing here is taken
    after one discarded pass, and the note says so.
  * the file framing. sum(len(packet)) is smaller than the file by the pcap record headers - 24 bytes
    of global header plus 16 per packet. Subtracting nothing and calling the remainder "bytes the
    peer could not read" turns file framing into a gap, which is not a measurement of anything. The
    framing is computed and reported separately.

    python3 bench/compare.py --captures /tmp/caps
    python3 bench/compare.py --captures /tmp/caps --only 2026-08-10 --json out.json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "bench", "captures.json")

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import atomic_io  # noqa: E402  a killed run must not leave a prefix of the results file


def manifest() -> list:
    with open(MANIFEST, encoding="utf-8") as handle:
        return json.load(handle)["captures"]


def warm(path: str) -> None:
    """Read the file once so the timings measure the tools and not the disk."""
    with open(path, "rb") as handle:
        while handle.read(1 << 20):
            pass


def peer(path: str) -> dict:
    """scapy: what it reads, how fast, and what it says about what it did not interpret."""
    from scapy.layers.l2 import Ether
    from scapy.layers.inet import IP
    from scapy.utils import PcapReader, RawPcapReader, rdpcap

    raw_pass = 0
    with RawPcapReader(path) as reader:      # discarded: warms scapy's own path too
        for _ in reader:
            raw_pass += 1

    def raw_read():
        started = time.time()
        packets = 0
        with RawPcapReader(path) as reader:
            for _ in reader:
                packets += 1
        return packets, (time.time() - started) * 1000

    packets, read_ms = raw_read()
    packets, read_ms = raw_read()          # second pass: the first one pays for the cache

    started = time.time()
    parsed = rdpcap(path)
    rdpcap_ms = (time.time() - started) * 1000
    started = time.time()
    parsed = rdpcap(path)
    rdpcap_ms = (time.time() - started) * 1000

    # scapy at its best: the link layer named explicitly, because rdpcap on these files falls back
    # to raw records and parses nothing. Both numbers are published, in two named columns, because
    # they answer different questions and deleting the worse one would be the soft comparison in
    # reverse.
    def ether_pass():
        started = time.time()
        to_ip = 0
        count = 0
        # The link layer is not always Ethernet, and guessing it is worse than not measuring: a
        # bare IP(raw) call parses almost any bytes into something IP-shaped, which turned a real
        # 3.0% into a false 100.0% on the BACnet/MS-TP mix before this was fixed. The pcap header
        # says which dissector applies, so it is read rather than assumed.
        with RawPcapReader(path) as reader:
            linktype = getattr(reader, "linktype", None)
            dissector = {1: Ether, 101: IP, 228: IP, 12: IP}.get(linktype)
            for raw, _meta in reader:
                count += 1
                if dissector is None:
                    continue
                frame = dissector(raw)
                if IP in frame:
                    to_ip += 1
        return to_ip, count, (time.time() - started) * 1000, linktype

    to_ip, count, ether_ms, linktype = ether_pass()
    to_ip, count, ether_ms, linktype = ether_pass()

    layers = {}
    packet_bytes = 0
    for packet in parsed:
        packet_bytes += len(packet)
        node = packet
        seen = set()
        while node is not None:
            name = node.__class__.__name__
            if name not in seen:
                seen.add(name)
                layers[name] = layers.get(name, 0) + 1
            node = node.payload if node.payload else None
    return {
        "version": __import__("scapy").__version__,
        "packets": packets,
        "read_ms": round(read_ms, 1),
        "rdpcap_ms": round(rdpcap_ms, 1),
        "ether_ms": round(ether_ms, 1),
        "linktype": linktype,
        "ether_to_ip": to_ip,
        "ether_packets": count,
        "dissect_ms": round(rdpcap_ms, 1),
        "packet_bytes": packet_bytes,
        "layers": dict(sorted(layers.items(), key=lambda kv: -kv[1])[:8]),
        "semantic_accounting": "none: it reports what it parsed, not what it could not interpret",
    }


def sakshi(path: str, out: str) -> dict:
    """sakshi: the scan, the coverage, and what it names as unread."""
    # Twice, and the second one counts: the first subprocess pays interpreter start-up, which is a
    # real effect and would understate every other row if it were published as this tool's time.
    for _ in range(2):
        started = time.time()
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan", path, "--json", out, "-q"],
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
        scan_ms = (time.time() - started) * 1000
    if result.returncode != 0:
        return {"error": (result.stdout or "") + (result.stderr or ""), "scan_ms": round(scan_ms, 1)}
    with open(out, encoding="utf-8") as handle:
        report = json.load(handle)
    coverage = report.get("coverage", {})
    classes = coverage.get("classes", {})
    findings = report.get("findings", [])
    severity = {}
    for finding in findings:
        severity[finding.get("severity", "?")] = severity.get(finding.get("severity", "?"), 0) + 1
    return {
        "scan_ms": round(scan_ms, 1),
        "packets": report.get("summary", {}).get("packets"),
        "reconciled": coverage.get("reconciled"),
        "classes": {name: {"bytes": data.get("bytes"), "percent": data.get("percent")}
                    for name, data in classes.items()},
        "unread_reasons": len(coverage.get("reasons", [])),
        "unread_named": sum(1 for r in coverage.get("reasons", []) if r.get("reason")),
        "findings": len(findings),
        "severity": severity,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="sakshi against scapy, same bytes")
    parser.add_argument("--captures", required=True, help="directory holding the fetched captures")
    parser.add_argument("--only", default="", help="only captures whose name contains this")
    parser.add_argument("--json", default="", help="write the full result here")
    parser.add_argument("--limit", type=int, default=0, help="stop after this many captures")
    args = parser.parse_args(argv)

    rows = []
    for entry in manifest():
        name = entry["file"]
        if args.only and args.only not in name:
            continue
        path = os.path.join(args.captures, name)
        if not os.path.exists(path):
            print("SKIP %s: not fetched" % name)
            continue
        warm(path)
        size = os.path.getsize(path)
        row = {"file": name, "label": entry.get("label"), "file_bytes": size}
        row["peer"] = peer(path)
        row["sakshi"] = sakshi(path, "/tmp/compare-%d.json" % len(rows))
        # The pcap framing is the difference between the file and the packets in it. Reported, not
        # counted against either tool.
        framing = size - row["peer"]["packet_bytes"]
        row["file_framing_bytes"] = framing
        row["file_framing_expected"] = 24 + 16 * row["peer"]["packets"]
        rows.append(row)
        peer_row = row["peer"]
        ours_row = row["sakshi"]
        unread = (ours_row.get("classes", {}).get("unread", {}) or {}).get("percent")
        print("%-58s %8d B  sakshi %5.0f ms  %2d finding(s)  unread %5s%%  |  scapy read %5.1f ms  "
              "dissect %5.1f ms  framing %d B"
              % (name[:58], size, ours_row.get("scan_ms", 0), ours_row.get("findings", 0), unread,
                 peer_row["read_ms"], peer_row["dissect_ms"], framing))
        if args.limit and len(rows) >= args.limit:
            break

    if args.json:
        atomic_io.write_json(args.json, {"rows": rows}, indent=1)
        print("wrote %s: %d row(s)" % (args.json, len(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
