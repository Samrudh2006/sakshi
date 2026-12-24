#!/usr/bin/env python3
"""A baseline flow extractor, the shape of the script most people write.

It reads a capture with scapy and reports TCP/UDP conversations. It does not
account for bytes it cannot parse: that is the point of the comparison.
"""

import sys
from collections import defaultdict

try:
    from scapy.all import PcapReader
except Exception as exc:  # pragma: no cover
    print("scapy not available: %s" % exc, file=sys.stderr)
    raise SystemExit(2)


def main(path):
    flows = defaultdict(lambda: {"packets": 0, "bytes": 0})
    packets = 0
    unknown = 0
    for pkt in PcapReader(path):
        packets += 1
        ip = pkt.getlayer("IP")
        if ip is None:
            unknown += 1
            continue
        layer = pkt.getlayer("TCP") or pkt.getlayer("UDP")
        if layer is None:
            unknown += 1
            continue
        key = (ip.src, layer.sport, ip.dst, layer.dport, "TCP" if pkt.haslayer("TCP") else "UDP")
        flows[key]["packets"] += 1
        flows[key]["bytes"] += len(pkt)
    return flows, packets, unknown


if __name__ == "__main__":
    flows, packets, unknown = main(sys.argv[1])
    print("packets %d, conversations %d, packets with no IP/TCP/UDP layer %d"
          % (packets, len(flows), unknown))
    for key, value in sorted(flows.items(), key=lambda kv: -kv[1]["bytes"])[:10]:
        print("  %s:%s -> %s:%s %s  %d pkts %d bytes"
              % (key[0], key[1], key[2], key[3], key[4], value["packets"], value["bytes"]))
