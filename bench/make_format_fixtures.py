#!/usr/bin/env python3
"""Write one small capture per container, link type and network layer the page claims.

The page says sakshi reads pcap (microsecond and nanosecond, both endiannesses) and
pcapng (EPB, SPB, multiple interfaces), the link types Ethernet, VLAN/QinQ, Linux
cooked v1 and v2, BSD loopback and raw IP, and IPv4 with fragments, IPv6 with
extension headers, GRE, ESP and ICMPv6. Every one of those was a sentence with no
artefact behind it: the corpus is real traffic, which happens to exercise Ethernet
and IPv4 and none of the rest.

This generates a two-packet capture for each claim, byte by byte, into
tests/fixtures/formats/. tests/test_formats.py parses each one and asserts the
container, the link type and the reconciliation, so the claim is measured rather than
asserted. Run this after changing the claim, never by hand.

    python3 bench/make_format_fixtures.py
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "tests", "fixtures", "formats")

# ---------------------------------------------------------------- packet bodies
def ipv4(proto, payload, src="10.0.0.1", dst="10.0.0.2", ident=1, frag=0, total=None):
    total = total if total is not None else 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, frag, 64, proto, 0,
                      bytes(int(x) for x in src.split(".")),
                      bytes(int(x) for x in dst.split(".")))
    return hdr + payload


def ipv6(next_header, payload, src=b"\x20\x01" + b"\x00" * 13 + b"\x01",
         dst=b"\x20\x01" + b"\x00" * 13 + b"\x02"):
    return struct.pack("!IHBB", 0x60000000, len(payload), next_header, 64) + src + dst + payload


def udp(payload, sport=40000, dport=40001):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(payload=b"", sport=40000, dport=80):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 8192, 0, 0) + payload


def ethernet(payload, ethertype=0x0800):
    return b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ethertype) + payload


def vlan(payload, outer=0x8100, vid=100, inner=0x0800):
    return (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
            + struct.pack("!H", outer) + struct.pack("!H", vid) + struct.pack("!H", inner) + payload)


def qinq(payload, vid=100, inner_vid=200):
    return (b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
            + struct.pack("!H", 0x88A8) + struct.pack("!H", vid)
            + struct.pack("!H", 0x8100) + struct.pack("!H", inner_vid)
            + struct.pack("!H", 0x0800) + payload)


def linux_sll(payload, protocol=0x0800):
    return struct.pack("!HHH", 0, 1, 6) + b"\x02\x00\x00\x00\x00\x01\x00\x00" + struct.pack("!H", protocol) + payload


def linux_sll2(payload, protocol=0x0800):
    return (struct.pack("!HHIHBB", protocol, 0, 2, 1, 0, 6)
            + b"\x02\x00\x00\x00\x00\x01\x00\x00" + payload)


def loopback(payload, family=2):
    return struct.pack("<I", family) + payload


# ---------------------------------------------------------------- containers
def write_pcap(path, frames, linktype, nano=False, big_endian=False):
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = [struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, 262144, linktype)]
    for i, frame in enumerate(frames):
        sec = 1700000000 + i
        frac = 123456789 if nano else 123456
        out.append(struct.pack(e + "IIII", sec, frac, len(frame), len(frame)))
        out.append(frame)
    # atomic-exempt: builds a fixture by hand
    with open(path, "wb") as fh:
        fh.write(b"".join(out))


def _ng_block(btype, body):
    total = 12 + len(body)
    pad = (-len(body)) % 4
    return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)


def write_pcapng(path, interfaces, packets, spb=False):
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    out = [_ng_block(0x0A0D0D0A, shb_body)]
    for linktype, snaplen in interfaces:
        out.append(_ng_block(1, struct.pack("<HHI", linktype, 0, snaplen)))
    for iface, frame in packets:
        if spb:
            out.append(_ng_block(3, struct.pack("<I", len(frame)) + frame))
        else:
            body = (struct.pack("<IIIII", iface, 0, 1700000000, len(frame), len(frame))
                    + frame)
            out.append(_ng_block(6, body))
    # atomic-exempt: builds a fixture by hand
    with open(path, "wb") as fh:
        fh.write(b"".join(out))


# ---------------------------------------------------------------- the claims
def build():
    os.makedirs(OUT, exist_ok=True)
    made = []

    http = ethernet(ipv4(6, tcp(b"GET / HTTP/1.0\r\n\r\n")))
    frames = [http, http]

    for name, kw in (("pcap-us-le", {}),
                     ("pcap-us-be", {"big_endian": True}),
                     ("pcap-ns-le", {"nano": True}),
                     ("pcap-ns-be", {"nano": True, "big_endian": True})):
        p = os.path.join(OUT, name + ".pcap")
        write_pcap(p, frames, 1, **kw)
        made.append((name + ".pcap", kw))

    p = os.path.join(OUT, "pcapng-epb.pcapng")
    write_pcapng(p, [(1, 262144)], [(0, http), (0, http)])
    made.append(("pcapng-epb.pcapng", {"blocks": "EPB"}))

    p = os.path.join(OUT, "pcapng-spb.pcapng")
    write_pcapng(p, [(1, 262144)], [(0, http), (0, http)], spb=True)
    made.append(("pcapng-spb.pcapng", {"blocks": "SPB"}))

    p = os.path.join(OUT, "pcapng-two-interfaces.pcapng")
    write_pcapng(p, [(1, 262144), (101, 262144)], [(0, http), (1, ipv4(17, udp(b"x")))])
    made.append(("pcapng-two-interfaces.pcapng", {"interfaces": 2}))

    link_cases = {
        "vlan": (vlan(ipv4(6, tcp())), 1),
        "qinq": (qinq(ipv4(6, tcp())), 1),
        "linux-sll": (linux_sll(ipv4(6, tcp())), 113),
        "linux-sll2": (linux_sll2(ipv4(6, tcp())), 276),
        "loopback": (loopback(ipv4(6, tcp())), 0),
        "raw-ip": (ipv4(6, tcp()), 101),
    }
    for name, (frame, linktype) in link_cases.items():
        p = os.path.join(OUT, name + ".pcap")
        write_pcap(p, [frame, frame], linktype)
        made.append((name + ".pcap", {"linktype": linktype}))

    hop_by_hop = struct.pack("!BB", 17, 0) + b"\x01\x04\x00\x00\x00\x00"   # padN
    net_cases = {
        "ipv6-ext-header": ethernet(ipv6(0, hop_by_hop + udp(b"x")), 0x86DD),
        "ipv6-icmpv6": ethernet(ipv6(58, struct.pack("!BBHHH", 128, 0, 0, 1, 1)), 0x86DD),
        "gre": ethernet(ipv4(47, struct.pack("!HH", 0, 0x0800) + ipv4(17, udp(b"x")))),
        "esp": ethernet(ipv4(50, b"\x00\x00\x00\x01" + b"\x11" * 40)),
    }
    for name, frame in net_cases.items():
        p = os.path.join(OUT, name + ".pcap")
        write_pcap(p, [frame, frame], 1)
        made.append((name + ".pcap", {}))

    frag_payload = b"A" * 24
    frag1 = ethernet(ipv4(17, frag_payload[:16], ident=7, frag=0x2000, total=20 + 24))
    frag2 = ethernet(ipv4(17, frag_payload[16:], ident=7, frag=0x0002, total=20 + 8))
    p = os.path.join(OUT, "ipv4-fragments.pcap")
    write_pcap(p, [frag1, frag2], 1)
    made.append(("ipv4-fragments.pcap", {"fragments": 2}))
    return made


def main():
    made = build()
    print("wrote %d fixture(s) to %s" % (len(made), OUT))
    for name, meta in made:
        size = os.path.getsize(os.path.join(OUT, name))
        print("  %-28s %5d bytes  %s" % (name, size, meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
