"""Link, network and transport decoding.

Every decoder returns how many bytes of the packet it consumed as headers and
hands the payload back. Bytes it cannot explain are recorded on the ledger
with a reason, never dropped.
"""

import struct

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_MPLS = 0x8847

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_GRE = 47
IPPROTO_ESP = 50
IPPROTO_AH = 51
IPPROTO_ICMPV6 = 58
IPPROTO_SCTP = 132

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


class Frame(object):
    """One decoded packet. Reused fields, no per-layer objects."""

    __slots__ = ("pkt", "link", "ethertype", "vlan", "ip_version", "src", "dst",
                 "proto", "ttl", "sport", "dport", "tcp_flags", "seq", "ack",
                 "payload", "payload_offset", "ip_total_len", "ip_id",
                 "frag_offset", "more_frags", "is_fragment", "note", "l4",
                 "frame_bytes", "padding_bytes", "header_bytes", "truncated")

    def __init__(self, pkt):
        self.pkt = pkt
        self.link = pkt.linktype
        self.ethertype = None
        self.vlan = None
        self.ip_version = 0
        self.src = None
        self.dst = None
        self.proto = None
        self.ttl = None
        self.sport = None
        self.dport = None
        self.tcp_flags = 0
        self.seq = 0
        self.ack = 0
        self.payload = b""
        self.payload_offset = 0
        self.ip_total_len = 0
        self.ip_id = None
        self.frag_offset = 0
        self.more_frags = False
        self.is_fragment = False
        self.note = None
        self.l4 = None
        self.frame_bytes = pkt.caplen
        self.padding_bytes = 0
        self.header_bytes = 0
        self.truncated = False

    def key(self):
        return (self.src, self.sport, self.dst, self.dport, self.proto)

    def __repr__(self):
        return "<Frame %s:%s -> %s:%s proto=%s len=%d>" % (
            self.src, self.sport, self.dst, self.dport, self.proto, self.frame_bytes)


def _ethertype_offset(linktype):
    if linktype == 1:      # Ethernet
        return 12
    if linktype == 113:    # Linux cooked capture v1
        return 14
    if linktype == 276:    # Linux cooked capture v2
        return 0
    if linktype == 0:      # BSD loopback
        return 0
    return None


def decode(pkt, ledger):
    """Decode one packet into a Frame, recording byte classes on the ledger."""
    f = Frame(pkt)
    data = pkt.data
    n = len(data)
    off = 0
    link = pkt.linktype

    if link == 1:  # Ethernet
        if n < 14:
            ledger.unread("header_truncated", n, "packet %d" % pkt.index)
            f.truncated = True
            return f
        etype = (data[12] << 8) | data[13]
        off = 14
        vlan = None
        while etype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ):
            if n < off + 4:
                ledger.add("header", off)
                ledger.unread("header_truncated", n - off, "packet %d" % pkt.index)
                return f
            vlan = ((data[off] << 8) | data[off + 1]) & 0x0FFF
            etype = (data[off + 2] << 8) | data[off + 3]
            off += 4
        f.vlan = vlan
        f.ethertype = etype
    elif link in (113,):
        if n < 16:
            ledger.unread("header_truncated", n, "packet %d" % pkt.index)
            return f
        etype = (data[14] << 8) | data[15]
        f.ethertype = etype
        off = 16
    elif link in (276,):
        if n < 20:
            ledger.unread("header_truncated", n, "packet %d" % pkt.index)
            return f
        etype = (data[0] << 8) | data[1]
        f.ethertype = etype
        off = 20
    elif link == 0:  # NULL/loopback: 4-byte family, host order
        if n < 4:
            ledger.unread("header_truncated", n, "packet %d" % pkt.index)
            return f
        fam = struct.unpack("<I", bytes(data[0:4]))[0]
        off = 4
        f.ethertype = ETHERTYPE_IPV6 if fam in (24, 28, 30) else ETHERTYPE_IPV4
    elif link in (12, 101, 228, 229):  # raw IP
        off = 0
        if n >= 1:
            version = data[0] >> 4
            f.ethertype = ETHERTYPE_IPV6 if version == 6 else ETHERTYPE_IPV4
    else:
        ledger.unread("unknown_link_type", n, "linktype %d" % link)
        f.note = "unsupported link type %d" % link
        return f

    if off > 0:
        ledger.add("header", off)

    if f.ethertype == ETHERTYPE_ARP:
        body = n - off
        ledger.add("inspected", min(body, 28))
        if body > 28:
            ledger.unread("app_payload_after_parse", body - 28, "packet %d arp trailer" % pkt.index)
        f.proto = "ARP"
        return f
    if f.ethertype == ETHERTYPE_MPLS:
        ledger.unread("unknown_ethertype", n - off, "packet %d MPLS" % pkt.index)
        f.note = "MPLS not parsed"
        return f
    if f.ethertype == ETHERTYPE_IPV4:
        _decode_ipv4(f, data, off, n, ledger)
        return f
    if f.ethertype == ETHERTYPE_IPV6:
        _decode_ipv6(f, data, off, n, ledger)
        return f

    ledger.unread("unknown_ethertype", n - off, "packet %d ethertype 0x%04x" % (pkt.index, f.ethertype or 0))
    f.note = "ethertype 0x%04x" % (f.ethertype or 0)
    return f


def _decode_ipv4(f, data, off, n, ledger):
    if n < off + 20:
        ledger.unread("header_truncated", n - off, "packet %d ipv4" % f.pkt.index)
        return
    vihl = data[off]
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or n < off + ihl:
        ledger.unread("header_truncated", max(0, n - off), "packet %d ipv4 ihl=%d" % (f.pkt.index, ihl))
        return
    ledger.add("header", ihl)
    total_len, ident, flags_frag, ttl, proto = struct.unpack(
        "!HHHBB", bytes(data[off + 2:off + 10]))
    f.ip_version = 4
    # ".".join(str(b) for b in ...) built a generator and four strings per address, twice per
    # packet: 79,273 joins on a 39,565-packet capture. One %-format does the same work in C.
    f.src = "%d.%d.%d.%d" % tuple(data[off + 12:off + 16])
    f.dst = "%d.%d.%d.%d" % tuple(data[off + 16:off + 20])
    f.ttl = ttl
    f.proto = proto
    f.ip_total_len = total_len
    f.ip_id = ident
    f.frag_offset = (flags_frag & 0x1FFF) * 8
    f.more_frags = bool(flags_frag & 0x2000)
    f.is_fragment = f.more_frags or f.frag_offset > 0
    avail = n - off - ihl
    declared = max(0, total_len - ihl)
    if declared > avail:
        # The capture is shorter than the IP header says; note the shortfall.
        f.truncated = True
        ledger.unread("capture_truncated", 0, "packet %d" % f.pkt.index)
    body_len = min(avail, declared) if declared else avail
    if avail > declared and declared:
        # Ethernet padding or trailer bytes: named, not silently dropped.
        pad = avail - declared
        f.padding_bytes = pad
        ledger.unread("ethernet_padding", pad, "packet %d" % f.pkt.index)
    payload_off = off + ihl
    if f.is_fragment:
        f.payload = data[payload_off:payload_off + body_len]
        f.payload_offset = payload_off
        return
    _decode_l4(f, data, payload_off, body_len, ledger)


def _decode_ipv6(f, data, off, n, ledger):
    if n < off + 40:
        ledger.unread("header_truncated", n - off, "packet %d ipv6" % f.pkt.index)
        return
    ledger.add("header", 40)
    payload_len = struct.unpack("!H", bytes(data[off + 4:off + 6]))[0]
    next_header = data[off + 6]
    f.ip_version = 6
    f.ttl = data[off + 7]
    src = bytes(data[off + 8:off + 24])
    dst = bytes(data[off + 24:off + 40])
    f.src = _fmt_v6(src)
    f.dst = _fmt_v6(dst)
    pos = off + 40
    end = min(n, off + 40 + payload_len) if payload_len else n
    hops = 0
    while next_header in (0, 43, 60, 51) and hops < 8:
        if end < pos + 2:
            ledger.unread("header_truncated", max(0, end - pos), "packet %d ipv6 ext" % f.pkt.index)
            return
        hdr_len = (data[pos + 1] + 1) * 8
        next_header = data[pos]
        ledger.add("header", min(hdr_len, max(0, end - pos)))
        pos += hdr_len
        hops += 1
    if next_header == 44:  # fragment header
        if end >= pos + 8:
            ledger.add("header", 8)
            frag_field = struct.unpack("!H", bytes(data[pos + 2:pos + 4]))[0]
            f.frag_offset = (frag_field & 0xFFF8)
            f.more_frags = bool(frag_field & 0x1)
            f.is_fragment = True
            next_header = data[pos]
            pos += 8
        else:
            ledger.unread("header_truncated", max(0, end - pos), "packet %d ipv6 frag" % f.pkt.index)
            return
    if next_header == IPPROTO_ESP:
        f.proto = IPPROTO_ESP
        ledger.unread_encrypted("esp_encrypted", max(0, end - pos), "packet %d" % f.pkt.index)
        return
    if hops >= 8:
        ledger.unread("unknown_ipv6_extension", max(0, end - pos), "packet %d" % f.pkt.index)
        f.proto = next_header
        return
    f.proto = next_header
    if f.is_fragment:
        f.payload = data[pos:end]
        f.payload_offset = pos
        return
    _decode_l4(f, data, pos, max(0, end - pos), ledger)


def _fmt_v6(raw):
    parts = ["%02x%02x" % (raw[i], raw[i + 1]) for i in range(0, 16, 2)]
    return ":".join(parts)


def _decode_l4(f, data, off, length, ledger):
    proto = f.proto
    if proto == IPPROTO_TCP:
        _decode_tcp(f, data, off, length, ledger)
    elif proto == IPPROTO_UDP:
        _decode_udp(f, data, off, length, ledger)
    elif proto in (IPPROTO_ICMP, IPPROTO_ICMPV6):
        f.l4 = "ICMP" if proto == IPPROTO_ICMP else "ICMPv6"
        hdr = 8
        if length < hdr:
            ledger.unread("header_truncated", length, "packet %d icmp" % f.pkt.index)
            return
        ledger.add("header", hdr)
        f.payload = data[off + hdr:off + length]
        f.payload_offset = off + hdr
        ledger.unread("icmp_data", length - hdr, "packet %d" % f.pkt.index)
    elif proto == IPPROTO_ESP:
        f.l4 = "ESP"
        ledger.unread_encrypted("esp_encrypted", length, "packet %d" % f.pkt.index)
    elif proto == IPPROTO_GRE:
        f.l4 = "GRE"
        if length < 4:
            ledger.unread("header_truncated", length, "packet %d gre" % f.pkt.index)
            return
        flags = struct.unpack("!H", bytes(data[off:off + 2]))[0]
        gproto = struct.unpack("!H", bytes(data[off + 2:off + 4]))[0]
        hdr = 4
        if flags & 0x8000:
            hdr += 4
        if flags & 0x2000:
            hdr += 4
        if flags & 0x1000:
            hdr += 4
        ledger.add("header", min(hdr, length))
        if gproto in (ETHERTYPE_IPV4, ETHERTYPE_IPV6) and length > hdr:
            # Transparently decoded GRE: keep the inner packet's identity.
            inner = Frame(f.pkt)
            inner.src, inner.dst = f.src, f.dst
            if gproto == ETHERTYPE_IPV4:
                _decode_ipv4(inner, data, off + hdr, length, ledger)
            else:
                _decode_ipv6(inner, data, off + hdr, length, ledger)
            f.l4 = "GRE"
            f.note = "GRE carrying IPv%d" % inner.ip_version
            f.payload = b""
            return
        ledger.unread("unknown_ip_protocol", length - hdr, "packet %d gre proto 0x%04x" % (f.pkt.index, gproto))
    else:
        f.l4 = "IP-%d" % proto
        ledger.unread("unknown_ip_protocol", length, "packet %d ip proto %d" % (f.pkt.index, proto))


def _decode_tcp(f, data, off, length, ledger):
    if length < 20:
        ledger.unread("header_truncated", length, "packet %d tcp" % f.pkt.index)
        return
    sport, dport, seq, ack = struct.unpack("!HHII", bytes(data[off:off + 12]))
    data_off = (data[off + 12] >> 4) * 4
    flags = data[off + 13]
    if data_off < 20 or data_off > length:
        ledger.unread("header_truncated", length, "packet %d tcp doff=%d" % (f.pkt.index, data_off))
        return
    ledger.add("header", data_off)
    f.l4 = "TCP"
    f.sport, f.dport, f.seq, f.ack, f.tcp_flags = sport, dport, seq, ack, flags
    f.payload = data[off + data_off:off + length]
    f.payload_offset = off + data_off


def _decode_udp(f, data, off, length, ledger):
    if length < 8:
        ledger.unread("header_truncated", length, "packet %d udp" % f.pkt.index)
        return
    sport, dport, ulen = struct.unpack("!HHH", bytes(data[off:off + 6]))
    ledger.add("header", 8)
    f.l4 = "UDP"
    f.sport, f.dport = sport, dport
    body = length - 8
    if ulen and ulen - 8 < body:
        body = max(0, ulen - 8)
    f.payload = data[off + 8:off + 8 + body]
    f.payload_offset = off + 8
    if ulen - 8 > body:
        ledger.unread("capture_truncated", 0, "packet %d udp short" % f.pkt.index)
