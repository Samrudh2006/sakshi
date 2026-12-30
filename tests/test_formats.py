"""Every container, link type and network layer the page claims, parsed from a fixture.

The page says sakshi reads pcap (microsecond and nanosecond, both endiannesses) and
pcapng (EPB, SPB, multiple interfaces), the link types Ethernet, VLAN/QinQ, Linux cooked
v1 and v2, BSD loopback and raw IP, and IPv4 fragments, IPv6 with extension headers,
GRE, ESP and ICMPv6. Before this test every one of those was a sentence with nothing
behind it: the real corpus exercises Ethernet and IPv4 and none of the rest.

bench/make_format_fixtures.py generates the files; this parses each one and asserts the
container, the link type, the packet count and the byte reconciliation, plus the one
property that makes each case meaningful (ESP counted as encrypted by design, fragments
reassembling without a failure).
"""
import os
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi.analyzer import Analysis      # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "formats"

# name: (container, link types seen, packets)
CASES = {
    "pcap-us-le.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "pcap-us-be.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "pcap-ns-le.pcap": ("pcap (nanosecond)", "ETHERNET", 2),
    "pcap-ns-be.pcap": ("pcap (nanosecond)", "ETHERNET", 2),
    "pcapng-epb.pcapng": ("pcapng", "ETHERNET", 2),
    "pcapng-spb.pcapng": ("pcapng", "ETHERNET", 2),
    "pcapng-two-interfaces.pcapng": ("pcapng", "ETHERNET,RAW_IP_ALT", 2),
    "vlan.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "qinq.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "linux-sll.pcap": ("pcap (microsecond)", "LINUX_SLL", 2),
    "linux-sll2.pcap": ("pcap (microsecond)", "LINUX_SLL2", 2),
    "loopback.pcap": ("pcap (microsecond)", "NULL", 2),
    "raw-ip.pcap": ("pcap (microsecond)", "RAW_IP_ALT", 2),
    "ipv6-ext-header.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "ipv6-icmpv6.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "gre.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "esp.pcap": ("pcap (microsecond)", "ETHERNET", 2),
    "ipv4-fragments.pcap": ("pcap (microsecond)", "ETHERNET", 2),
}


class FormatFixtureTests(unittest.TestCase):
    def test_every_claimed_format_has_a_fixture(self):
        on_disk = {p.name for p in FIXTURES.glob("*") if p.is_file()}
        self.assertEqual(sorted(on_disk), sorted(CASES),
                         "bench/make_format_fixtures.py and this test disagree about "
                         "which formats are claimed")

    def test_each_fixture_parses_as_the_container_and_link_type_it_claims(self):
        for name, (container, linktypes, packets) in sorted(CASES.items()):
            with self.subTest(fixture=name):
                a = Analysis(str(FIXTURES / name)).run()
                stats = a.stats
                self.assertEqual(stats.format, container)
                self.assertEqual(",".join(sorted(stats.to_dict()["linktypes"])),
                                 ",".join(sorted(linktypes.split(","))))
                self.assertEqual(stats.packets, packets)
                self.assertEqual(stats.reconciliation_delta(), 0,
                                 "the fixture does not reconcile to the byte")

    def test_esp_is_counted_as_encrypted_by_design(self):
        a = Analysis(str(FIXTURES / "esp.pcap")).run()
        classes = a.ledger.to_dict(a.stats.packet_bytes)["classes"]
        self.assertGreater(classes["encrypted"]["bytes"], 0,
                           "ESP payload must be counted as encrypted, not as inspected")

    def test_ipv4_fragments_reassemble_without_a_failure(self):
        a = Analysis(str(FIXTURES / "ipv4-fragments.pcap")).run()
        self.assertEqual(len(a.fragment_failures), 0)

    def test_a_two_interface_pcapng_names_both_link_types(self):
        a = Analysis(str(FIXTURES / "pcapng-two-interfaces.pcapng")).run()
        self.assertEqual(len(a.stats.interfaces), 2)


if __name__ == "__main__":
    unittest.main()


class PcapngUnknownBlockTests(unittest.TestCase):
    """A pcapng block the reader does not know must be counted once, and named.

    Decryption-secrets blocks (type 0x0000000A) are standard, and the page says they are not
    read. They were also counted twice - once as an unknown block, once as container bytes -
    so a file with one reconciled to 35 bytes more than it held, which is the one number this
    tool asks a reader to trust.
    """

    def build(self):
        import struct
        import tempfile

        def block(btype, body):
            total = 12 + len(body)
            return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

        shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = block(1, struct.pack("<HHI", 1, 0, 0))
        eth = bytes.fromhex("00112233445566778899aabb0800")
        ip = (bytes.fromhex("45000030") + b"\x00" * 6 + b"\x40\x11" + b"\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        udp = struct.pack(">HHHH", 5000, 443, 28, 0)
        payload = b"\xc0" + b"\x00" * 19
        pkt = eth + ip + udp + payload
        epb = block(6, struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + pkt
                    + b"\x00" * ((4 - len(pkt) % 4) % 4))
        secrets = block(0x0000000A, b"\x00" * 8 + b"TLS_KEY_LOG" + b"\x00" * 4)
        path = os.path.join(tempfile.mkdtemp(), "secrets.pcapng")
        with open(path, "wb") as fh:
            fh.write(shb + idb + epb + secrets)
        return path

    def test_a_decryption_secrets_block_reconciles_and_is_named(self):
        a = Analysis(self.build()).run()
        stats = a.stats
        self.assertEqual(stats.packets, 1)
        self.assertEqual(stats.reconciliation_delta(), 0,
                         "every byte of a file with an unknown block must still reconcile")
        self.assertGreater(stats.unknown_block_bytes, 0)
        self.assertTrue(any("0x0000000a" in reason for _offset, reason, _lost in stats.errors),
                        "the skipped block must be named in the errors")


class QuicStaysOpaqueTests(unittest.TestCase):
    """The page says QUIC initial packets are counted as encrypted, named, and not inspected.

    That is a claim about the coverage line, so it needs a packet. This builds a UDP/443
    frame carrying a QUIC long-header initial and asserts the payload lands in the encrypted
    class rather than the unread one, that a quic session is recorded, and that the file still
    reconciles - the three things the sentence promises.
    """

    def build(self):
        import struct
        import tempfile

        def pcap(pkt):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt

        eth = bytes.fromhex("00112233445566778899aabb0800")
        quic = b"\xc3\x00\x00\x00\x01\x08" + b"\x00" * 8 + b"\x00\x04\x00" + b"\x00" * (1200 - 17)
        udp = struct.pack(">HHHH", 5000, 443, 8 + len(quic), 0)
        total = 20 + len(udp) + len(quic)
        ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x11\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        path = os.path.join(tempfile.mkdtemp(), "quic.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap(eth + ip + udp + quic))
        return path

    def udp(self, payload):
        import struct
        import tempfile

        def pcap(pkt):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt

        eth = bytes.fromhex("00112233445566778899aabb0800")
        udp = struct.pack(">HHHH", 40000, 443, 8 + len(payload), 0)
        total = 20 + len(udp) + len(payload)
        ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x11\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        path = os.path.join(tempfile.mkdtemp(), "udp.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap(eth + ip + udp + payload))
        return path

    def classes_for(self, payload):
        a = Analysis(self.udp(payload)).run()
        return a, a.ledger.to_dict(a.stats.packet_bytes)["classes"]

    def test_cleartext_text_on_udp_443_is_not_called_encrypted(self):
        """The old sniff was "first byte has 0x40 set", which every ASCII byte from '@' up
        satisfies - so a plain text payload on UDP/443 was counted encrypted and named QUIC."""
        payload = b"GET / HTTP/1.1\r\nHost: example\r\n\r\n"
        a, classes = self.classes_for(payload)
        self.assertEqual(classes["encrypted"]["bytes"], 0,
                         "text on 443 must not be counted as encrypted QUIC")
        self.assertEqual(classes["unread"]["bytes"], len(payload))
        self.assertFalse([s for s in a.tls if s.get("kind") == "quic"])

    def test_quic_versions_1_and_2_are_recognised(self):
        for version in (b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf"):
            with self.subTest(version=version.hex()):
                payload = b"\xc3" + version + b"\x08" + b"\x00" * 8 + b"\x00\x04\x00" + b"\x00" * 1183
                a, classes = self.classes_for(payload)
                self.assertEqual(classes["encrypted"]["bytes"], 1200)
                self.assertTrue([s for s in a.tls if s.get("kind") == "quic"])

    def test_a_long_header_with_an_unknown_version_is_not_quic(self):
        payload = b"\xc1\x12\x34\x56\x78\x08" + b"\x00" * 8 + b"\x00\x04\x00" + b"\x00" * 1183
        _a, classes = self.classes_for(payload)
        self.assertEqual(classes["encrypted"]["bytes"], 0)
        self.assertEqual(classes["unread"]["bytes"], 1200)

    def test_a_binary_short_header_is_still_quic(self):
        payload = b"\x41" + b"\x3c\x9a\x11\x22\x33\x44\x55\x66" + b"\x00" * 40
        a, classes = self.classes_for(payload)
        self.assertEqual(classes["encrypted"]["bytes"], 49)
        self.assertTrue([s for s in a.tls if s.get("kind") == "quic"])

    def test_a_quic_initial_is_encrypted_not_unread(self):
        a = Analysis(self.build()).run()
        classes = a.ledger.to_dict(a.stats.packet_bytes)["classes"]
        self.assertEqual(classes["encrypted"]["bytes"], 1200)
        self.assertEqual(classes["unread"]["bytes"], 0,
                         "QUIC is opaque by design, not unread: the page says so")
        self.assertTrue(any(s.get("kind") == "quic" for s in a.tls),
                        "the session must be named, not just counted")
        self.assertEqual(a.stats.reconciliation_delta(), 0)


class CleartextOnATlsPortTests(unittest.TestCase):
    """Cleartext HTTP on 443 must be read, not left unread because of the port.

    The stream classifier checked the TLS ports before the HTTP signature, so a plain HTTP
    request on 443 - a misconfigured server, or a tunnel dressed as HTTPS - was handed to the
    TLS parser, failed it, and landed in the unread column with no_parser_for_tcp_stream.
    A signature beats a port; the port is only a hint when the bytes say nothing.
    """

    def capture(self, payload, dport):
        import struct
        import tempfile

        def pcap(pkt):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt

        eth = bytes.fromhex("00112233445566778899aabb0800")
        tcp = struct.pack(">HHIIHHHH", 40000, dport, 1, 0, 0x5018, 65535, 0, 0)
        total = 20 + len(tcp) + len(payload)
        ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x06\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        path = os.path.join(tempfile.mkdtemp(), "stream.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap(eth + ip + tcp + payload))
        return path

    def test_http_on_443_is_read_as_http(self):
        request = b"GET /admin HTTP/1.1\r\nHost: example.test\r\n\r\n"
        for port in (443, 8443):
            with self.subTest(port=port):
                a = Analysis(self.capture(request, port)).run()
                classes = a.ledger.to_dict(a.stats.packet_bytes)["classes"]
                self.assertEqual(len(a.http), 1, "cleartext HTTP on %d must be read" % port)
                self.assertGreater(classes["inspected"]["bytes"], 0)
                self.assertEqual(classes["unread"]["bytes"], 0)

    def test_a_tls_handshake_on_443_is_still_tls(self):
        hello = b"\x16\x03\x01\x00\x50" + b"\x00" * 80
        a = Analysis(self.capture(hello, 443)).run()
        self.assertEqual(len(a.http), 0)
        self.assertTrue([s for s in a.tls if s.get("kind") == "tls"])


class SshOnAnyPortTests(unittest.TestCase):
    """An SSH banner on 443 is SSH, not a TLS stream that failed to parse.

    Same fault as cleartext HTTP on 443: the port was checked before the signature, so an SSH
    session moved onto 443 - a real way to get out through a firewall - landed in the unread
    column. A banner that starts with SSH- is not ambiguous.
    """

    def capture(self, payload, dport):
        import struct
        import tempfile

        def pcap(pkt):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt

        eth = bytes.fromhex("00112233445566778899aabb0800")
        tcp = struct.pack(">HHIIHHHH", 40000, dport, 1, 0, 0x5018, 65535, 0, 0)
        total = 20 + len(tcp) + len(payload)
        ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x06\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        path = os.path.join(tempfile.mkdtemp(), "ssh.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap(eth + ip + tcp + payload))
        return path

    def test_an_ssh_banner_on_443_is_read(self):
        banner = b"SSH-2.0-OpenSSH_9.6\r\n"
        for port in (22, 443, 2222):
            with self.subTest(port=port):
                a = Analysis(self.capture(banner, port)).run()
                classes = a.ledger.to_dict(a.stats.packet_bytes)["classes"]
                self.assertEqual(classes["unread"]["bytes"], 0,
                                 "an SSH banner on %d must be read, not left unread" % port)
                self.assertEqual(classes["inspected"]["bytes"], len(banner))


class ProtocolOnAForeignPortTests(unittest.TestCase):
    """A protocol must be found by its signature, not by the port it usually uses.

    Three bugs in this repository came from a port or one header bit deciding what bytes are
    (QUIC by a bit, cleartext HTTP on 443, SSH on 443). The industrial parsers accept a
    signature on any port, but "already" is a claim about the code, so this moves a real
    capture onto a different port and checks that nothing changes: the same PDUs, the same
    writes, the same exceptions, the same DNP3 control operations.

    Diagnostics (function 8), Report Server ID (function 17) and exception responses (the
    request's function code with the high bit set) used to be accepted only because of the
    port, so a foreign-port capture silently lost them. They are now accepted by their own
    structure - sub-function, byte count and exception code checked against the length field -
    and both ports give 45 PDUs with 14 exceptions. Before the exception rule, a faithful
    port move gave 34 PDUs with 4 exceptions.
    """

    CAPTURES = ROOT / "tests" / "fixtures"

    def rewrite_port(self, name, original_port, new_port=12345):
        """Move a capture onto another port the way a real deployment would.

        The protocol's own port is changed in both directions - the client's destination and
        the server's source - because that is what moving a service means. Rewriting only the
        destination leaves a capture where the server answers from the old port, and rewriting
        every destination also rewrites the client's ephemeral port; both produce numbers that
        belong to the rewrite rather than to the tool. The count of moved packets is asserted so
        a comparison cannot pass because nothing happened.
        """
        import struct
        import tempfile

        data = bytearray((self.CAPTURES / name).read_bytes())
        self.assertEqual(bytes(data[:4]), bytes.fromhex("d4c3b2a1"), "expected a pcap fixture")
        offset = 24
        moved = 0
        while offset + 16 <= len(data):
            incl_len = struct.unpack("<I", data[offset + 8:offset + 12])[0]
            packet = offset + 16
            ip = packet + 14
            ihl = (data[ip] & 0x0F) * 4
            if data[ip + 9] == 6:
                tcp = ip + ihl
                sport, dport = struct.unpack(">HH", data[tcp:tcp + 4])
                if dport == original_port:
                    data[tcp + 2:tcp + 4] = struct.pack(">H", new_port)
                    moved += 1
                elif sport == original_port:
                    data[tcp:tcp + 2] = struct.pack(">H", new_port)
                    moved += 1
            offset = packet + incl_len
        self.assertGreater(moved, 0, "the rewrite must have moved packets in %s" % name)
        path = os.path.join(tempfile.mkdtemp(), "moved.pcap")
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        return path

    def test_every_modbus_pdu_survives_a_port_change(self):
        def profile(path):
            a = Analysis(path).run()
            return (len(a.modbus),
                    sum(1 for e in a.modbus if e["kind"] == "write"),
                    sum(1 for e in a.modbus if e["kind"] == "exception"),
                    sum(1 for e in a.modbus if e.get("function") == 8),
                    sum(1 for e in a.modbus if e.get("function") == 17))

        original = profile(str(self.CAPTURES / "modbus-write.pcap"))
        moved = profile(self.rewrite_port("modbus-write.pcap", 502))
        self.assertEqual(moved, original,
                         "the same PDUs, diagnostics included, must be found on any port")
        self.assertGreater(original[3], 0, "the capture must contain diagnostics frames")
        self.assertGreater(original[0], 40)

    def test_dnp3_control_operations_survive_a_port_change(self):
        def ops(path):
            return sum(1 for e in Analysis(path).run().dnp3 if e.get("control_operation"))

        original = ops(str(self.CAPTURES / "dnp3-select-operate.pcap"))
        moved = ops(self.rewrite_port("dnp3-select-operate.pcap", 20000))
        self.assertEqual(moved, original, "a DNP3 control operation must be found on any port")
        self.assertGreater(original, 0)


class TlsStaysOpaqueTests(unittest.TestCase):
    """The page says TLS stays opaque: the handshake is read, the records after it are counted.

    That is the difference between "we read TLS" and "we read what TLS says about itself", so
    it needs a stream with both halves. This builds a ClientHello and an application-data
    record on one connection and asserts the handshake lands in inspected, the application
    data in encrypted, the session names the bytes it could not read, and nothing is lost.
    """

    def capture(self):
        import struct
        import tempfile

        def pcap(packets):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + b"".join(struct.pack("<IIII", 0, 0, len(p), len(p)) + p
                                     for p in packets)

        def tcp(payload, seq):
            eth = bytes.fromhex("00112233445566778899aabb0800")
            tcp_hdr = struct.pack(">HHIIHHHH", 40000, 443, seq, 0, 0x5018, 65535, 0, 0)
            total = 20 + len(tcp_hdr) + len(payload)
            ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x06\x00\x00"
                  + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
            return eth + ip + tcp_hdr + payload

        hello = b"\x16\x03\x01\x00\x50" + b"\x00" * 80
        appdata = b"\x17\x03\x03\x00\x20" + b"\xaa" * 32
        path = os.path.join(tempfile.mkdtemp(), "tls.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap([tcp(hello, 1), tcp(appdata, 1 + len(hello))]))
        return path

    def test_the_handshake_is_read_and_the_records_are_counted(self):
        a = Analysis(self.capture()).run()
        classes = a.ledger.to_dict(a.stats.packet_bytes)["classes"]
        self.assertEqual(classes["encrypted"]["bytes"], 32,
                         "application data is opaque by design, and counted")
        self.assertEqual(classes["inspected"]["bytes"], 90, "the handshake is read")
        session = next(s for s in a.tls if s.get("kind") == "tls")
        self.assertEqual(session["appdata_bytes"], 32)
        self.assertEqual(a.stats.reconciliation_delta(), 0)


class EveryParserIsPortIndependentTests(unittest.TestCase):
    """The rest of the industrial and identity parsers, moved off their usual ports.

    Each branch is written as "port or signature", so a signature should already work
    anywhere. This moves real captures onto port 12345 - the protocol's own port, in both
    directions, which is what moving a service means - and requires the parsed records to be
    identical. The rewrite asserts that it moved packets, so a comparison cannot pass because
    nothing happened.

    These five are port independent today: DNP3 control operations, IEC 104 APDUs, OPC UA
    messages, S7comm PDUs and Kerberos messages all come out the same on both ports. Modbus is
    the exception, and its test in the class above records the gap with its numbers.
    """

    CAPTURES = ROOT / "tests" / "fixtures"

    def rewrite_port(self, name, original_port, new_port=12345):
        import struct
        import tempfile

        data = bytearray((self.CAPTURES / name).read_bytes())
        self.assertEqual(bytes(data[:4]), bytes.fromhex("d4c3b2a1"))
        offset = 24
        moved = 0
        while offset + 16 <= len(data):
            incl_len = struct.unpack("<I", data[offset + 8:offset + 12])[0]
            packet = offset + 16
            ip = packet + 14
            ihl = (data[ip] & 0x0F) * 4
            if data[ip + 9] == 6:
                tcp = ip + ihl
                sport, dport = struct.unpack(">HH", data[tcp:tcp + 4])
                if dport == original_port:
                    data[tcp + 2:tcp + 4] = struct.pack(">H", new_port)
                    moved += 1
                elif sport == original_port:
                    data[tcp:tcp + 2] = struct.pack(">H", new_port)
                    moved += 1
            offset = packet + incl_len
        self.assertGreater(moved, 0, "the rewrite must have moved packets in %s" % name)
        path = os.path.join(tempfile.mkdtemp(), "moved.pcap")
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        return path

    def test_s7_pdus_survive_a_port_change(self):
        def pdus(path):
            return len(Analysis(path).run().s7)

        original = pdus(str(self.CAPTURES / "s7comm-download-db1.pcap"))
        moved = pdus(self.rewrite_port("s7comm-download-db1.pcap", 102))
        self.assertEqual(moved, original, "S7comm must be read off port 102 as well")
        self.assertGreater(original, 0)

    def test_kerberos_messages_survive_a_port_change(self):
        def messages(path):
            return len(Analysis(path).run().kerberos)

        original = messages(str(self.CAPTURES / "kerberos-kinit.pcap"))
        moved = messages(self.rewrite_port("kerberos-kinit.pcap", 88))
        self.assertEqual(moved, original, "Kerberos must be read off port 88 as well")
        self.assertGreater(original, 0)

    def test_iec104_apdus_survive_a_port_change(self):
        def apdus(path):
            return len(Analysis(path).run().iec104)

        original = apdus(str(self.CAPTURES / "iec104-interrogation.pcap"))
        moved = apdus(self.rewrite_port("iec104-interrogation.pcap", 2404))
        self.assertEqual(moved, original, "IEC 104 must be read off port 2404 as well")
        self.assertGreater(original, 0)

    def test_opcua_messages_survive_a_port_change(self):
        def messages(path):
            return len(Analysis(path).run().opcua)

        # this capture already runs OPC UA on 12001, not 4840, so it is evidence for the
        # signature rather than the port before anything is rewritten
        original = messages(str(self.CAPTURES / "opcua-securitypolicy-none.pcap"))
        moved = messages(self.rewrite_port("opcua-securitypolicy-none.pcap", 12001))
        self.assertEqual(moved, original, "OPC UA must be read off any port")
        self.assertGreater(original, 0)


class ModbusSniffRefusesWhatIsNotModbusTests(unittest.TestCase):
    """A structure-based sniff is only worth having if it still refuses.

    Accepting diagnostics, report-server-id and exception responses by structure widened what
    counts as Modbus. The way to show that is not a comment: these are frames that carry a
    plausible-looking header and must still be refused, because the length field, the exception
    code or the protocol id does not hold up.
    """

    def stream(self, payload):
        """A one-packet TCP stream on an unusual port, so only the sniff can classify it."""
        import struct
        import tempfile

        def pcap(pkt):
            header = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
            return header + struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt

        eth = bytes.fromhex("00112233445566778899aabb0800")
        tcp = struct.pack(">HHIIHHHH", 40000, 12345, 1, 0, 0x5018, 65535, 0, 0)
        total = 20 + len(tcp) + len(payload)
        ip = (b"\x45\x00" + struct.pack(">H", total) + b"\x00\x00\x00\x00\x40\x06\x00\x00"
              + bytes([10, 0, 0, 1]) + bytes([10, 0, 0, 2]))
        path = os.path.join(tempfile.mkdtemp(), "modbus.pcap")
        with open(path, "wb") as fh:
            fh.write(pcap(eth + ip + tcp + payload))
        return path

    def test_an_exception_code_outside_the_spec_is_not_modbus(self):
        frame = b"\x00\x01\x00\x00\x00\x03\x0a\x81\x63"          # exception code 99
        a = Analysis(self.stream(frame)).run()
        self.assertEqual(a.modbus, [], "an exception code the spec does not define is not Modbus")

    def test_a_protocol_id_that_is_not_zero_is_not_modbus(self):
        frame = b"\x00\x01\x00\x07\x00\x03\x0a\x81\x06"          # protocol id 7
        a = Analysis(self.stream(frame)).run()
        self.assertEqual(a.modbus, [], "protocol id 0 is what makes a Modbus header a header")

    def test_a_length_field_that_does_not_fit_the_frame_is_not_modbus(self):
        frame = b"\x00\x01\x00\x00\x00\xf0\x0a\x81\x06"          # length 240, 9 bytes present
        a = Analysis(self.stream(frame)).run()
        self.assertEqual(a.modbus, [], "a length that runs past the buffer is not a frame")

    # The positive side of these refusals is the port-change test above: it finds 14 exception
    # responses in a capture whose port has been moved, which is only possible if a valid
    # exception frame is still accepted. A single-frame stream is not a fair positive control
    # here, because the parser needs the request that the response belongs to.


class SmbFileDataIsCarvedTests(unittest.TestCase):
    """The page used to say SMB named the file without claiming its contents. It carves them now.

    The negative claim this replaces was held by a test that asserted no file came out of an SMB
    capture. That test was correct when it was written and became false the day the read and
    write bodies were decoded, which is the direction a limit is supposed to move: the old test
    is replaced by the positive one, and the HTTP carver stays beside it so the carver is known
    to work for a reason other than SMB.
    """

    CAPTURES = ROOT / "tests" / "fixtures"

    def test_an_smb_capture_names_the_session_and_carves_the_file(self):
        for name in ("smb2-session.pcap", "smb2-file-copy.pcap"):
            with self.subTest(capture=name):
                a = Analysis(str(self.CAPTURES / name)).run()
                self.assertGreater(len(a.smb), 0, "the session must still be read")
                self.assertGreater(len({e["share"] for e in a.smb if e.get("share")}), 0,
                                   "the shares must still be named")
                carved = [f for f in a.files if str(f.get("method", "")).startswith("SMB2")]
                self.assertGreater(len(carved), 0,
                                   "the bodies behind a read or a write are file content")
                self.assertEqual(a.stats.reconciliation_delta(), 0,
                                 "carving must not disturb the byte accounting")

    def test_the_carver_still_works_elsewhere(self):
        a = Analysis(str(self.CAPTURES / "http-injection.pcap")).run()
        self.assertGreater(len(a.files), 0,
                           "if nothing is ever carved, the SMB test above proves nothing")
