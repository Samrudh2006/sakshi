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
