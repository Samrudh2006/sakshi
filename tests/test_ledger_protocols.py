"""The protocol attribution in the ledger is exact, or it is worthless.

Every unread and encrypted byte must land on exactly one protocol, and the totals
must equal the class totals. A page that says "43% of this capture went unread" and
then names the protocols is only honest if those two numbers are the same sum.

Written as unittest cases rather than bare functions: scripts/check_test_parity.py
requires unittest and pytest to collect the same tests, and bare pytest functions are
invisible to unittest.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi import ledger as L          # noqa: E402


class LedgerProtocolTests(unittest.TestCase):
    def test_unread_is_attributed_to_the_protocol_that_carried_it(self):
        led = L.Ledger()
        led.unread("stream_head_missing", 100, proto="smb")
        led.unread_encrypted("tls_application_data", 400, proto="tls")
        led.unread("no_parser_for_tcp_stream", 50)
        d = led.to_dict(550)
        self.assertEqual(d["by_protocol"]["smb"][L.UNREAD], 100)
        self.assertEqual(d["by_protocol"]["tls"][L.ENCRYPTED], 400)
        self.assertEqual(d["by_protocol"]["framing"][L.UNREAD], 50)
        total = sum(v[L.UNREAD] + v[L.ENCRYPTED] for v in d["by_protocol"].values())
        self.assertEqual(total, d["classes"][L.UNREAD]["bytes"] + d["classes"][L.ENCRYPTED]["bytes"])
        self.assertEqual(total, 550)

    def test_resolve_carries_the_protocol_through_to_unread(self):
        led = L.Ledger()
        led.add(L.PENDING, 64)
        led.resolve(64, reason="app_payload_after_parse", proto="http")
        d = led.to_dict(64)
        self.assertEqual(d["by_protocol"]["http"][L.UNREAD], 64)
        self.assertEqual(d["classes"][L.UNREAD]["bytes"], 64)

    def test_encrypted_bytes_are_not_counted_as_unread_under_the_same_protocol(self):
        led = L.Ledger()
        led.unread_encrypted("tls_application_data", 900, proto="tls")
        d = led.to_dict(900)
        self.assertEqual(d["by_protocol"]["tls"][L.UNREAD], 0)
        self.assertEqual(d["by_protocol"]["tls"][L.ENCRYPTED], 900)


if __name__ == "__main__":
    unittest.main()
