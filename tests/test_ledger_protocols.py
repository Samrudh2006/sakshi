"""The protocol attribution in the ledger is exact, or it is worthless.

Every unread and encrypted byte must land on exactly one protocol, and the totals
must equal the class totals. A page that says "43% of this capture went unread"
and then names the protocols is only honest if those two numbers are the same sum.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi import ledger as L          # noqa: E402


def test_unread_is_attributed_to_the_protocol_that_carried_it():
    led = L.Ledger()
    led.unread("stream_head_missing", 100, proto="smb")
    led.unread_encrypted("tls_application_data", 400, proto="tls")
    led.unread("no_parser_for_tcp_stream", 50)
    d = led.to_dict(550)
    assert d["by_protocol"]["smb"][L.UNREAD] == 100
    assert d["by_protocol"]["tls"][L.ENCRYPTED] == 400
    assert d["by_protocol"]["framing"][L.UNREAD] == 50
    total = sum(v[L.UNREAD] + v[L.ENCRYPTED] for v in d["by_protocol"].values())
    assert total == d["classes"][L.UNREAD]["bytes"] + d["classes"][L.ENCRYPTED]["bytes"] == 550


def test_resolve_carries_the_protocol_through_to_unread():
    led = L.Ledger()
    led.add(L.PENDING, 64)
    led.resolve(64, reason="app_payload_after_parse", proto="http")
    d = led.to_dict(64)
    assert d["by_protocol"]["http"][L.UNREAD] == 64
    assert d["classes"][L.UNREAD]["bytes"] == 64


def test_encrypted_bytes_are_not_counted_as_unread_under_the_same_protocol():
    led = L.Ledger()
    led.unread_encrypted("tls_application_data", 900, proto="tls")
    d = led.to_dict(900)
    assert d["by_protocol"]["tls"][L.UNREAD] == 0
    assert d["by_protocol"]["tls"][L.ENCRYPTED] == 900
