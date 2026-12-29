#!/usr/bin/env python3
"""Fail when the bytes we could not read are not fully attributed to a protocol.

sakshi/ledger.py now records unread and encrypted bytes against the protocol that
carried them, which is what turns "43% went unread" into "43% went unread and here
is what it was". The invariant is exact: the per-protocol totals must equal the
unread plus encrypted class totals, byte for byte. If they drift, every number a
page or a report draws from them is wrong, and no other guard looks here.

It also requires that at least one fixture attributes bytes to a named protocol
rather than to the "framing" bucket, so a regression that silently stops passing
the protocol through cannot pass by attributing everything to framing.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sakshi.analyzer import Analysis          # noqa: E402
from sakshi import ledger as L                # noqa: E402

FIXTURES = ["mixed-http-tls-dns.pcap", "http-injection.pcap", "modbus-write.pcap",
            "smb2-session.pcap"]


def main():
    failures = []
    named = 0
    for name in FIXTURES:
        path = ROOT / "tests" / "fixtures" / name
        if not path.exists():
            continue
        a = Analysis(str(path)).run()
        d = a.ledger.to_dict(a.stats.packet_bytes)
        classes = d["classes"]
        want = classes[L.UNREAD]["bytes"] + classes[L.ENCRYPTED]["bytes"]
        got = sum(v[L.UNREAD] + v[L.ENCRYPTED] for v in d["by_protocol"].values())
        if got != want:
            failures.append(f"{name}: by_protocol totals {got}, unread+encrypted is {want}")
        for proto, v in d["by_protocol"].items():
            if proto not in ("framing", "unknown") and (v[L.UNREAD] + v[L.ENCRYPTED]) > 0:
                named += 1
    if named == 0:
        failures.append("no fixture attributed unread bytes to a named protocol: "
                        "the protocol is not reaching the ledger")
    if failures:
        for f in failures:
            print(f"FAIL {f}")
        return 1
    print(f"protocol accounting reconciles on every fixture; {named} protocol(s) named")
    return 0


if __name__ == "__main__":
    sys.exit(main())
