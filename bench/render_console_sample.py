#!/usr/bin/env python3
"""Derive the small SMB capture the in-browser console offers, from the full fixture.

The console carries its samples as base64 inside docs/console.html, so every sample is page
weight. The full SMB fixture is 1.6 MB, which would put 2.1 MB of base64 on a page whose twelve
samples currently total 363 KB. Trimming it is the difference between a demo a phone can load and
one it cannot.

What is kept: every packet up to and including the second SMB2 write that carries a body of at
least 60000 bytes - the session setup, the tree connect, the create that names the file, and two
whole 64 KB chunks of it. Two chunks rather than one, because the point the demo has to make is that
several writes of one file become one entry: with a single chunk there is nothing to join and the
console shows a carving, not a reassembly. Nothing is rewritten and no packet is altered: the output is a prefix of
the input in packet order, with the same link type and the same timestamps, so a scan of it is a
scan of real traffic. What is lost is the rest of the file, and the console says so.

    python3 bench/derive_console_sample.py            # write the derived capture
    python3 bench/derive_console_sample.py --check    # fail if the committed one is not this
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from sakshi.capture import read_capture  # noqa: E402

SOURCE = os.path.join(ROOT, "tests", "fixtures", "smb2-session.pcap")
TARGET = os.path.join(ROOT, "tests", "fixtures", "smb2-session-head.pcap")
WRITE_BYTES = 60000
WRITES_KEPT = 2


def _big_write_length(pkt) -> int:
    """The declared body length of an SMB2 write of at least WRITE_BYTES, or 0.

    A 64 KB write is not one packet: the header says 65536 and the bytes arrive across the
    segments after it. So the caller needs the declared length, not a yes/no, to know when the
    body is complete.
    """
    data = bytes(pkt.data)
    marker = b"\xfeSMB"
    at = data.find(marker)
    while at >= 0:
        if len(data) >= at + 48:
            # SMB2 header: ProtocolId(4) StructureSize(2) CreditCharge(2) Status(4)
            # Command(2) Credits(2) Flags(4) NextCommand(4) ...
            command = struct.unpack("<H", data[at + 12:at + 14])[0]
            flags = struct.unpack("<I", data[at + 16:at + 20])[0]
            if command == 9 and not (flags & 0x01) and len(data) >= at + 64 + 8:
                length = int.from_bytes(data[at + 64 + 4:at + 64 + 8], "little")
                if length >= WRITE_BYTES:
                    return length
        at = data.find(marker, at + 1)
    return 0


def derive() -> bytes:
    kept = []
    linktype = None
    wanted = 0
    carried = 0
    complete = 0
    for pkt in read_capture(SOURCE):
        linktype = pkt.linktype if linktype is None else linktype
        kept.append(pkt)
        if not wanted:
            wanted = _big_write_length(pkt)
            if wanted:
                carried = 0
            continue
        # the body of that write arrives in the packets after the one that declared it
        carried += pkt.caplen
        if carried >= wanted:
            complete += 1
            if complete >= WRITES_KEPT:
                # Keep a few packets past the last body: the stream's tail has to be delivered
                # for the reader to resolve it, or the capture ends mid-stream and the demo
                # reports the last chunk as unread instead of as the file it just joined.
                tail = 6
                for extra in read_capture(SOURCE):
                    if extra.index <= pkt.index:
                        continue
                    kept.append(extra)
                    tail -= 1
                    if tail == 0:
                        break
                break
            wanted = 0
    if complete < WRITES_KEPT:
        raise SystemExit("only %d complete SMB2 write(s) of %d bytes were found in %s, wanted %d"
                         % (complete, WRITE_BYTES, SOURCE, WRITES_KEPT))
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype or 1))
    for pkt in kept:
        seconds = int(pkt.ts)
        micros = int(round((pkt.ts - seconds) * 1_000_000))
        out += struct.pack("<IIII", seconds, micros, pkt.caplen, pkt.origlen)
        out += bytes(pkt.data)[:pkt.caplen]
    return bytes(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    fresh = derive()
    if args.check:
        if not os.path.exists(TARGET):
            print("FAIL %s does not exist: run this without --check" % os.path.relpath(TARGET, ROOT))
            return 1
        with open(TARGET, "rb") as fh:
            committed = fh.read()
        if committed != fresh:
            print("FAIL the committed %s is not the prefix this derives (%d bytes, want %d)"
                  % (os.path.relpath(TARGET, ROOT), len(committed), len(fresh)))
            return 1
        print("console sample: %s is the first %d bytes of %s, sha256 %s"
              % (os.path.relpath(TARGET, ROOT), len(fresh),
                 os.path.relpath(SOURCE, ROOT), hashlib.sha256(fresh).hexdigest()[:16]))
        return 0
    # atomic-exempt: builds a binary fixture by hand
    with open(TARGET, "wb") as fh:
        fh.write(fresh)
    print("wrote %s, %d bytes, sha256 %s"
          % (os.path.relpath(TARGET, ROOT), len(fresh), hashlib.sha256(fresh).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
