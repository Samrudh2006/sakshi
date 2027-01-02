"""Capture readers for pcap and pcapng, with full byte accounting.

The reader is deliberately pedantic: every byte of the file is either a
container byte (global header, block header, record header), a packet byte,
or a byte it could not place - and the last kind is reported, never ignored.
"""

import os
import stat
import struct

PCAP_MAGIC_LE = 0xA1B2C3D4
PCAP_MAGIC_BE = 0xD4C3B2A1
PCAP_MAGIC_NS_LE = 0xA1B23C4D
PCAP_MAGIC_NS_BE = 0x4D3CB2A1
PCAPNG_MAGIC = 0x0A0D0D0A

# A scan holds the whole capture in memory, so a file past this ceiling is refused with the
# size and the limit rather than read until the kernel kills the process. 4 GiB of sparse
# zeros was killed with no message at all; the ceiling is the measured bound of this reader.
MAX_CAPTURE_BYTES = 1 << 30

# Peak resident memory per byte of file, measured rather than guessed: the largest capture in the
# corpus is 50.5 MB and peaked at 122 MB of resident memory, 2.5 times the file
# (bench/results.json -> captures[].peak_rss_kb). The reader builds every packet object before it
# parses them, so the ratio is a property of this design, not of one file.
MEMORY_RATIO = 2.5


def memory_estimate(file_size, ratio=MEMORY_RATIO):
    """What this reader will need to hold a capture of this size, in bytes."""
    return int(file_size * ratio)


def available_memory_bytes():
    """MemAvailable from /proc/meminfo, or None where the kernel does not report it."""
    try:
        with open("/proc/meminfo", encoding="ascii", errors="replace") as handle:
            for line in handle:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def memory_refusal(file_size, available=None, ratio=MEMORY_RATIO):
    """(refuse, message): why this scan should not start, before it reads a byte.

    Two different reasons, said differently because they are different facts. A file past the
    ceiling is refused whatever the machine: that is the measured bound of this reader. A file
    under the ceiling whose estimated peak is larger than the memory free right now is refused
    too, and that refusal names the estimate, the free memory and the ratio, so a reader can see
    that the number came from a measurement and not from a rule of thumb. When the kernel does not
    report free memory the second check cannot run, and the message says so rather than guessing.
    """
    estimate = memory_estimate(file_size, ratio)
    if file_size > MAX_CAPTURE_BYTES:
        return True, ("this file is %.1f GiB; a scan holds the capture in memory and reads at most "
                      "%.1f GiB. Holding it would need about %.1f GiB at the measured %.1f times "
                      "the file, so it is refused before it is read rather than part way through"
                      % (file_size / float(1 << 30), MAX_CAPTURE_BYTES / float(1 << 30),
                         estimate / float(1 << 30), ratio))
    if available is not None and estimate > available:
        return True, ("this file is %.1f MiB and a scan holds it in memory: about %.1f MiB at the "
                      "measured %.1f times the file, and this machine has %.1f MiB free. Refused "
                      "before it is read rather than part way through; free some memory, or scan "
                      "it on a machine with more"
                      % (file_size / float(1 << 20), estimate / float(1 << 20), ratio,
                         available / float(1 << 20)))
    return False, ""

LINKTYPE_NAMES = {
    0: "NULL",
    1: "ETHERNET",
    8: "SLIP",
    9: "PPP",
    12: "RAW_IP",
    101: "RAW_IP_ALT",
    105: "IEEE802_11",
    113: "LINUX_SLL",
    127: "IEEE802_11_RADIOTAP",
    228: "IPV4",
    229: "IPV6",
    276: "LINUX_SLL2",
}


class Packet(object):
    __slots__ = ("index", "ts", "caplen", "origlen", "linktype", "data", "offset")

    def __init__(self, index, ts, caplen, origlen, linktype, data, offset):
        self.index = index
        self.ts = ts
        self.caplen = caplen
        self.origlen = origlen
        self.linktype = linktype
        self.data = data
        self.offset = offset

    @property
    def missing_bytes(self):
        """Bytes the capture did not store because the snaplen was short."""
        return max(0, self.origlen - self.caplen)


class CaptureStats(object):
    """Everything the reader learned about the file container itself."""

    def __init__(self, path, size):
        self.path = path
        self.file_size = size
        self.format = "unknown"
        self.linktypes = {}
        self.packets = 0
        self.packet_bytes = 0          # sum of caplen
        self.missing_wire_bytes = 0    # sum of (origlen - caplen)
        self.container_bytes = 0       # headers, block headers, padding
        self.unknown_block_bytes = 0   # pcapng blocks we skipped
        self.trailing_bytes = 0        # bytes after the last complete record
        self.errors = []               # (offset, reason, bytes_lost)
        self.error_bytes = 0
        self.first_ts = None
        self.last_ts = None
        self.interfaces = {}

    def note_error(self, offset, reason, lost):
        self.errors.append((offset, reason, lost))
        self.error_bytes += lost

    @property
    def reconciled(self):
        return (self.container_bytes + self.unknown_block_bytes +
                self.packet_bytes + self.trailing_bytes + self.error_bytes)

    def reconciliation_delta(self):
        return self.file_size - self.reconciled

    def to_dict(self):
        return {
            "path": os.path.basename(self.path),
            "file_size": self.file_size,
            "format": self.format,
            "linktypes": {LINKTYPE_NAMES.get(k, str(k)): v for k, v in self.linktypes.items()},
            "packets": self.packets,
            "packet_bytes": self.packet_bytes,
            "missing_wire_bytes": self.missing_wire_bytes,
            "container_bytes": self.container_bytes,
            "unknown_block_bytes": self.unknown_block_bytes,
            "trailing_bytes": self.trailing_bytes,
            "error_bytes": self.error_bytes,
            "errors": [{"offset": o, "reason": r, "bytes": b} for o, r, b in self.errors[:50]],
            "reconciliation_delta": self.reconciliation_delta(),
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "interfaces": self.interfaces,
        }


def _read_pcap(fh, stats):
    header = fh.read(24)
    if len(header) < 24:
        stats.note_error(0, "file is shorter than a pcap global header", len(header))
        return
    magic = struct.unpack("<I", header[:4])[0]
    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
        endian, nano = "<", magic == PCAP_MAGIC_NS_LE
    elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
        endian, nano = ">", magic == PCAP_MAGIC_NS_BE
    else:
        stats.note_error(0, "not a pcap or pcapng file (magic 0x%08x)" % magic, 0)
        stats.trailing_bytes += len(fh.read())
        return
    try:
        _, _, _, _, snaplen, network = struct.unpack(endian + "HHiIII", header[4:24])
    except struct.error:
        stats.note_error(0, "pcap global header malformed", 24)
        return
    stats.format = "pcap (nanosecond)" if nano else "pcap (microsecond)"
    stats.container_bytes += 24
    stats.linktypes[network] = 0
    stats.interfaces[0] = {"linktype": network, "snaplen": snaplen}
    offset = 24
    index = 0
    rec_hdr = struct.Struct(endian + "IIII")
    while True:
        raw = fh.read(16)
        if len(raw) == 0:
            break
        if len(raw) < 16:
            stats.trailing_bytes += len(raw)
            stats.note_error(offset, "trailing bytes: incomplete record header", 0)
            break
        ts_sec, ts_frac, caplen, origlen = rec_hdr.unpack(raw)
        if caplen > 262144 * 4:
            stats.trailing_bytes += len(raw) + len(fh.read())
            stats.note_error(offset, "record header claims %d bytes; the rest of the file is unread" % caplen, 0)
            break
        if snaplen and caplen > snaplen and not any(
                "snap length" in e[1] for e in stats.errors):
            # Contradictory metadata: the file says it stores at most snaplen bytes per packet
            # and this record claims more. The bytes are still read, but the capture is not
            # self-consistent and a reader should know before trusting its lengths.
            stats.note_error(offset, "record claims %d captured bytes but the file's snap "
                                     "length is %d" % (caplen, snaplen), 0)
        data = fh.read(caplen)
        if len(data) < caplen:
            stats.trailing_bytes += len(raw) + len(data)
            stats.note_error(offset, "truncated packet record (%d of %d bytes present)" % (len(data), caplen), 0)
            break
        stats.container_bytes += 16
        stats.packet_bytes += caplen
        stats.missing_wire_bytes += max(0, origlen - caplen)
        stats.linktypes[network] = stats.linktypes.get(network, 0) + 1
        ts = ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6)
        if stats.first_ts is None:
            stats.first_ts = ts
        stats.last_ts = ts
        yield Packet(index, ts, caplen, origlen, network, memoryview(data), offset)
        index += 1
        offset += 16 + caplen
        stats.packets += 1


class _NgInterface(object):
    def __init__(self):
        self.linktype = 1
        self.snaplen = 0
        self.tsresol = 6
        self.tsoffset = 0


def _ng_ts(iface, ts_high, ts_low):
    value = (ts_high << 32) | ts_low
    # tsresol is a power of ten (or two, when the high bit is set).
    if iface.tsresol & 0x80:
        units = 2 ** (iface.tsresol & 0x7F)
        return value / float(units)
    units = 10 ** iface.tsresol
    return value / float(units)


def _read_pcapng(fh, stats):
    stats.format = "pcapng"
    offset = 0
    index = 0
    interfaces = []
    while True:
        head = fh.read(8)
        if len(head) == 0:
            break
        if len(head) < 8:
            stats.trailing_bytes += len(head)
            stats.note_error(offset, "trailing bytes: incomplete block header", 0)
            break
        btype, blen = struct.unpack("<II", head)
        if blen < 12 or blen > 64 * 1024 * 1024:
            stats.trailing_bytes += len(head) + len(fh.read())
            stats.note_error(offset, "block length %d is not plausible; the rest of the file is unread" % blen, 0)
            break
        body = fh.read(blen - 8)
        if len(body) < blen - 8:
            stats.trailing_bytes += len(head) + len(body)
            stats.note_error(offset, "truncated block (%d of %d bytes present)" % (len(body) + 8, blen), 0)
            break
        # Everything in a block that is not packet bytes is container bytes:
        # block header, trailer, padding and options. This is exact.
        block_packet_bytes = 0
        inner = body[:-4] if len(body) >= 4 else b""
        if btype == 0x0A0D0D0A:
            pass  # section header block, nothing to record beyond its bytes
        elif btype == 0x00000001:  # interface description
            iface = _NgInterface()
            if len(inner) >= 8:
                iface.linktype = struct.unpack("<H", inner[0:2])[0]
                iface.snaplen = struct.unpack("<I", inner[4:8])[0]
            pos = 8
            while pos + 4 <= len(inner):
                code, olen = struct.unpack("<HH", inner[pos:pos + 4])
                val = inner[pos + 4:pos + 4 + olen]
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    iface.tsresol = val[0]
                elif code == 14 and olen >= 8:
                    iface.tsoffset = struct.unpack("<q", val[:8])[0]
                pos += 4 + olen + ((4 - (olen % 4)) % 4)
            interfaces.append(iface)
            stats.interfaces[len(interfaces) - 1] = {"linktype": iface.linktype,
                                                    "snaplen": iface.snaplen,
                                                    "tsresol": iface.tsresol}
        elif btype == 0x00000006:  # enhanced packet block
            if len(inner) < 20:
                stats.unknown_block_bytes += blen
                stats.note_error(offset, "enhanced packet block shorter than its fixed fields", 0)
                continue
            iface_id, ts_high, ts_low, caplen, origlen = struct.unpack("<IIIII", inner[0:20])
            data = inner[20:20 + caplen]
            iface = interfaces[iface_id] if iface_id < len(interfaces) else (interfaces[0] if interfaces else _NgInterface())
            stats.packet_bytes += len(data)
            block_packet_bytes = len(data)
            stats.missing_wire_bytes += max(0, origlen - len(data))
            stats.linktypes[iface.linktype] = stats.linktypes.get(iface.linktype, 0) + 1
            ts = _ng_ts(iface, ts_high, ts_low) + iface.tsoffset
            if stats.first_ts is None:
                stats.first_ts = ts
            stats.last_ts = ts
            stats.packets += 1
            yield Packet(index, ts, len(data), origlen, iface.linktype, memoryview(data), offset)
            index += 1
        elif btype == 0x00000003:  # simple packet block
            if len(inner) >= 4:
                origlen = struct.unpack("<I", inner[0:4])[0]
                iface = interfaces[0] if interfaces else _NgInterface()
                caplen = min(origlen, iface.snaplen or origlen, len(inner) - 4)
                data = inner[4:4 + caplen]
                stats.packet_bytes += len(data)
                block_packet_bytes = len(data)
                stats.missing_wire_bytes += max(0, origlen - len(data))
                stats.linktypes[iface.linktype] = stats.linktypes.get(iface.linktype, 0) + 1
                stats.packets += 1
                yield Packet(index, 0.0, len(data), origlen, iface.linktype, memoryview(data), offset)
                index += 1
        else:
            # Unknown or non-packet block: counted, named, and reported. It is counted
            # once, in unknown_block_bytes - the container counter below must not take it
            # as well, or the file reconciles to more bytes than it holds. A pcapng with
            # a decryption-secrets block made the delta -35 that way.
            stats.unknown_block_bytes += blen
            stats.note_error(offset, "skipped pcapng block type 0x%08x" % btype, 0)
            offset += blen
            continue
        stats.container_bytes += blen - block_packet_bytes
        offset += blen


def read_capture(path, stats=None):
    """Yield Packet objects, filling in a CaptureStats as it goes."""
    try:
        st = os.stat(path)
    except OSError:
        st = None
    if stats is None:
        stats = CaptureStats(path, st.st_size if st is not None else 0)
    if st is not None and not stat.S_ISREG(st.st_mode):
        # This check has to come before open(), not after it: open() on a named pipe blocks
        # until a writer appears, and a FIFO with no writer hung a scan for ever with no
        # output at all. A stream belongs on stdin, which the CLI spells '-'.
        kind = ("a named pipe" if stat.S_ISFIFO(st.st_mode) else
                "a directory" if stat.S_ISDIR(st.st_mode) else "not a regular file")
        # Only a pipe has a route out of here. Telling a reader who typed a directory to
        # "pass - to read a stream on stdin" is an instruction that does not fit the case, and
        # an instruction nobody can follow is worse than none: it moves the failure onto them.
        route = (" - pass - to read a stream on stdin" if stat.S_ISFIFO(st.st_mode) else "")
        stats.note_error(0, "this path is %s; a scan reads a whole file%s" % (kind, route), 0)
        return stats, iter(())
    refuse, why = memory_refusal(stats.file_size, available_memory_bytes())
    if refuse:
        stats.note_error(0, why, 0)
        return stats, iter(())
    try:
        fh = open(path, "rb")
    except OSError as exc:
        # A directory, a file the user cannot read, a path that vanished: a scan of it is an
        # input error with a reason, not a traceback out of the reader.
        stats.note_error(0, (exc.strerror or str(exc)).lower(), 0)
        return stats, iter(())
    with fh:
        magic_bytes = fh.read(4)
        fh.seek(0)
        if len(magic_bytes) < 4:
            stats.note_error(0, "file shorter than a capture header", len(magic_bytes))
            return stats, iter(())
        magic = struct.unpack("<I", magic_bytes)[0]
        if magic == PCAPNG_MAGIC:
            gen = _read_pcapng(fh, stats)
        else:
            gen = _read_pcap(fh, stats)
        for pkt in gen:
            yield pkt
    return stats
