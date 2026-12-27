"""Flow table, TCP reassembly and IP fragment reassembly.

Reassembly is where packet analysers usually go quiet: bytes arrive out of
order, some never arrive, and the reassembled buffer silently becomes
"the stream". Here every missing byte is counted and named, and the caps that
stop us buffering more are reported as unread instead of being dropped.
"""

from . import decode

MAX_STREAM_BYTES = 64 * 1024 * 1024     # per direction
MAX_STREAMS = 400000
MAX_FRAGMENTS = 20000


class Flow(object):
    __slots__ = ("key", "src", "dst", "sport", "dport", "proto", "packets", "bytes",
                 "first_ts", "last_ts", "payload_bytes", "syn", "rst", "fin",
                 "synack", "starts", "small_packets", "ports_hit")

    def __init__(self, key, ts):
        self.key = key
        self.src, self.sport, self.dst, self.dport, self.proto = key
        self.packets = 0
        self.bytes = 0
        self.payload_bytes = 0
        self.first_ts = ts
        self.last_ts = ts
        self.syn = False
        self.synack = False
        self.rst = False
        self.fin = False
        self.starts = []
        self.small_packets = 0

    def as_dict(self):
        return {
            "src": self.src, "sport": self.sport,
            "dst": self.dst, "dport": self.dport,
            "proto": self.proto,
            "packets": self.packets,
            "bytes": self.bytes,
            "payload_bytes": self.payload_bytes,
            "first_ts": round(self.first_ts, 6),
            "last_ts": round(self.last_ts, 6),
            "duration": round(max(0.0, self.last_ts - self.first_ts), 6),
        }


class FlowTable(object):
    def __init__(self):
        self.flows = {}

    def get(self, key, ts):
        flow = self.flows.get(key)
        if flow is None:
            flow = Flow(key, ts)
            self.flows[key] = flow
        return flow

    def add(self, frame, parked=0):
        flow = self.get(frame.key(), frame.pkt.ts)
        flow.packets += 1
        flow.bytes += frame.pkt.caplen
        flow.payload_bytes += len(frame.payload)
        flow.last_ts = frame.pkt.ts
        if frame.l4 == "TCP":
            flags = frame.tcp_flags
            if flags & decode.TCP_SYN and flags & decode.TCP_ACK:
                flow.synack = True
                if not flow.starts:
                    flow.starts.append(frame.pkt.ts)
            elif flags & decode.TCP_SYN:
                flow.syn = True
                flow.starts.append(frame.pkt.ts)
            if flags & decode.TCP_RST:
                flow.rst = True
            if flags & decode.TCP_FIN:
                flow.fin = True
        elif frame.l4 == "UDP":
            if len(frame.payload) < 100:
                flow.small_packets += 1
            flow.starts.append(frame.pkt.ts)
        return flow

    def __len__(self):
        return len(self.flows)


class BufferBudget(object):
    """A hard cap on total buffered stream bytes, reported when it bites."""

    def __init__(self, total=512 * 1024 * 1024):
        self.left = total

    def take(self, n):
        k = min(n, max(0, self.left))
        self.left -= k
        return k


class TcpDirection(object):
    """One direction of a TCP stream, with gaps and caps accounted for."""

    __slots__ = ("buf", "next_seq", "gaps", "gap_bytes", "retrans_bytes",
                 "cap_bytes", "started_mid_capture", "segments", "closed",
                 "ooo_bytes", "first_ts", "last_ts", "packet_indices", "fed", "parked")

    def __init__(self):
        self.buf = bytearray()
        self.next_seq = None
        self.gaps = []            # (position_in_stream, missing_bytes)
        self.gap_bytes = 0
        self.retrans_bytes = 0
        self.ooo_bytes = 0
        self.cap_bytes = 0
        self.started_mid_capture = False
        self.segments = 0
        self.closed = False
        self.first_ts = None
        self.last_ts = None
        self.packet_indices = []
        self.fed = 0
        self.parked = 0

    def feed(self, seq, payload, ts, index, budget=None):
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts
        self.segments += 1
        if len(self.packet_indices) < 64:
            self.packet_indices.append(index)
        n = len(payload)
        if self.next_seq is None:
            if seq != 0 and n >= 0:
                # Capture began after the connection did; we cannot know how
                # many bytes came before, so we say so.
                self.started_mid_capture = True
            self.next_seq = seq
        if n == 0:
            self.next_seq = max(self.next_seq, seq)
            return
        if seq > self.next_seq:
            missing = seq - self.next_seq
            self.gaps.append((len(self.buf), missing))
            self.gap_bytes += missing
            self.next_seq = seq
        elif seq < self.next_seq:
            overlap = self.next_seq - seq
            if overlap >= n:
                self.fed += n
                self.retrans_bytes += n
                return
            self.retrans_bytes += overlap
            self.ooo_bytes += 0
            payload = payload[overlap:]
            n = len(payload)
        self.fed += n
        room = MAX_STREAM_BYTES - len(self.buf)
        if budget is not None:
            room = min(room, budget.left)
        if room <= 0:
            self.cap_bytes += n
            self.next_seq += n
            return
        if n > room:
            self.cap_bytes += n - room
            payload = payload[:room]
            n = room
        if budget is not None:
            budget.take(n)
        self.buf.extend(payload)
        self.next_seq += n


class TcpStream(object):
    __slots__ = ("key", "a", "b", "app", "notes", "client_is_a")

    def __init__(self, key):
        self.key = key
        self.a = TcpDirection()
        self.b = TcpDirection()
        self.app = None
        self.notes = []
        self.client_is_a = True

    def direction_for(self, frame):
        if (frame.src, frame.sport) == (self.key[0], self.key[1]):
            return self.a
        return self.b


class FragmentTable(object):
    """IPv4 fragment reassembly with an honest account of what never arrived."""

    def __init__(self):
        self.pending = {}
        self.completed = 0
        self.failed = 0

    def add(self, frame, parked=0):
        key = (frame.src, frame.dst, frame.ip_id, frame.proto)
        entry = self.pending.get(key)
        if entry is None:
            if len(self.pending) >= MAX_FRAGMENTS:
                return None, "ip_fragment_incomplete"
            entry = {"parts": {}, "total": None, "first_ts": frame.pkt.ts,
                     "indices": [], "seen": 0, "last_ts": frame.pkt.ts, "parked": 0}
            self.pending[key] = entry
        payload = bytes(frame.payload)
        offset = frame.frag_offset
        entry["parts"][offset] = payload
        entry["parked"] += parked
        entry["seen"] += 1
        entry["last_ts"] = frame.pkt.ts
        if len(entry["indices"]) < 32:
            entry["indices"].append(frame.pkt.index)
        if not frame.more_frags:
            entry["total"] = offset + len(payload)
        return key, None

    def try_complete(self, key):
        entry = self.pending.get(key)
        if not entry or entry["total"] is None:
            return None
        total = entry["total"]
        chunks = []
        cursor = 0
        for offset in sorted(entry["parts"]):
            if offset > cursor:
                return None  # still a hole
            data = entry["parts"][offset]
            if offset + len(data) > cursor:
                chunks.append(data[cursor - offset:])
                cursor = offset + len(data)
        if cursor < total:
            return None
        del self.pending[key]
        self.completed += 1
        return b"".join(chunks), entry

    def unresolved(self):
        """Bytes that arrived in fragments we could never reassemble."""
        result = []
        for key, entry in self.pending.items():
            have = sum(len(p) for p in entry["parts"].values())
            result.append({
                "key": "%s>%s id=%s proto=%s" % (key[0], key[1], key[2], key[3]),
                "bytes": have,
                "fragments": entry["seen"],
                "packets": entry["indices"],
            })
            self.failed += 1
        self.pending = {}
        return result
