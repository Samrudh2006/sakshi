"""Byte accounting: every captured byte ends up in exactly one class."""

HEADER = "header"
INSPECTED = "inspected"
ENCRYPTED = "encrypted"
UNREAD = "unread"
PENDING = "pending"

# Unread reasons that are blind spots (we should have understood this traffic)
# versus reasons that name traffic which carries no further parseable
# structure, or that a resource limit stopped us from reading.
GAP_REASONS = {
    "unknown_ethertype",
    "unknown_ip_protocol",
    "unknown_ipv6_extension",
    "no_parser_for_tcp_stream",
    "no_parser_for_udp_payload",
    "tcp_reassembly_gap",
    "stream_head_missing",
    "ip_fragment_incomplete",
    "stream_buffer_cap",
    "stream_analysis_limit",
    "capture_truncated",
    "header_truncated",
    "app_payload_after_parse",
    "s7_payload_not_decoded",
    "compressed_body_not_inflated",
    "unknown_link_type",
    "non_initial_fragment",
    "tcp_stream_never_closed",
    "parser_error",
    "ipv6_fragment_not_reassembled",
}
OPAQUE_REASONS = {
    "icmp_data",
    "ethernet_padding",
    "udp_opaque_protocol",
    "quic_encrypted",
    "ssh_encrypted",
    "esp_encrypted",
    "tls_application_data",
    "dns_unknown_rr",
}


class Ledger(object):
    def __init__(self):
        self.counts = {HEADER: 0, INSPECTED: 0, ENCRYPTED: 0, UNREAD: 0, PENDING: 0}
        self.reasons = {}          # reason -> bytes
        self.reason_count = {}     # reason -> occurrences
        self.examples = {}         # reason -> list of "where" strings
        # Bytes we could not read, by the protocol that carried them. The reason
        # says why a byte was unread; this says what it was, which is the question
        # "where is the blind spot" rather than "what kind of blind spot is it".
        self.by_proto = {}         # protocol -> {UNREAD: bytes, ENCRYPTED: bytes}

    def _note_proto(self, proto, cls, n):
        if n <= 0:
            return
        key = proto or "framing"
        bucket = self.by_proto.setdefault(key, {UNREAD: 0, ENCRYPTED: 0})
        bucket[cls] = bucket.get(cls, 0) + n

    def add(self, cls, n):
        if n > 0:
            self.counts[cls] += n

    def unread(self, reason, n, where=None, proto=None):
        if n <= 0:
            return
        self.counts[UNREAD] += n
        self._note_proto(proto, UNREAD, n)
        self.reasons[reason] = self.reasons.get(reason, 0) + n
        self.reason_count[reason] = self.reason_count.get(reason, 0) + 1
        if where is not None:
            bucket = self.examples.setdefault(reason, [])
            if len(bucket) < 6:
                bucket.append(where)

    def resolve(self, n, cls=None, reason=None, where=None, proto=None):
        """Turn parked (pending) bytes into a final class, or into unread."""
        if n <= 0:
            return 0
        n = min(n, self.counts[PENDING])
        if n <= 0:
            return 0
        self.counts[PENDING] -= n
        if cls is not None:
            self.counts[cls] += n
        if reason is not None:
            self.unread(reason, n, where, proto=proto)
        return n

    def move(self, from_reason, to_cls, n):
        """Re-classify bytes that were parked under an unread reason."""
        if n <= 0:
            return
        have = self.reasons.get(from_reason, 0)
        n = min(n, have)
        if n <= 0:
            return
        self.reasons[from_reason] = have - n
        self.counts[UNREAD] -= n
        self.counts[to_cls] += n

    def unread_encrypted(self, reason, n, where=None, proto=None):
        """Bytes we could not read because they are encrypted by design."""
        if n <= 0:
            return
        self.counts[ENCRYPTED] += n
        self._note_proto(proto, ENCRYPTED, n)
        self.reasons[reason] = self.reasons.get(reason, 0) + n
        self.reason_count[reason] = self.reason_count.get(reason, 0) + 1
        if where is not None:
            bucket = self.examples.setdefault(reason, [])
            if len(bucket) < 6:
                bucket.append(where)

    @property
    def classified(self):
        return sum(self.counts.values())

    def gap_bytes(self):
        return sum(v for k, v in self.reasons.items() if k in GAP_REASONS)

    def opaque_bytes(self):
        return sum(v for k, v in self.reasons.items() if k in OPAQUE_REASONS)

    def unknown_reason_bytes(self):
        return sum(v for k, v in self.reasons.items()
                   if k not in GAP_REASONS and k not in OPAQUE_REASONS)

    def to_dict(self, packet_bytes=None):
        total = packet_bytes if packet_bytes is not None else self.classified
        pct = (lambda n: round(100.0 * n / total, 2)) if total else (lambda n: 0.0)
        reasons = []
        for reason in sorted(self.reasons, key=lambda r: -self.reasons[r]):
            if self.reasons[reason] <= 0:
                continue
            group = ("gap" if reason in GAP_REASONS else
                     "opaque" if reason in OPAQUE_REASONS else "unclassified")
            reasons.append({
                "reason": reason,
                "bytes": self.reasons[reason],
                "occurrences": self.reason_count.get(reason, 0),
                "percent": pct(self.reasons[reason]),
                "group": group,
                "examples": self.examples.get(reason, []),
            })
        return {
            "packet_bytes": total,
            "classes": {k: {"bytes": v, "percent": pct(v)} for k, v in self.counts.items()},
            "reasons": reasons,
            "gap_bytes": self.gap_bytes(),
            "opaque_bytes": self.opaque_bytes(),
            "unclassified_reason_bytes": self.unknown_reason_bytes(),
            "by_protocol": {k: {UNREAD: v.get(UNREAD, 0), ENCRYPTED: v.get(ENCRYPTED, 0)}
                            for k, v in sorted(self.by_proto.items(),
                                               key=lambda kv: -(kv[1].get(UNREAD, 0) + kv[1].get(ENCRYPTED, 0)))},
            "reconciled": self.classified == total,
        }
