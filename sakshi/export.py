"""Export what this capture said in the shape other tools already read.

A SOC does not run one tool. A capture that has been through this scanner is
usually also going into a conn log, a spreadsheet, or a correlation job, and the
cheapest way to be useful there is to speak the format that already exists
instead of inventing one.

`sakshi export --format conn` writes Zeek's conn.log columns as TSV. The columns
this scanner cannot fill from its own accounting are written as "-", which is
Zeek's own way of saying "not known", rather than as a zero that would read as a
measurement. What it can fill: the endpoints and ports, the transport, the
duration, the connection state from the flags it saw, and the packet and byte
counts it counted itself.

The uid is deterministic: the same flow in the same capture gets the same uid on
every run, so two exports can be diffed and a row can be cited back to a packet.
"""

import hashlib

FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto",
    "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "local_orig",
    "local_resp", "missed_bytes", "history", "orig_pkts", "orig_ip_bytes",
    "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]

UNKNOWN = "-"
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _uid(key):
    """A Zeek-shaped connection uid that is a pure function of the flow key."""
    digest = hashlib.sha1(repr(key).encode("utf-8")).digest()
    number = int.from_bytes(digest[:12], "big")
    out = []
    for _ in range(17):
        number, rem = divmod(number, 62)
        out.append(_B62[rem])
    return "C" + "".join(reversed(out))


def conn_state(flow):
    """The connection state, from the flags the capture actually carried."""
    if flow.rst:
        return "RSTO" if flow.syn else "RSTR"
    if flow.syn and flow.synack:
        return "SF" if (flow.fin or flow.rst) else "S1"
    if flow.syn:
        return "S0"
    if flow.fin:
        return "F1"
    return "OTH"


def _proto_name(proto):
    return {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(proto, str(proto))


def _flow_list(analysis):
    table = analysis.flows
    if hasattr(table, "flows"):
        return list(table.flows.values())
    return list(table)


def conn_rows(analysis):
    """One dict per flow, in the column order FIELDS names."""
    rows = []
    for flow in _flow_list(analysis):
        rows.append({
            "ts": "%.6f" % flow.first_ts,
            "uid": _uid(flow.key),
            "id.orig_h": flow.src,
            "id.orig_p": flow.sport,
            "id.resp_h": flow.dst,
            "id.resp_p": flow.dport,
            "proto": _proto_name(flow.proto),
            "service": UNKNOWN,
            "duration": "%.6f" % max(0.0, flow.last_ts - flow.first_ts),
            # This scanner counts bytes per flow, not per direction, so the two
            # directional columns stay unknown instead of being guessed at.
            "orig_bytes": UNKNOWN,
            "resp_bytes": UNKNOWN,
            "conn_state": conn_state(flow),
            "local_orig": UNKNOWN,
            "local_resp": UNKNOWN,
            "missed_bytes": UNKNOWN,
            "history": UNKNOWN,
            "orig_pkts": flow.packets,
            "orig_ip_bytes": flow.bytes,
            "resp_pkts": UNKNOWN,
            "resp_ip_bytes": UNKNOWN,
            "tunnel_parents": UNKNOWN,
        })
    return rows


def conn_tsv(analysis):
    """The conn log as text: a header line, then one tab-separated row per flow."""
    lines = ["#separator \\x09", "#fields\t" + "\t".join(FIELDS)]
    for row in conn_rows(analysis):
        lines.append("\t".join(str(row[field]) for field in FIELDS))
    return "\n".join(lines) + "\n"
