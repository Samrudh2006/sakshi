"""The analysis pass: capture -> decode -> reassemble -> parse -> account."""

import os
import time

from . import capture, decode, ledger as L, proto, streams

UDP_OPAQUE = {
    123: "NTP", 137: "NetBIOS-NS", 138: "NetBIOS-DGM", 1900: "SSDP",
    500: "IKE", 4500: "IPsec NAT-T", 1812: "RADIUS", 1813: "RADIUS-acct",
    514: "syslog", 520: "RIP", 111: "portmapper", 3702: "WS-Discovery",
    3478: "STUN", 3479: "STUN", 69: "TFTP", 2055: "NetFlow", 9999: "NetFlow",
}

HTTP_PORTS = {80, 8000, 8080, 8081, 8888, 3128, 8008, 5000}
TLS_PORTS = {443, 8443, 9443, 993, 995, 465, 636, 5061, 990, 5986, 8883}
CLEAR_PORTS = {21: "ftp", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap",
               23: "telnet", 119: "nntp", 1433: "mssql"}


def reassemble(parts):
    """Join (offset, bytes) pairs into one body, and count the holes between them.

    Order is by offset, not by arrival: a capture can be missing a middle write, and
    concatenating what arrived would silently move every later byte to the wrong place. A hole is
    returned as a byte count so the caller can report a file that is partly missing as partly
    missing.
    """
    joined = bytearray()
    gaps = 0
    for offset, data in sorted(parts, key=lambda p: p[0]):
        if offset > len(joined):
            gaps += offset - len(joined)
        joined += data
    return bytes(joined), gaps



# What a carved body is called when its first bytes match no known magic. The body is
# still hashed and reported: the kind is a label, not the condition for keeping the file.
UNIDENTIFIED = "unidentified bytes"

class Analysis(object):
    def __init__(self, path):
        self.path = path
        self.stats = None
        self.ledger = L.Ledger()
        self.flows = streams.FlowTable()
        self.streams = {}
        self.budget = streams.BufferBudget()
        self.dns = []
        self.tls = []
        self.http = []
        self.files = []
        self.creds = []
        self.snmp = []
        self.modbus = []
        self.s7 = []
        self.iec104 = []
        self.dnp3 = []
        self.bacnet = []
        self.opcua = []
        self.smb = []
        self.rdp = []
        self.kerberos = []
        self.stream_records = []
        self.stream_gaps = []
        self.stream_gap_bytes = 0
        self.unread_streams = []
        self.fragment_failures = []
        self.notes = []
        self.stopped_early = False
        self.duration_s = 0.0
        self.packets_seen = 0

    def _udp(self, frame):
        payload = frame.payload
        frame_ts = frame.pkt.ts
        n = len(payload)
        if n == 0:
            return
        led = self.ledger
        led.add(L.PENDING, n)
        sport, dport = frame.sport, frame.dport
        where = "packet %d" % frame.pkt.index
        if 53 in (sport, dport) or 5353 in (sport, dport) or 5355 in (sport, dport):
            msg = proto.parse_dns(payload)
            if msg:
                led.resolve(msg["parsed_bytes"], L.INSPECTED)
                if n > msg["parsed_bytes"]:
                    led.resolve(n - msg["parsed_bytes"], reason="dns_unknown_rr")
                msg["ts"] = frame.pkt.ts
                msg["src"] = frame.src
                msg["dst"] = frame.dst
                msg["packet"] = frame.pkt.index
                msg["transport"] = "UDP"
                self.dns.append(msg)
                return
        if 88 in (sport, dport) and proto.looks_like_kerberos(payload, tcp=False):
            parsed = proto.parse_kerberos(payload, tcp=False)
            led.resolve(parsed["parsed_bytes"], L.INSPECTED)
            if n > parsed["parsed_bytes"]:
                led.resolve(n - parsed["parsed_bytes"], reason="kerberos_not_framed")
            for msg in parsed["messages"]:
                msg.update({"ts": frame.pkt.ts, "src": frame.src, "dst": frame.dst,
                            "sport": sport, "dport": dport, "transport": "UDP",
                            "packet": frame.pkt.index, "stream": None})
                self.kerberos.append(msg)
            return
        if 443 in (sport, dport) and proto.looks_like_quic(payload, sport, dport):
            led.resolve(n)
            led.unread_encrypted("quic_encrypted", n, where)
            self.tls.append({"kind": "quic", "ts": frame.pkt.ts, "src": frame.src,
                             "dst": frame.dst, "sport": sport, "dport": dport,
                             "sni": None, "ja3": None, "packets": [frame.pkt.index]})
            return
        if 47808 in (sport, dport) or proto.looks_like_bacnet_ip(payload):
            parsed = proto.parse_bacnet_ip(payload)
            datagram = parsed["frame"]
            if datagram is None:
                led.resolve(n, reason=parsed["reason"] or "bacnet_not_decoded", where=where)
            else:
                led.resolve(parsed["parsed_bytes"], L.INSPECTED)
                if n > parsed["parsed_bytes"]:
                    led.resolve(n - parsed["parsed_bytes"], reason="bacnet_trailing_bytes")
                datagram.update({"ts": frame_ts, "src": frame.src, "dst": frame.dst,
                                 "sport": sport, "dport": dport, "packet": frame.pkt.index})
                self.bacnet.append(datagram)
            return
        if 161 in (sport, dport) or 162 in (sport, dport):
            community = proto.parse_snmp_community(payload)
            if community:
                led.resolve(n, L.INSPECTED)
                self.snmp.append({"ts": frame.pkt.ts, "src": frame.src, "dst": frame.dst,
                                  "community": community["community"],
                                  "version": community["version"],
                                  "packet": frame.pkt.index})
            else:
                led.resolve(n, reason="udp_opaque_protocol")
            return
        for port in (sport, dport):
            if port in UDP_OPAQUE:
                led.resolve(n, reason="udp_opaque_protocol")
                return
        led.resolve(n, reason="no_parser_for_udp_payload", where=where)

    def _tcp(self, frame):
        key = (tuple(sorted([(frame.src, frame.sport), (frame.dst, frame.dport)])), "TCP")
        st = self.streams.get(key)
        if st is None:
            if len(self.streams) >= streams.MAX_STREAMS:
                if len(frame.payload):
                    self.ledger.add(L.PENDING, len(frame.payload))
                    self.ledger.resolve(len(frame.payload), reason="stream_buffer_cap",
                                        where="packet %d" % frame.pkt.index)
                return
            st = streams.TcpStream(key)
            self.streams[key] = st
        flags = frame.tcp_flags
        if flags & decode.TCP_SYN and not flags & decode.TCP_ACK:
            st.client_is_a = (frame.src, frame.sport) == key[0][0]
        direction = st.a if (frame.src, frame.sport) == key[0][0] else st.b
        if len(frame.payload):
            self.ledger.add(L.PENDING, len(frame.payload))
            direction.parked += len(frame.payload)
            direction.feed(frame.seq, bytes(frame.payload), frame.pkt.ts, frame.pkt.index,
                           budget=self.budget)

    def _close_stream(self, key, st, why):
        client = st.a if st.client_is_a else st.b
        server = st.b if st.client_is_a else st.a
        client_buf = bytes(client.buf)
        server_buf = bytes(server.buf)
        sport, dport = key[0][0][1], key[0][1][1]
        app = None
        if 53 in (sport, dport):
            app = "dns-tcp"
        # A signature beats a port: cleartext HTTP on 443 is a real thing (a misconfigured
        # server, a tunnel) and reading the port first left those bytes unread with no parser.
        elif proto.looks_like_http(client_buf) or proto.looks_like_http(server_buf):
            app = "http"
        elif proto.looks_like_ssh(client_buf) or proto.looks_like_ssh(server_buf):
            app = "ssh"
        elif (proto.looks_like_tls(client_buf) or proto.looks_like_tls(server_buf)
              or sport in TLS_PORTS or dport in TLS_PORTS):
            app = "tls"
        elif sport in HTTP_PORTS or dport in HTTP_PORTS:
            app = "http"
        elif 502 in (sport, dport) or proto.looks_like_modbus(client_buf, server_buf):
            app = "modbus"
        elif 102 in (sport, dport) or proto.looks_like_s7comm(client_buf, server_buf):
            app = "s7comm"
        elif 2404 in (sport, dport) or proto.looks_like_iec104(client_buf, server_buf):
            app = "iec104"
        elif 20000 in (sport, dport) or proto.looks_like_dnp3(client_buf, server_buf):
            app = "dnp3"
        elif 4840 in (sport, dport) or proto.looks_like_opcua(client_buf, server_buf):
            app = "opcua"
        elif 88 in (sport, dport) or proto.looks_like_kerberos(client_buf, tcp=True):
            app = "kerberos"
        elif 3389 in (sport, dport) or proto.looks_like_rdp(client_buf) \
                or proto.looks_like_rdp(server_buf):
            app = "rdp"
        elif (445 in (sport, dport) or 139 in (sport, dport)
              or proto.looks_like_smb(client_buf) is not None
              or proto.looks_like_smb(server_buf) is not None):
            app = "smb"
        else:
            for port in (sport, dport):
                if port in CLEAR_PORTS:
                    app = CLEAR_PORTS[port]
                    break

        parsed_a = parsed_b = 0
        enc_a = enc_b = 0
        record = {"key": "%s:%s <-> %s:%s" % (key[0][0][0], key[0][0][1], key[0][1][0], key[0][1][1]),
                  "app": app or "unknown", "bytes_client": len(client_buf),
                  "bytes_server": len(server_buf), "closed_by": why,
                  "packets": client.packet_indices[:8] + server.packet_indices[:8],
                  "gaps": client.gaps[:5], "gap_bytes": client.gap_bytes + server.gap_bytes,
                  "started_mid_capture": client.started_mid_capture}

        if app == "tls":
            info = proto.analyze_tls(client_buf)
            info_s = proto.analyze_tls(server_buf)
            if info or info_s:
                info = info or {}
                info_s = info_s or {}
                parsed_a = info.get("parsed_bytes", 0)
                parsed_b = info_s.get("parsed_bytes", 0)
                enc_a = info.get("appdata_bytes", 0)
                enc_b = info_s.get("appdata_bytes", 0)
                ch = info.get("client_hello")
                certs = info_s.get("certs") or info.get("certs") or []
                session = {
                    "kind": "tls", "ts": client.first_ts, "src": key[0][0][0],
                    "dst": key[0][1][0], "sport": key[0][0][1], "dport": key[0][1][1],
                    "sni": ch.get("sni") if ch else None,
                    "alpn": ch.get("alpn") if ch else [],
                    "ja3": ch.get("ja3") if ch else None,
                    "version": (ch.get("supported_versions") or [ch.get("version")])[0] if ch else None,
                    "certs": certs, "appdata_bytes": enc_a + enc_b,
                    "packets": client.packet_indices[:4] + server.packet_indices[:4],
                }
                self.tls.append(session)
                record["sni"] = session["sni"]
                record["appdata_bytes"] = enc_a + enc_b
            else:
                app = "unknown"
        if app == "http":
            req = proto.analyze_http(client_buf)
            resp = proto.analyze_http(server_buf)
            if req:
                parsed_a = req["parsed_bytes"]
            if resp:
                parsed_b = resp["parsed_bytes"]
            this_connection = []
            if req:
                for tx in req["transactions"]:
                    if tx["kind"] != "request":
                        continue
                    headers = tx["headers"]
                    auth = headers.get("authorization", "")
                    entry = {
                        "ts": client.first_ts, "src": key[0][0][0], "dst": key[0][1][0],
                        "sport": key[0][0][1], "dport": key[0][1][1],
                        "method": tx["method"], "target": tx["target"][:300],
                        "host": headers.get("host"), "user_agent": headers.get("user-agent"),
                        "referer": headers.get("referer"),
                        "body_length": tx["body_length"],
                        "packets": client.packet_indices[:4],
                    }
                    if auth.lower().startswith("basic "):
                        decoded = proto._decode_basic(auth[6:])
                        if decoded:
                            self.creds.append({"protocol": "HTTP Basic auth", "ts": client.first_ts,
                                               "src": key[0][0][0], "dst": key[0][1][0],
                                               "username": decoded[0], "password": decoded[1],
                                               "detail": "%s %s" % (tx["method"], tx["target"][:120]),
                                               "packet": client.packet_indices[0] if client.packet_indices else None})
                    ctype = headers.get("content-type", "")
                    if "application/x-www-form-urlencoded" in ctype and tx["body"]:
                        fields = _form_fields(tx["body"])
                        for key_name in ("password", "passwd", "pwd", "pass"):
                            if key_name in fields:
                                self.creds.append({
                                    "protocol": "HTTP form (cleartext)", "ts": client.first_ts,
                                    "src": key[0][0][0], "dst": key[0][1][0],
                                    "username": fields.get("username") or fields.get("user") or fields.get("email"),
                                    "password": fields[key_name],
                                    "detail": "%s %s" % (tx["method"], tx["target"][:120]),
                                    "packet": client.packet_indices[0] if client.packet_indices else None})
                                break
                    entry["paired"] = False
                    entry["status"] = None
                    entry["content_type"] = None
                    entry["response_bytes"] = None
                    entry["response_body_bytes"] = None
                    entry["carved"] = False
                    self.http.append(entry)
                    this_connection.append(entry)
                    body = tx["body"]
                    if body and len(body) >= 64:
                        # Same rule as a response body: an upload is a file whether or not its
                        # head matches a known magic, and the magic only names the kind.
                        h = proto.hashes(body)
                        self.files.append({
                            "sha256": h["sha256"], "md5": h["md5"], "size": len(body),
                            "kind": proto.identify(body) or UNIDENTIFIED, "ts": client.first_ts,
                            "src": key[0][0][0], "dst": key[0][1][0],
                            "method": tx["method"],
                            "url": (headers.get("host") or "") + tx["target"][:200],
                            "url_source": "request",
                            "direction": "upload", "packets": client.packet_indices[:3],
                        })
            # A response often carries no URL of its own: the client's request is what names the
            # file, and the client's request is also what a status code belongs to. Pair the two
            # positionally on the same connection - HTTP/1.x answers in order - and record the pair
            # on the request, so a request is never left saying nothing about what came back.
            requests = [t for t in (req["transactions"] if req else []) if t["kind"] == "request"]
            responses = [t for t in (resp["transactions"] if resp else []) if t["kind"] == "response"]
            answered = this_connection
            for position, answer in enumerate(responses):
                if position >= len(answered):
                    break
                entry = answered[position]
                headers = answer["headers"]
                body = answer.get("body") or b""
                entry["paired"] = True
                entry["status"] = answer.get("status")
                entry["content_type"] = headers.get("content-type")
                entry["response_bytes"] = len(body)
                entry["response_body_bytes"] = len(body)
                entry["carved"] = bool(body) and len(body) >= 64
            if resp:
                for position, tx in enumerate(responses):
                    headers = tx["headers"]
                    body = tx["body"]
                    if not body or len(body) < 64:
                        continue
                    # A body is a file whether or not its first bytes match a known magic:
                    # dropping the ones that do not is how a 4,697-byte shell script at
                    # 2.56.127.220/7b5b0547a6391d, complete in the capture with its own
                    # Content-Length, went unreported. The magic only names the kind.
                    kind = proto.identify(body) or UNIDENTIFIED
                    h = proto.hashes(body)
                    declared = headers.get("content-location") or headers.get("x-url")
                    asked_for = None
                    if position < len(requests):
                        asked = requests[position]["headers"].get("host") or ""
                        if asked.strip():
                            asked_for = asked.strip() + requests[position]["target"][:200]
                    self.files.append({
                        "sha256": h["sha256"], "md5": h["md5"], "size": len(body),
                        "kind": kind, "ts": server.first_ts,
                        "src": key[0][1][0], "dst": key[0][0][0],
                        "status": tx.get("status"), "content_type": headers.get("content-type"),
                        "url": declared or asked_for,
                        # "declared" is the response's own URL; "inferred" is the host and path
                        # the client asked for, which is not the same claim and is marked as such.
                        "url_source": "declared" if declared else ("inferred" if asked_for else None),
                        "direction": "download", "packets": server.packet_indices[:3],
                    })
        elif app == "dns-tcp":
            pos = 0
            while pos + 2 <= len(client_buf):
                ln = (client_buf[pos] << 8) | client_buf[pos + 1]
                if pos + 2 + ln > len(client_buf):
                    break
                msg = proto.parse_dns(memoryview(client_buf[pos + 2:pos + 2 + ln]))
                if msg:
                    msg["ts"] = client.first_ts
                    msg["src"] = key[0][0][0]
                    msg["dst"] = key[0][1][0]
                    msg["packet"] = client.packet_indices[0] if client.packet_indices else None
                    msg["transport"] = "TCP"
                    self.dns.append(msg)
                pos += 2 + ln
            parsed_a = pos
        elif app == "modbus":
            # Industrial traffic has no authentication and no encryption, so it is
            # read rather than parked: a write to a holding register is a setpoint
            # change, and the bytes are inspected the moment the PDU is understood.
            client_pdus = proto.parse_modbus(client_buf)
            server_pdus = proto.parse_modbus(server_buf)
            parsed_a = client_pdus["parsed_bytes"]
            parsed_b = server_pdus["parsed_bytes"]
            for pdus, direction, src, dst in ((client_pdus, "request", key[0][0][0], key[0][1][0]),
                                              (server_pdus, "response", key[0][1][0], key[0][0][0])):
                for tx in pdus["transactions"]:
                    entry = {"ts": client.first_ts, "src": src, "dst": dst,
                             "sport": sport, "dport": dport, "direction": direction,
                             "unit": tx["unit"], "function": tx["function"],
                             "name": tx["name"], "kind": tx["kind"],
                             "address": tx.get("address"), "value": tx.get("value"),
                             "exception": tx["exception"],
                             "packet": client.packet_indices[0] if client.packet_indices else None,
                             "stream": record["key"]}
                    self.modbus.append(entry)
        elif app == "s7comm":
            # S7 control traffic is clear text: a block download, a PLC stop or a
            # write to a DB is readable bytes, and parking them is what makes an
            # OT capture read as quiet when it is not.
            client_pdus = proto.parse_s7comm(client_buf)
            server_pdus = proto.parse_s7comm(server_buf)
            # A TPKT frame whose payload is not S7 (another ISO-TSAP protocol
            # sharing port 102) is framing we read and content we did not: those
            # bytes are named unread, never counted as inspected.
            for direction, result in ((client, client_pdus), (server, server_pdus)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="s7_payload_not_decoded",
                                            where=record["key"], proto=app)
            parsed_a = client_pdus["parsed_bytes"] - client_pdus["undecoded_bytes"]
            parsed_b = server_pdus["parsed_bytes"] - server_pdus["undecoded_bytes"]
            for pdus, direction, src, dst in ((client_pdus, "request", key[0][0][0], key[0][1][0]),
                                              (server_pdus, "response", key[0][1][0], key[0][0][0])):
                for pdu in pdus["pdus"]:
                    self.s7.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "pdu": pdu.get("pdu") or pdu["cotp_name"],
                        "service": pdu.get("service_name"),
                        "items": pdu.get("items"),
                        "userdata": pdu.get("userdata"),
                        "pi_service": pdu.get("pi_service"),
                        "pi_meaning": pdu.get("pi_meaning"),
                        "param_text": pdu.get("param_text"),
                        "error_class": pdu.get("error_class"),
                        "bytes": pdu["bytes"],
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "iec104":
            # A utility's control channel: measurements in, commands out, and no
            # authentication in the protocol. The APDUs are read rather than
            # parked, and anything that does not frame is named unread.
            client_pdus = proto.parse_iec104(client_buf)
            server_pdus = proto.parse_iec104(server_buf)
            for direction, result in ((client, client_pdus), (server, server_pdus)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="iec104_not_framed",
                                            where=record["key"], proto=app)
            parsed_a = client_pdus["parsed_bytes"] - client_pdus["undecoded_bytes"]
            parsed_b = server_pdus["parsed_bytes"] - server_pdus["undecoded_bytes"]
            for pdus, direction, src, dst in ((client_pdus, "request", key[0][0][0], key[0][1][0]),
                                              (server_pdus, "response", key[0][1][0], key[0][0][0])):
                for apdu in pdus["apdus"]:
                    self.iec104.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "format": apdu["format"],
                        "type_id": apdu.get("type_id"),
                        "type_name": apdu.get("type_name"),
                        "cause": apdu.get("cause"),
                        "cause_name": apdu.get("cause_name"),
                        "negative": apdu.get("negative"),
                        "command": apdu.get("command"),
                        "common_address": apdu.get("common_address"),
                        "ioa": apdu.get("ioa"),
                        "value": apdu.get("value"),
                        "u_function": apdu.get("u_function"),
                        "bytes": apdu["bytes"],
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "dnp3":
            # A utility master talking to an outstation. The link layer carries a
            # CRC over the header and over every 16-byte block, so these frames are
            # checked as well as read; a frame that fails its CRC is not inspected
            # bytes and is named unread.
            client_pdus = proto.parse_dnp3(client_buf)
            server_pdus = proto.parse_dnp3(server_buf)
            for direction, result in ((client, client_pdus), (server, server_pdus)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="dnp3_not_framed",
                                            where=record["key"], proto=app)
            parsed_a = client_pdus["parsed_bytes"] - client_pdus["undecoded_bytes"]
            parsed_b = server_pdus["parsed_bytes"] - server_pdus["undecoded_bytes"]
            for pdus, direction, src, dst in ((client_pdus, "request", key[0][0][0], key[0][1][0]),
                                              (server_pdus, "response", key[0][1][0], key[0][0][0])):
                for frame in pdus["frames"]:
                    self.dnp3.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "link_direction": frame["direction"],
                        "source": frame["source"], "destination": frame["destination"],
                        "app_function": frame.get("app_function"),
                        "app_function_name": frame.get("app_function_name"),
                        "objects": frame.get("objects"),
                        "object_names": frame.get("object_names"),
                        "control_operation": frame.get("control_operation"),
                        "bytes": frame["bytes"],
                        "crc_errors": pdus["crc_errors"],
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "opcua":
            # The framing and the security header are read; the service payload is
            # not, and it is named for what it is: plaintext behind a None policy,
            # or opaque behind a real one.
            client_pdus = proto.parse_opcua(client_buf)
            server_pdus = proto.parse_opcua(server_buf)
            for direction, result in ((client, client_pdus), (server, server_pdus)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="opcua_not_framed", where=record["key"], proto=app)
            parsed_a = client_pdus["parsed_bytes"] - client_pdus["undecoded_bytes"]
            parsed_b = server_pdus["parsed_bytes"] - server_pdus["undecoded_bytes"]
            for pdus, direction, src, dst in ((client_pdus, "request", key[0][0][0], key[0][1][0]),
                                              (server_pdus, "response", key[0][1][0], key[0][0][0])):
                for msg in pdus["messages"]:
                    self.opcua.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "type": msg["type"], "type_name": msg["type_name"],
                        "chunk": msg["chunk"], "size": msg["size"],
                        "secure_channel_id": msg.get("secure_channel_id"),
                        "security_policy": msg.get("security_policy"),
                        "security_policy_none": msg.get("security_policy_none"),
                        "endpoint": msg.get("endpoint"),
                        "request_id": msg.get("request_id"),
                        "header_bytes": msg["header_bytes"],
                        "payload_bytes": msg["payload_bytes"],
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "smb":
            # SMB1 and SMB2 framing, the negotiate dialects, the NTLMSSP fields of
            # session setup, the share of a tree connect and the file of a create.
            # File data is not reassembled: the payload behind the header is named
            # unread rather than counted as inspected.
            client_msgs = proto.parse_smb(client_buf)
            server_msgs = proto.parse_smb(server_buf)
            # A create names the file, its response carries the id the session uses, and the
            # read and write messages after it carry that id. Joining the three is what lets a
            # carved body be reported under the name the client asked for rather than a hex id.
            named = {}
            for result in (client_msgs, server_msgs):
                for msg in result["messages"]:
                    if msg.get("command_name") == "create" and msg.get("path"):
                        named[msg.get("message_id")] = msg["path"]
            for result in (client_msgs, server_msgs):
                for msg in result["messages"]:
                    if msg.get("file_id") and msg.get("message_id") in named:
                        named[msg["file_id"]] = named[msg["message_id"]]
            # A file is not one message: a 1.5 MB PDF arrives as twenty-three 64 KB writes of the
            # same file id, each with its offset inside the file. Joining them by offset is what
            # turns twenty-three carved bodies into one carved file, and a hole between two
            # offsets is recorded as a hole rather than closed by concatenating what arrived.
            # A read response carries no offset in the file; its request does. Pairing the two
            # by message id is what gives a download the same placeable bytes a write already
            # has, so both directions join the same way.
            read_offsets = {}
            for result in (client_msgs, server_msgs):
                for msg in result["messages"]:
                    if msg.get("command_name") == "read" and not msg["response"] \
                            and msg.get("file_offset") is not None:
                        read_offsets[msg.get("message_id")] = (msg["file_offset"], msg["file_id"])
            chunks = {}
            for result, direction, src, dst in ((client_msgs, "request", key[0][0][0], key[0][1][0]),
                                                (server_msgs, "response", key[0][1][0], key[0][0][0])):
                for msg in result["messages"]:
                    if msg.get("data") and msg.get("command_name") == "write" \
                            and msg.get("file_offset") is not None:
                        chunks.setdefault((record["key"], msg["file_id"], "upload"), []).append(
                            (msg["file_offset"], msg["data"]))
                    elif msg.get("data") and msg.get("command_name") == "read":
                        paired = read_offsets.get(msg.get("message_id"))
                        if paired:
                            chunks.setdefault((record["key"], paired[1], "download"), []).append(
                                (paired[0], msg["data"]))
            for (stream_key, file_id, flow), parts in chunks.items():
                joined, gaps = reassemble(parts)
                h = proto.hashes(joined)
                self.files.append({
                    "sha256": h["sha256"], "md5": h["md5"], "size": len(joined),
                    "kind": proto.identify(joined), "ts": client.first_ts,
                    "src": key[0][0][0], "dst": key[0][1][0],
                    # The direction is part of the key: a file written and read back in one
                    # session is two transfers, and joining them would invent a file nobody sent.
                    "method": "SMB2 write" if flow == "upload" else "SMB2 read",
                    "url": named.get(file_id) or file_id,
                    "direction": flow, "chunks": len(parts), "gap_bytes": gaps,
                    "packets": client.packet_indices[:3],
                })
            for direction, result in ((client, client_msgs), (server, server_msgs)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="smb_not_framed", where=record["key"], proto=app)
            parsed_a = client_msgs["parsed_bytes"]
            parsed_b = server_msgs["parsed_bytes"]
            for result, direction, src, dst in ((client_msgs, "request", key[0][0][0], key[0][1][0]),
                                                (server_msgs, "response", key[0][1][0], key[0][0][0])):
                for msg in result["messages"]:
                    nt = msg.get("ntlmssp") or {}
                    body = msg.get("data")
                    joined_read = (msg.get("command_name") == "read"
                                   and read_offsets.get(msg.get("message_id")))
                    if body and not (msg.get("command_name") == "write"
                                     and msg.get("file_offset") is not None) and not joined_read:
                        # The bytes behind an SMB2 read or write header are file content, and
                        # the header is enough to say which file: hash it and report it the way
                        # an HTTP body is reported, instead of calling the payload unread.
                        h = proto.hashes(body)
                        self.files.append({
                            "sha256": h["sha256"], "md5": h["md5"], "size": len(body),
                            "kind": proto.identify(body) or UNIDENTIFIED,
                            "ts": client.first_ts, "src": src, "dst": dst,
                            "method": "SMB2 %s" % msg["command_name"],
                            "url": named.get(msg.get("file_id")) or (msg.get("file_id") or ""),
                            "direction": "download" if msg["response"] else "upload",
                            "packets": client.packet_indices[:3],
                        })
                    self.smb.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "protocol": msg["protocol"],
                        "command": msg["command"], "command_name": msg["command_name"],
                        "response": msg["response"], "status": msg["status"],
                        "message_id": msg.get("message_id"),
                        "tree_id": msg.get("tree_id"), "session_id": msg.get("session_id"),
                        "dialects": msg.get("dialect_names") or [],
                        "share": msg.get("share"), "path": msg.get("path"),
                        "ntlm_type": nt.get("type_name"), "ntlm_domain": nt.get("domain"),
                        "ntlm_user": nt.get("user"), "ntlm_workstation": nt.get("workstation"),
                        "ntlm_v1": nt.get("ntlm_v1"),
                        "nt_response_bytes": nt.get("nt_response_bytes"),
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "rdp":
            # The X.224 connection exchange: who asked, and with what security. The
            # session itself is encrypted and stays unread, and is named as such.
            client_msgs = proto.parse_rdp(client_buf)
            server_msgs = proto.parse_rdp(server_buf)
            negotiated = {name for result in (client_msgs, server_msgs)
                          for msg in result["messages"] for name in (msg.get("protocols") or [])}
            encrypted_session = bool(negotiated & {"TLS", "CredSSP", "HYBRID", "HYBRID_EX"})
            for result, direction in ((client_msgs, client), (server_msgs, server)):
                if result["undecoded_bytes"] and not encrypted_session:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="rdp_not_framed", where=record["key"], proto=app)
            parsed_a = client_msgs["parsed_bytes"]
            parsed_b = server_msgs["parsed_bytes"]
            if encrypted_session:
                # Once TLS or CredSSP is negotiated the rest of the session is
                # encrypted by design: it belongs in the encrypted column, not in
                # the unread one, and saying so is the difference between a gap and
                # a decision.
                enc_a = max(0, client_msgs["undecoded_bytes"])
                enc_b = max(0, server_msgs["undecoded_bytes"])
            for result, direction, src, dst in ((client_msgs, "request", key[0][0][0], key[0][1][0]),
                                                (server_msgs, "response", key[0][1][0], key[0][0][0])):
                for msg in result["messages"]:
                    self.rdp.append({
                        "ts": client.first_ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport, "direction": direction,
                        "x224": msg["x224_name"], "tpkt_length": msg["tpkt_length"],
                        "cookie": msg.get("cookie"),
                        "account": msg.get("cookie_account"),
                        "negotiation": msg.get("neg_type_name"),
                        "protocols": msg.get("protocols") or [],
                        "protocol_bits": msg.get("protocol_bits"),
                        "packet": client.packet_indices[0] if client.packet_indices else None,
                        "stream": record["key"]})
        elif app == "kerberos":
            # AS-REQ, TGS-REQ and the KDC's answers, over the TCP framing Kerberos
            # uses there: a four-byte length in front of each message.
            client_msgs = proto.parse_kerberos(client_buf, tcp=True)
            server_msgs = proto.parse_kerberos(server_buf, tcp=True)
            for result, direction in ((client_msgs, client), (server_msgs, server)):
                if result["undecoded_bytes"]:
                    take = min(result["undecoded_bytes"], direction.parked)
                    if take:
                        self.ledger.resolve(take, reason="kerberos_not_framed",
                                            where=record["key"], proto=app)
            parsed_a = client_msgs["parsed_bytes"]
            parsed_b = server_msgs["parsed_bytes"]
            for result, direction, src, dst in ((client_msgs, "request", key[0][0][0], key[0][1][0]),
                                                (server_msgs, "response", key[0][1][0], key[0][0][0])):
                for msg in result["messages"]:
                    msg.update({"ts": client.first_ts, "src": src, "dst": dst,
                                "sport": sport, "dport": dport, "transport": "TCP",
                                "packet": client.packet_indices[0] if client.packet_indices else None,
                                "stream": record["key"]})
                    self.kerberos.append(msg)
        elif app in ("ftp", "smtp", "pop3", "imap", "telnet"):
            if app == "ftp":
                found = proto.parse_ftp(client_buf) + proto.parse_ftp(server_buf)
            elif app == "smtp":
                found = proto.parse_smtp(client_buf) + proto.parse_smtp(server_buf)
            elif app in ("pop3", "imap"):
                found = proto.parse_pop3_imap(client_buf)
            else:
                found = proto.parse_telnet(server_buf)
            parsed_a = len(client_buf)
            parsed_b = len(server_buf)
            for cred in found:
                if cred.get("password"):
                    self.creds.append({"protocol": app.upper(), "ts": client.first_ts,
                                       "src": key[0][0][0], "dst": key[0][1][0],
                                       "username": cred.get("username"),
                                       "password": cred.get("password"),
                                       "detail": app.upper(),
                                       "packet": client.packet_indices[0] if client.packet_indices else None})
        elif app == "ssh":
            parsed_a = min(len(client_buf), 256)
            parsed_b = min(len(server_buf), 256)
            enc = (len(client_buf) - parsed_a) + (len(server_buf) - parsed_b)
            if enc > 0:
                self.ledger.resolve(enc)
                self.ledger.unread_encrypted("ssh_encrypted", enc, record["key"], proto=app)

        for direction, parsed, enc in ((client, parsed_a, enc_a), (server, parsed_b, enc_b)):
            if direction.parked == 0:
                continue
            # Resolve exactly what this direction parked, so one stream can
            # never consume another stream's accounting.
            remaining = direction.parked
            take = min(parsed, remaining)
            if take:
                self.ledger.resolve(take, L.INSPECTED)
                remaining -= take
            take = min(enc, remaining)
            if take:
                self.ledger.resolve(take)
                self.ledger.unread_encrypted("tls_application_data", take, record["key"], proto=app)
                remaining -= take
            take = min(direction.cap_bytes, remaining)
            if take:
                self.ledger.resolve(take, reason="stream_buffer_cap", where=record["key"], proto=app)
                remaining -= take
            take = min(direction.retrans_bytes, remaining)
            if take:
                self.ledger.resolve(take, L.INSPECTED)
                remaining -= take
            if remaining:
                if direction.gap_bytes and parsed == 0:
                    # The bytes that carried the protocol head were never in
                    # the capture, so the body could not be framed.
                    reason = "stream_head_missing"
                elif app in (None, "unknown"):
                    reason = "no_parser_for_tcp_stream"
                elif len(direction.buf) >= proto.PARSE_LIMIT:
                    reason = "stream_analysis_limit"
                else:
                    reason = "app_payload_after_parse"
                self.ledger.resolve(remaining, reason=reason, where=record["key"], proto=app)
            if direction.gap_bytes:
                # Bytes the capture never contained: counted separately, never
                # as captured bytes, because they were not there to inspect.
                self.stream_gap_bytes += direction.gap_bytes
                self.stream_gaps.append({"stream": record["key"],
                                         "missing_bytes": direction.gap_bytes,
                                         "gaps": direction.gaps[:5]})
        # "No parser read this" is not the same as "no bytes were parsed": an SMB2 session's
        # files come from its own reassembly and parsed_a stays 0, so the test is the app as
        # well as the byte count. Framed transports are named out because their payload carries
        # the transport's own headers, and a magic-to-trailer carve through them yields a
        # corrupt file with a sha256 of its own.
        # The question is per direction, not per stream. A capture that starts mid-download
        # still has a request line on the side that came first, so the stream reads as parsed
        # while the other direction - the one carrying the file - was read by nothing at all.
        # That side is exactly as blind as a stream nobody could frame, so it gets the same
        # shape and the same carve. The app test still names framed transports out.
        silent = [(side, buf) for side, buf, parsed in
                  (("client", client_buf, parsed_a), ("server", server_buf, parsed_b))
                  if parsed == 0 and len(buf) > 0]
        if silent and app in (None, "unknown", "http"):
            # Say what the bytes look like, and say plainly that nothing was parsed: a shape is
            # a lead, a guess dressed as a parse is a wrong one.
            shapes = dict((side, proto.shape(buf)) for side, buf in silent)
            record["shape"] = {
                "no_parser": "no parser; byte-level shape only",
                "silent_sides": [side for side, _ in silent],
                "client": shapes.get("client"),
                "server": shapes.get("server"),
            }
            # A stream whose start is missing has no request line to parse, and its body can still
            # be a file. Carve by magic, bounded by the format's own trailer, and report the
            # artefact - never the whole buffer, and never as bytes inspected.
            #
            # Only where no parser read the stream: a framed transport interleaves its own
            # headers into the payload, so carving a magic-to-trailer span out of an SMB2 stream
            # produced a 1,511,606-byte "PDF document" carrying 23 \xfeSMB headers inside it and
            # a sha256 of its own. A parser that read the stream knows where the file is; the
            # carve is for the streams nobody could frame.
            known = {f.get("sha256") for f in self.files}
            for side, buf in silent:
                for hit in proto.carve(buf):
                    if hit["sha256"] in known:
                        continue
                    known.add(hit["sha256"])
                    self.files.append({
                        "sha256": hit["sha256"], "md5": hit["md5"], "size": hit["size"],
                        "kind": hit["kind"], "ts": client.first_ts,
                        "src": key[0][0][0] if side == "client" else key[0][1][0],
                        "dst": key[0][1][0] if side == "client" else key[0][0][0],
                        "method": "carved from stream", "url": record["key"],
                        "direction": "upload" if side == "client" else "download",
                        "offset": hit["offset"], "packets": [],
                    })

        record["parsed_bytes"] = parsed_a + parsed_b
        record["unread_bytes"] = (client.gap_bytes + server.gap_bytes +
                                  client.cap_bytes + server.cap_bytes)
        if app in (None, "unknown"):
            self.unread_streams.append(record)
        self.stream_records.append(record)

    def finish_streams(self, why="end of capture"):
        for key, st in list(self.streams.items()):
            try:
                self._close_stream(key, st, why)
            except Exception as exc:  # a parser bug must not silently drop bytes
                self.notes.append("stream %s:%s -> %s:%s could not be parsed: %s: %s" % (
                    key[0][0][0], key[0][0][1], key[0][1][0], key[0][1][1],
                    type(exc).__name__, str(exc)[:160]))
                pending = st.a.fed + st.b.fed
                self.ledger.resolve(pending, reason="parser_error", proto=app,
                                    where="%s:%s -> %s:%s" % (key[0][0][0], key[0][0][1],
                                                              key[0][1][0], key[0][1][1]))
        self.streams = {}

    def run(self, max_seconds=None):
        started = time.time()
        self.stats = capture.CaptureStats(self.path, os.path.getsize(self.path))
        fragments = streams.FragmentTable()
        for pkt in capture.read_capture(self.path, self.stats):
            self.packets_seen += 1
            # The clock is read on every packet, not every 2000: a capture smaller than 2000
            # packets never reached a multiple, so --max-seconds was silently ignored on
            # exactly the small captures a reader uses it on. time.time() per packet is cheap
            # next to decoding one.
            if max_seconds and (time.time() - started) > max_seconds:
                self.stopped_early = True
                self.notes.append("analysis stopped after %d packet%s: the %gs time limit was "
                                  "reached, so the rest of the capture was not read"
                                  % (self.packets_seen, "" if self.packets_seen == 1 else "s",
                                     max_seconds))
                break
            frame = decode.decode(pkt, self.ledger)
            if frame.is_fragment:
                if frame.ip_version == 4:
                    self.ledger.add(L.PENDING, len(frame.payload))
                    key, _err = fragments.add(frame, len(frame.payload))
                    if key:
                        done = fragments.try_complete(key)
                        if done:
                            payload, entry = done
                            parked = entry["parked"]
                            if parked > len(payload):
                                self.ledger.resolve(parked - len(payload), L.INSPECTED)
                            self.ledger.resolve(len(payload))
                            inner = decode.Frame(pkt)
                            inner.src, inner.dst = frame.src, frame.dst
                            inner.proto = frame.proto
                            inner.ip_version = 4
                            decode._decode_l4(inner, memoryview(payload), 0, len(payload), self.ledger)
                            self._handle(inner)
                else:
                    self.ledger.unread("ipv6_fragment_not_reassembled", len(frame.payload),
                                       "packet %d" % pkt.index)
                continue
            self._handle(frame)
        for failure in fragments.unresolved():
            self.fragment_failures.append(failure)
            self.ledger.resolve(failure["bytes"], reason="ip_fragment_incomplete",
                                where=failure["key"])
        self.finish_streams()
        leftover = self.ledger.counts[L.PENDING]
        if leftover:
            self.ledger.resolve(leftover, reason="tcp_stream_never_closed", where="end of capture")
        self.duration_s = time.time() - started
        return self

    def _handle(self, frame):
        self.flows.add(frame)
        if frame.l4 == "TCP":
            self._tcp(frame)
        elif frame.l4 == "UDP":
            self._udp(frame)


def _form_fields(body):
    fields = {}
    from urllib.parse import unquote_plus
    text = body.decode("utf-8", "replace")
    for pair in text.split("&"):
        if "=" not in pair:
            continue
        k, _, v = pair.partition("=")
        try:
            fields[unquote_plus(k).lower()] = unquote_plus(v)[:200]
        except Exception:
            fields[k.lower()] = v[:200]
    return fields
