"""Application protocol parsers: DNS, TLS, HTTP/1.x, cleartext logins, files.

Each parser reports how many bytes of its input it actually understood, so the
caller can put the remainder on the ledger with a reason.
"""

import base64
import hashlib
import math
import os
import struct
import tempfile

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG",
             47: "NSEC", 48: "DNSKEY", 52: "TLSA", 64: "SVCB", 65: "HTTPS",
             255: "ANY", 257: "CAA", 10: "NULL", 13: "HINFO", 99: "SPF"}

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ", b"TRACE ")


def dns_name(buf, pos):
    """Decode a DNS name, following compression pointers."""
    labels = []
    jumped = False
    start = pos
    hops = 0
    while True:
        if pos >= len(buf):
            return ".".join(labels), len(buf)
        length = buf[pos]
        if length == 0:
            pos += 1
            if not jumped:
                start = pos
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                return ".".join(labels), len(buf)
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                start = pos + 2
            jumped = True
            hops += 1
            if hops > 32 or ptr >= len(buf):
                return ".".join(labels), start
            pos = ptr
            continue
        if length > 63:
            return ".".join(labels), start
        label = bytes(buf[pos + 1:pos + 1 + length])
        labels.append(label.decode("latin-1"))
        pos += 1 + length
        if not jumped:
            start = pos
    return ".".join(labels), start


def parse_dns(payload):
    """Parse a DNS message. Returns None when the bytes are not DNS."""
    if len(payload) < 12:
        return None
    msg_id, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", bytes(payload[:12]))
    if qd > 64 or an > 512 or ns > 64 or ar > 64:
        return None
    pos = 12
    questions = []
    for _ in range(qd):
        name, pos = dns_name(payload, pos)
        if pos + 4 > len(payload):
            return None
        qtype, qclass = struct.unpack("!HH", bytes(payload[pos:pos + 4]))
        pos += 4
        questions.append({"name": name, "type": DNS_TYPES.get(qtype, "T%d" % qtype),
                          "type_num": qtype, "class": qclass})
    answers = []
    for _ in range(an):
        name, pos = dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", bytes(payload[pos:pos + 10]))
        pos += 10
        rdata = bytes(payload[pos:pos + rdlen])
        pos += rdlen
        value = None
        if rtype == 1 and rdlen == 4:
            value = ".".join(str(b) for b in rdata)
        elif rtype == 28 and rdlen == 16:
            value = ":".join("%02x%02x" % (rdata[i], rdata[i + 1]) for i in range(0, 16, 2))
        elif rtype in (5, 2, 12):
            value, _ = dns_name(payload, pos - rdlen)
        elif rtype == 16 and rdata:
            parts = []
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                parts.append(rdata[i + 1:i + 1 + ln].decode("latin-1", "replace"))
                i += 1 + ln
            value = "".join(parts)
        answers.append({"name": name, "type": DNS_TYPES.get(rtype, "T%d" % rtype),
                        "ttl": ttl, "value": value})
    rcode = flags & 0x000F
    return {
        "id": msg_id,
        "is_response": bool(flags & 0x8000),
        "opcode": (flags >> 11) & 0x0F,
        "rcode": rcode,
        "questions": questions,
        "answers": answers,
        "parsed_bytes": pos,
        "total_bytes": len(payload),
    }


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------

TLS_CONTENT = {20: "change_cipher_spec", 21: "alert", 22: "handshake",
               23: "application_data", 24: "heartbeat"}
TLS_VERSION = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
               0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}

PARSE_LIMIT = 64 * 1024 * 1024

GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
          0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}


def _u16(buf, pos):
    return struct.unpack("!H", bytes(buf[pos:pos + 2]))[0]


def _parse_extensions(buf, pos, end):
    exts = []
    curves = []
    while pos + 4 <= end:
        etype = _u16(buf, pos)
        elen = _u16(buf, pos + 2)
        data = buf[pos + 4:pos + 4 + elen]
        exts.append(etype)
        if etype == 10:  # supported groups
            if len(data) >= 2:
                count = _u16(data, 0)
                for i in range(count):
                    if 2 + i * 2 + 2 <= len(data):
                        curves.append(_u16(data, 2 + i * 2))
        pos += 4 + elen
    return exts, curves


def _client_hello(buf, pos, end):
    """Parse a ClientHello starting at pos (after the 4-byte handshake header)."""
    if pos + 34 > end:
        return None
    legacy_version = _u16(buf, pos)
    pos += 2 + 32
    sid_len = buf[pos] if pos < end else 0
    pos += 1 + sid_len
    if pos + 2 > end:
        return None
    cs_len = _u16(buf, pos)
    pos += 2
    ciphers = []
    for i in range(cs_len // 2):
        if pos + 2 <= end:
            ciphers.append(_u16(buf, pos))
            pos += 2
    pos += cs_len - (cs_len // 2) * 2
    if pos >= end:
        return None
    comp_len = buf[pos]
    pos += 1 + comp_len
    exts, curves = [], []
    sni = None
    alpn = []
    supported_versions = []
    if pos + 2 <= end:
        ext_total = _u16(buf, pos)
        pos += 2
        ext_end = min(end, pos + ext_total)
        exts, curves = _parse_extensions(buf, pos, ext_end)
        # second pass for the fields we care about
        p = pos
        while p + 4 <= ext_end:
            etype = _u16(buf, p)
            elen = _u16(buf, p + 2)
            data = buf[p + 4:p + 4 + elen]
            if etype == 0 and len(data) >= 5:  # server_name
                name_len = _u16(data, 3)
                sni = bytes(data[5:5 + name_len]).decode("ascii", "replace") if name_len else None
            elif etype == 16 and len(data) >= 2:  # ALPN
                count = _u16(data, 0)
                q = 2
                for _ in range(count):
                    if q < len(data):
                        ln = data[q]
                        alpn.append(bytes(data[q + 1:q + 1 + ln]).decode("latin-1"))
                        q += 1 + ln
            elif etype == 43:  # supported_versions
                if len(data) >= 1:
                    ln = data[0]
                    for i in range(ln // 2):
                        supported_versions.append(_u16(data, 1 + i * 2))
            p += 4 + elen
    ciphers_ng = [c for c in ciphers if c not in GREASE]
    exts_ng = [e for e in exts if e not in GREASE]
    curves_ng = [c for c in curves if c not in GREASE]
    ja3_raw = "%d,%s,%s,%s,%s" % (legacy_version,
                                  "-".join(str(c) for c in ciphers_ng),
                                  "-".join(str(e) for e in exts_ng),
                                  "-".join(str(c) for c in curves_ng),
                                  "")
    return {
        "version": TLS_VERSION.get(legacy_version, "0x%04x" % legacy_version),
        "sni": sni,
        "alpn": alpn,
        "cipher_count": len(ciphers_ng),
        "ciphers": ciphers_ng[:12],
        "extensions": exts_ng,
        "curves": curves_ng,
        "supported_versions": [TLS_VERSION.get(v, "0x%04x" % v) for v in supported_versions],
        "ja3": hashlib.md5(ja3_raw.encode()).hexdigest(),
        "ja3_raw": ja3_raw,
    }


def _cert_fields(der):
    """Best-effort subject/issuer/SAN for a DER certificate."""
    info = {"sha256": hashlib.sha256(der).hexdigest(), "subject": None,
            "issuer": None, "san": [], "not_before": None, "not_after": None,
            "parsed": False}
    try:
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, pem)
            os.close(fd)
            import ssl
            decoded = ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        def flat(name):
            return " ".join("%s=%s" % (k, v) for tup in name for k, v in tup)
        info["subject"] = flat(decoded.get("subject", ()))
        info["issuer"] = flat(decoded.get("issuer", ()))
        info["san"] = [v for k, v in decoded.get("subjectAltName", ()) if k in ("DNS", "IP Address")]
        info["not_before"] = decoded.get("notBefore")
        info["not_after"] = decoded.get("notAfter")
        info["parsed"] = True
    except Exception as exc:  # decoder unavailable or certificate malformed
        info["parse_error"] = str(exc)[:120]
    return info


def _parse_certificate_message(buf, pos, end):
    certs = []
    try:
        if pos + 3 > end:
            return certs
        total = (buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2]
        pos += 3
        stop = min(end, pos + total)
        while pos + 3 <= stop and len(certs) < 8:
            clen = (buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2]
            pos += 3
            der = bytes(buf[pos:pos + clen])
            pos += clen
            if der:
                certs.append(_cert_fields(der))
    except Exception:
        pass
    return certs


def analyze_tls(buf, limit=PARSE_LIMIT):
    """Walk the TLS record layer over a reassembled stream buffer."""
    result = {"is_tls": False, "records": {}, "client_hello": None, "certs": [],
              "parsed_bytes": 0, "appdata_bytes": 0, "structured_bytes": 0,
              "appdata_records": 0, "server_hellos": 0, "alert_bytes": 0, "handshake_bytes": 0,
              "truncated_record_bytes": 0, "record_count": 0, "versions": set()}
    pos = 0
    n = min(len(buf), limit)
    while pos + 5 <= n:
        ctype = buf[pos]
        version = (buf[pos + 1] << 8) | buf[pos + 2]
        length = (buf[pos + 3] << 8) | buf[pos + 4]
        if ctype not in TLS_CONTENT or version < 0x0300 or version > 0x0304 or length > 18432:
            if not result["is_tls"]:
                return None
            break
        result["is_tls"] = True
        result["record_count"] += 1
        result["versions"].add(TLS_VERSION.get(version, "0x%04x" % version))
        end = pos + 5 + length
        if end > n:
            result["truncated_record_bytes"] += n - pos
            result["parsed_bytes"] += 5
            break
        name = TLS_CONTENT[ctype]
        result["records"][name] = result["records"].get(name, 0) + 5 + length
        if ctype == 23:
            result["appdata_records"] += 1
        else:
            result["structured_bytes"] += 5 + length
        if ctype == 22:
            result["handshake_bytes"] += 5 + length
            hpos = pos + 5
            while hpos + 4 <= end:
                htype = buf[hpos]
                hlen = (buf[hpos + 1] << 16) | (buf[hpos + 2] << 8) | buf[hpos + 3]
                body = hpos + 4
                if body + hlen > end:
                    break
                if htype == 1 and result["client_hello"] is None:
                    ch = _client_hello(buf, body, body + hlen)
                    if ch:
                        result["client_hello"] = ch
                elif htype == 2:
                    result["server_hellos"] += 1
                elif htype == 11:
                    result["certs"].extend(_parse_certificate_message(buf, body, body + hlen))
                hpos = body + hlen
        elif ctype == 23:
            result["appdata_bytes"] += length
        elif ctype == 21:
            result["alert_bytes"] += length
        pos = end
    # Bytes we understood: every record header, plus the body of the records
    # we parsed (handshake, alert, change-cipher-spec). Application data is
    # counted separately as encrypted and never as inspected.
    result["parsed_bytes"] = (result["structured_bytes"] +
                             5 * result["appdata_records"] +
                             result["truncated_record_bytes"])
    if not result["is_tls"]:
        return None
    return result


# --------------------------------------------------------------------------
# HTTP/1.x
# --------------------------------------------------------------------------

def _header_dict(lines):
    headers = {}
    for line in lines:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1", "replace")
    return headers


def _decode_basic(value):
    try:
        raw = base64.b64decode(value.strip())
        text = raw.decode("utf-8", "replace")
        if ":" in text:
            user, _, pw = text.partition(":")
            return user, pw
    except Exception:
        return None
    return None


def analyze_http(buf, max_transactions=2000, limit=PARSE_LIMIT):
    """Parse as many HTTP/1.x transactions as the buffer holds."""
    result = {"transactions": [], "parsed_bytes": 0, "body_bytes": 0,
              "is_http": False, "unparsed_tail": 0}
    pos = 0
    n = min(len(buf), limit)
    while pos < n and len(result["transactions"]) < max_transactions:
        head_end = buf.find(b"\r\n\r\n", pos, min(n, pos + 65536))
        if head_end < 0:
            break
        head = bytes(buf[pos:head_end])
        lines = head.split(b"\r\n")
        if not lines:
            break
        first = lines[0]
        is_request = any(first.startswith(m) for m in HTTP_METHODS)
        is_response = first.startswith(b"HTTP/1.")
        if not (is_request or is_response):
            break
        result["is_http"] = True
        headers = _header_dict(lines[1:])
        tx = {"kind": "request" if is_request else "response",
              "start_offset": pos, "headers": headers}
        if is_request:
            parts = first.split(b" ")
            tx["method"] = parts[0].decode("latin-1")
            tx["target"] = parts[1].decode("latin-1", "replace") if len(parts) > 1 else ""
        else:
            parts = first.split(b" ", 2)
            tx["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            tx["reason"] = parts[2].decode("latin-1", "replace") if len(parts) > 2 else ""
        body_start = head_end + 4
        body = b""
        consumed = body_start - pos
        if "chunked" in headers.get("transfer-encoding", "").lower():
            cursor = body_start
            chunks = []
            ok = True
            while cursor < n:
                eol = buf.find(b"\r\n", cursor, min(n, cursor + 32))
                if eol < 0:
                    ok = False
                    break
                try:
                    size = int(bytes(buf[cursor:eol]).split(b";")[0], 16)
                except ValueError:
                    ok = False
                    break
                cursor = eol + 2
                if size == 0:
                    cursor += 2
                    break
                if cursor + size + 2 > n:
                    ok = False
                    break
                chunks.append(bytes(buf[cursor:cursor + size]))
                cursor += size + 2
            body = b"".join(chunks)
            consumed = cursor - pos if ok else n - pos
        else:
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                length = 0
            if length:
                available = max(0, n - body_start)
                take = min(length, available)
                body = bytes(buf[body_start:body_start + take])
                consumed = (body_start - pos) + take
                if take < length:
                    tx["body_truncated_bytes"] = length - take
        tx["body"] = body
        tx["body_length"] = len(body)
        result["body_bytes"] += len(body)
        result["transactions"].append(tx)
        if consumed <= 0:
            break
        pos += consumed
    result["parsed_bytes"] = pos
    result["unparsed_tail"] = max(0, n - pos)
    return result if result["is_http"] else None


# --------------------------------------------------------------------------
# Cleartext logins
# --------------------------------------------------------------------------

def parse_ftp(buf):
    creds = []
    user = None
    consumed = 0
    for line in bytes(buf[:65536]).split(b"\r\n"):
        consumed += len(line) + 2
        upper = line.upper()
        if upper.startswith(b"USER "):
            user = line[5:].decode("latin-1", "replace")
        elif upper.startswith(b"PASS "):
            creds.append({"username": user, "password": line[5:].decode("latin-1", "replace")})
            user = None
        elif upper.startswith(b"AUTH "):
            creds.append({"username": None, "password": None,
                          "note": "AUTH %s" % line[5:].decode("latin-1", "replace")})
    return creds


def parse_smtp(buf):
    creds = []
    text = bytes(buf[:65536])
    user = None
    lines = text.split(b"\r\n")
    for i, line in enumerate(lines):
        upper = line.upper()
        if upper.startswith(b"AUTH PLAIN"):
            token = line[10:].strip()
            if not token and i + 1 < len(lines):
                token = lines[i + 1].strip()
            try:
                raw = base64.b64decode(token)
                parts = raw.split(b"\x00")
                if len(parts) >= 3:
                    creds.append({"username": parts[1].decode("latin-1", "replace"),
                                  "password": parts[2].decode("latin-1", "replace")})
            except Exception:
                pass
        elif upper.startswith(b"AUTH LOGIN"):
            if i + 1 < len(lines):
                try:
                    user = base64.b64decode(lines[i + 1].strip()).decode("latin-1", "replace")
                except Exception:
                    user = None
                if i + 2 < len(lines):
                    try:
                        pw = base64.b64decode(lines[i + 2].strip()).decode("latin-1", "replace")
                        creds.append({"username": user, "password": pw})
                    except Exception:
                        pass
    return creds


def parse_pop3_imap(buf):
    creds = []
    user = None
    for line in bytes(buf[:65536]).split(b"\r\n"):
        upper = line.upper()
        if upper.startswith(b"USER "):
            user = line[5:].decode("latin-1", "replace")
        elif upper.startswith(b"PASS "):
            creds.append({"username": user, "password": line[5:].decode("latin-1", "replace")})
        elif upper.startswith(b"LOGIN ") or (b"LOGIN " in upper and upper.find(b"LOGIN") < 12):
            parts = line.split(b" ")
            if len(parts) >= 3:
                creds.append({"username": parts[-2].decode("latin-1", "replace").strip(b'"'),
                              "password": parts[-1].decode("latin-1", "replace").strip(b'"')})
    return creds


def parse_telnet(buf):
    """Telnet logins are prompt-driven; report only a clear login/password pair."""
    creds = []
    lines = [l for l in bytes(buf[:8192]).split(b"\r\n") if l]
    for i, line in enumerate(lines[:-1]):
        low = line.lower()
        if b"login" in low or b"username" in low:
            nxt = lines[i + 1]
            if b"password" in nxt.lower() and i + 2 < len(lines):
                creds.append({"username": lines[i + 1].decode("latin-1", "replace")[:64],
                              "password": None, "note": "login prompt seen; password prompt followed"})
    return creds


def parse_snmp_community(payload):
    """SNMP v1/v2c community strings are cleartext and often a default."""
    if len(payload) < 10:
        return None
    if payload[0] != 0x30:
        return None
    try:
        pos = 2
        if payload[1] & 0x80:
            pos = 2 + (payload[1] & 0x7F)
        if pos >= len(payload) or payload[pos] != 0x02:
            return None
        vlen = payload[pos + 1]
        version = int.from_bytes(bytes(payload[pos + 2:pos + 2 + vlen]), "big")
        pos += 2 + vlen
        if payload[pos] != 0x04:
            return None
        clen = payload[pos + 1]
        community = bytes(payload[pos + 2:pos + 2 + clen]).decode("latin-1", "replace")
        return {"version": version, "community": community}
    except Exception:
        return None


# --------------------------------------------------------------------------
# File identification and hashing
# --------------------------------------------------------------------------

MAGICS = [
    (b"MZ", "PE/Windows executable"),
    (b"\x7fELF", "ELF executable"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"%PDF", "PDF document"),
    (b"\x1f\x8b", "gzip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF8", "GIF image"),
    (b"\xd0\xcf\x11\xe0", "OLE compound file (Office)"),
    (b"SQLite format 3", "SQLite database"),
    (b"\x50\x4b\x05\x06", "ZIP end-of-archive"),
]


# Carving rules: a magic that starts a file and the trailer the format itself writes at its end.
# A format with no reliable trailer is not carved from the middle of a stream, because the carve
# would have to guess where the file stops and a guess that runs to the end of the buffer claims
# bytes nobody identified. That is why ZIP and gzip are absent here and named in the README.
CARVE_RULES = [
    (b"\xff\xd8\xff", b"\xff\xd9", "JPEG image"),
    (b"%PDF-", b"%%EOF", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", "PNG image"),
]
CARVE_MIN = 64          # below this a match is a coincidence, not an artefact


def carve(buf, limit=PARSE_LIMIT):
    """Files found inside a stream by magic, each bounded by its own trailer.

    Returns [{kind, offset, size, sha256, md5}] for every artefact with a complete file between
    its magic and its trailer. Nothing is returned for a start with no end: an unterminated
    body is not a file, and saying so is better than carving to the end of the buffer.
    """
    data = bytes(buf[:limit])
    found = []
    for magic, trailer, kind in CARVE_RULES:
        pos = data.find(magic)
        while pos != -1:
            end = data.find(trailer, pos + len(magic))
            if end == -1:
                break
            end += len(trailer)
            blob = data[pos:end]
            if len(blob) >= CARVE_MIN:
                h = hashes(blob)
                found.append({"kind": kind, "offset": pos, "size": len(blob),
                              "sha256": h["sha256"], "md5": h["md5"]})
            pos = data.find(magic, end)
    return found


SHAPE_BLOCK = 18

# The frame grammars the tool tests on a stream no parser reads. Each is a claim about where
# messages start and end, and one is accepted only when it consumes every byte of the direction
# with no remainder and no zero-length message: a grammar that leaves bytes over, or that fits
# only because it may claim empty messages, has not framed anything.
FRAME_GRAMMARS = ("ascii-decimal-nul", "length16-be", "length32-be", "length32-le")


def _widths(counts):
    """Header widths as a list, not a dict keyed by number.

    A dict with integer keys becomes string keys the moment it is written to JSON, so the report
    would say "4" where the code said 4 and a reader comparing the two would be right to doubt
    it. A list of {width, messages} keeps the number a number.
    """
    return [{"width": width, "messages": counts[width]} for width in sorted(counts)]


def _gcd(values):
    """The largest number that divides every payload length, or None when there is none.

    Every length being a multiple of 16 is the difference between "a length-prefixed protocol"
    and "a length-prefixed protocol whose payloads look like cipher blocks", and it is a fact a
    reader can check by dividing the lengths the framing reports.
    """
    found = 0
    for value in values:
        found = math.gcd(found, value)
    return found or None


def _frame_ascii_decimal_nul(data):
    """`288\x00` then 288 bytes: the length in ASCII decimal, ended by a NUL."""
    i, n, widths, messages, lengths = 0, len(data), {}, 0, []
    while i < n:
        j = i
        while j < n and data[j] in b"0123456789" and j - i < 6:
            j += 1
        if j == i or j >= n or data[j] != 0:
            return None
        length = int(data[i:j])
        start = j + 1
        if length == 0 or start + length > n:
            return None
        width = j - i + 1
        widths[width] = widths.get(width, 0) + 1
        messages += 1
        lengths.append(length)
        i = start + length
    return {"messages": messages, "header_widths": _widths(widths),
            "payload_length_gcd": _gcd(lengths)}


def _frame_fixed(width, order):
    def frames(data):
        n = len(data)
        i, messages, lengths = 0, 0, []
        while i < n:
            if i + width > n:
                return None
            length = int.from_bytes(data[i:i + width], order)
            if length == 0 or i + width + length > n:
                return None
            messages += 1
            lengths.append(length)
            i += width + length
        return {"messages": messages, "header_widths": _widths({width: messages}),
                "payload_length_gcd": _gcd(lengths)}
    return frames


_FRAMERS = {
    "ascii-decimal-nul": _frame_ascii_decimal_nul,
    "length16-be": _frame_fixed(2, "big"),
    "length32-be": _frame_fixed(4, "big"),
    "length32-le": _frame_fixed(4, "little"),
}


def framing(buf):
    """The frame grammar that consumes every byte of this direction, or None.

    A stream no parser reads is not necessarily structureless: a length-prefixed protocol says
    where its messages begin. A grammar is accepted only when it frames the whole direction with
    no remainder and at least two non-empty messages, and the result names the grammar and counts
    the messages so a reader can repeat the test on the same bytes. Nothing here decodes a
    message: the framing says where messages start and end, and the payloads stay as unread as
    they were.
    """
    data = bytes(buf)
    if len(data) < 4:
        return None
    for name in FRAME_GRAMMARS:
        found = _FRAMERS[name](data)
        if found and found["messages"] >= 2:
            found["grammar"] = name
            found["framed_bytes"] = len(data)
            return found
    return None


def shape(buf):
    """The byte-level shape of a stream no parser reads, and nothing beyond it.

    Every field here is measured on the bytes and can be checked by a reader with the same
    buffer: the length, the Shannon entropy over that whole window, and the most repeated block
    of SHAPE_BLOCK bytes with the offsets it recurs at. No protocol is named, no vendor is
    guessed, and nothing here says any part of the stream was decoded - a shape is a lead for an
    analyst, and a guess dressed as a parse is a worse lead than none.
    """
    data = bytes(buf)
    if not data:
        return None
    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    total = float(len(data))
    entropy = -sum((count / total) * math.log(count / total, 2) for count in counts.values())
    # A buffer of one repeated byte sums to -0.0, which is a sign on a number that has no
    # direction: report the zero an analyst can read.
    if entropy == 0:
        entropy = 0.0
    blocks = {}
    for index in range(0, len(data) - SHAPE_BLOCK + 1):
        blocks.setdefault(data[index:index + SHAPE_BLOCK], []).append(index)
    if not blocks:
        return {"bytes": len(data), "entropy_bits_per_byte": round(entropy, 2),
                "block_size": SHAPE_BLOCK, "block_repeats": 0, "block_first_offsets": [],
                "framing": framing(data)}
    block, offsets = max(blocks.items(), key=lambda item: len(item[1]))
    return {
        "bytes": len(data),
        "entropy_bits_per_byte": round(entropy, 2),
        "block_size": SHAPE_BLOCK,
        "block_repeats": len(offsets),
        "block_first_offsets": offsets[:6],
        "block_stride": (offsets[1] - offsets[0]) if len(offsets) > 1 else None,
        "framing": framing(data),
    }


def identify(buf):
    head = bytes(buf[:16])
    for magic, kind in MAGICS:
        if head.startswith(magic):
            return kind
    return None


def hashes(buf):
    return {"sha256": hashlib.sha256(buf).hexdigest(),
            "md5": hashlib.md5(buf).hexdigest()}


def looks_like_tls(buf):
    if len(buf) < 6:
        return False
    ctype = buf[0]
    version = (buf[1] << 8) | buf[2]
    return ctype in (20, 21, 22, 23) and 0x0300 <= version <= 0x0304


def looks_like_http(buf):
    return any(bytes(buf[:8]).startswith(m) for m in HTTP_METHODS) or bytes(buf[:5]) == b"HTTP/"


def looks_like_ssh(buf):
    return bytes(buf[:4]) == b"SSH-"


# QUIC versions this reads as QUIC, plus the greasing pattern (0x?a?a?a?a) that
# drafts and implementations use to keep middleboxes honest.
QUIC_VERSIONS = {0x00000001, 0x6B3343CF, 0xFF00001D, 0xFF00001C, 0xFF00001B}


def _greased_version(version):
    return (version & 0x0F0F0F0F) == 0x0A0A0A0A


def _looks_like_text(buf, limit=24):
    head = bytes(buf[:limit])
    if not head:
        return False
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    return printable >= len(head) - 1


def looks_like_quic(buf, sport, dport):
    """QUIC on 443, decided by the header rather than by one bit.

    The old test was "the first byte has 0x40 or 0x80 set", and 0x40 is set for every
    ASCII byte from '@' to DEL - so a plain text payload on UDP/443 ("GET / HTTP/1.1")
    was counted as encrypted and named QUIC, which hides cleartext in the one column the
    page promises never hides anything. A long header carries a version to check; a short
    header does not, so it is refused when the bytes read as text.
    """
    if 443 not in (sport, dport):
        return False
    if len(buf) < 7:
        return False
    flags = buf[0]
    if flags & 0x80:                                  # long header: version follows
        version = int.from_bytes(bytes(buf[1:5]), "big")
        return version in QUIC_VERSIONS or _greased_version(version)
    if flags & 0x40:                                  # short header: no version field
        return not _looks_like_text(buf)
    return False


# --- Modbus/TCP -------------------------------------------------------------
# An industrial protocol on 502 with no authentication and no encryption: a
# write to a holding register is a setpoint change, and it is the one thing an
# analyst opens an OT capture to find. Parsed here because the alternative is
# that those bytes land in the unread column and the capture looks clean.
MODBUS_WRITE_FUNCTIONS = {5: "write single coil", 6: "write single register",
                          15: "write multiple coils", 16: "write multiple registers",
                          22: "mask write register", 23: "read/write multiple registers"}
MODBUS_READ_FUNCTIONS = {1: "read coils", 2: "read discrete inputs",
                         3: "read holding registers", 4: "read input registers",
                         20: "read file record", 21: "write file record",
                         24: "read FIFO queue", 43: "encapsulated interface"}
MODBUS_OTHER_FUNCTIONS = {7: "read exception status", 8: "diagnostics",
                          11: "get comm event counter", 12: "get comm event log",
                          17: "report server id"}


# Diagnostics (8) and Report Server ID (17) sub-functions a Modbus device answers. Listed
# rather than "anything goes": the point of this check is to accept these frames by their
# own structure on any port, without loosening what counts as Modbus.
MODBUS_DIAGNOSTICS = set(range(0x00, 0x16))


def _modbus_other_frame(candidate, length):
    """A function 8 or 17 frame, accepted on structure rather than on the port.

    Function 8 carries a sub-function and two bytes of data, so the length field is 6 for a
    request (unit + function + sub-function + data) or 6 plus the data of a response. Function
    17 answers with a byte count followed by that many bytes. Both are checked against the
    length field, which is what makes the port unnecessary.
    """
    function = candidate[7]
    if function == 8:
        if length < 6 or len(candidate) < 7 + length:
            return False
        sub_function = _u16(candidate, 8)
        return sub_function in MODBUS_DIAGNOSTICS
    if 0x80 <= function <= 0xFF:
        # An exception response: the request's function code with the high bit set, one
        # exception code, and a length field of 3 (unit, function, code). A stream that opens
        # with one of these is still a Modbus stream, and off port 502 it was being refused.
        if length < 3 or len(candidate) < 7 + length:
            return False
        return 1 <= candidate[8] <= 11
    if function == 17:
        if length == 2:                      # a request: unit id and function code only
            return len(candidate) >= 9
        if length >= 3 and len(candidate) >= 7 + length:
            return candidate[8] == length - 2   # byte count agrees with the frame
    return False


def looks_like_modbus(buf, other=b""):
    """A Modbus/TCP header is 7 bytes: transaction id, protocol id 0, a length
    between 2 and 254, and a unit id. The protocol id being zero is the part that
    makes a false positive unlikely; the function code is checked too, and the two
    functions that carry no register address are checked against their own structure."""
    for candidate in (buf, other):
        if not candidate or len(candidate) < 8:
            continue
        if candidate[2:4] != b"\x00\x00":
            continue
        length = _u16(candidate, 4)
        if not 2 <= length <= 254:
            continue
        if candidate[7] in MODBUS_WRITE_FUNCTIONS or candidate[7] in MODBUS_READ_FUNCTIONS:
            return True
        if _modbus_other_frame(candidate, length):
            return True
    return False


def parse_modbus(buf):
    """Every Modbus/TCP PDU in one direction of a stream.

    Returns {"transactions": [...], "parsed_bytes": n}. A PDU that does not fit
    the buffer stops the walk rather than being guessed at, so the bytes stay
    parked and the ledger keeps them unread with a reason.
    """
    transactions = []
    pos = 0
    end = len(buf)
    while pos + 8 <= end:
        if buf[pos + 2:pos + 4] != b"\x00\x00":
            break
        length = _u16(buf, pos + 4)
        if length < 2 or length > 254:
            break
        total = 6 + length
        if pos + total > end:
            break
        unit = buf[pos + 6]
        function = buf[pos + 7]
        entry = {"transaction_id": _u16(buf, pos), "unit": unit, "function": function,
                 "kind": "write" if function in MODBUS_WRITE_FUNCTIONS else
                         ("read" if function in MODBUS_READ_FUNCTIONS else "other"),
                 "name": MODBUS_WRITE_FUNCTIONS.get(function) or MODBUS_READ_FUNCTIONS.get(function)
                         or MODBUS_OTHER_FUNCTIONS.get(function)
                         or ("exception response" if function & 0x80 else "function %d" % function),
                 "exception": bool(function & 0x80),
                 "offset": pos, "bytes": total}
        if entry["exception"]:
            entry["exception_code"] = buf[pos + 8] if pos + 8 < end else None
            entry["kind"] = "exception"
        # address and value only mean what they say for the register and coil
        # functions; diagnostics and the counter functions put other fields there
        if total >= 12 and not entry["exception"] and (function in MODBUS_WRITE_FUNCTIONS or function in MODBUS_READ_FUNCTIONS):
            entry["address"] = _u16(buf, pos + 8)
            entry["value"] = _u16(buf, pos + 10)
        transactions.append(entry)
        pos += total
    return {"transactions": transactions, "parsed_bytes": pos}


# --- S7comm (ISO-TSAP, port 102) --------------------------------------------
# Siemens S7 is the industrial protocol a SOC meets most often after Modbus, and
# the older families carry no authentication: a block download, a PLC stop or a
# setpoint write is on the wire in clear text. The frames are TPKT wrapping COTP
# wrapping an S7 PDU, and until this parser existed every one of those bytes
# landed in the unread column with no_parser_for_tcp_stream, which is honest and
# useless to the analyst reading an OT capture.
S7_PDU_TYPES = {0x01: "job", 0x02: "ack", 0x03: "ack-data", 0x07: "userdata"}
S7_SERVICES = {0x00: "CPU services", 0x01: "mode transition", 0x04: "read var",
               0x05: "write var", 0x1a: "request download", 0x1b: "download block",
               0x1c: "download ended", 0x1d: "start upload", 0x1e: "upload",
               0x1f: "end upload", 0x28: "PLC control", 0x29: "PLC stop",
               0xf0: "setup communication"}
S7_AREAS = {0x80: "P", 0x81: "I", 0x82: "Q", 0x83: "M", 0x84: "DB", 0x85: "DI",
            0x86: "L", 0x87: "V", 0x1c: "C", 0x1d: "T"}
S7_COTP = {0xe0: "connection request", 0xd0: "connection confirm", 0xf0: "data",
           0x80: "disconnect request"}
S7_USERDATA_GROUPS = {0x01: "programmer commands", 0x02: "cyclic services",
                      0x03: "block functions", 0x04: "CPU functions",
                      0x05: "security", 0x06: "PBC BSEND", 0x07: "time functions",
                      0x20: "DR routing", 0x3f: "NC programming"}
S7_USERDATA_SUBFUNCTIONS = {
    (0x01, 0x01): "block status", (0x01, 0x02): "variable status",
    (0x01, 0x03): "output ISTACK", (0x01, 0x04): "output BSTACK",
    (0x01, 0x05): "output LSTACK", (0x01, 0x07): "force selection",
    (0x01, 0x08): "modify variable", (0x01, 0x09): "force",
    (0x03, 0x01): "list blocks", (0x03, 0x02): "list blocks of type",
    (0x03, 0x03): "get block info", (0x04, 0x01): "read SZL",
    (0x05, 0x01): "PLC password", (0x07, 0x01): "read PLC time",
    (0x07, 0x02): "set PLC time",
}
# PI services travel as text inside a PLC control (0x28) parameter.
S7_PI_SERVICES = {"P_PROGRAM": "PLC start or stop", "_INSE": "activate a module",
                  "_DELE": "remove a module", "_MODU": "module management"}


def _s7_strings(param):
    """Printable runs of four characters or more in a parameter block.

    A block name or a PI service is carried as text, and the length prefixes
    around it differ between S7 flavours, so the text is taken as text rather
    than guessed at from an offset.
    """
    runs, current = [], []
    for byte in bytes(param):
        if 0x20 <= byte <= 0x7e:
            current.append(chr(byte))
        else:
            if len(current) >= 4:
                runs.append("".join(current))
            current = []
    if len(current) >= 4:
        runs.append("".join(current))
    return runs


def looks_like_s7comm(buf, other=b""):
    """TPKT starts 03 00 <length>, then a COTP PDU type, then 0x32 for S7.

    Checking the S7 protocol id and a known ROSCTR is what keeps a random
    stream on port 102 from being read as industrial traffic.
    """
    for candidate in (buf, other):
        if not candidate or len(candidate) < 7:
            continue
        pos = 0
        # A connection setup frame carries no S7 PDU, so walk the first few
        # frames rather than judging the stream by its opening bytes alone.
        for _ in range(4):
            if pos + 7 > len(candidate):
                break
            if candidate[pos] != 0x03 or candidate[pos + 1] != 0x00:
                break
            length = _u16(candidate, pos + 2)
            if length < 7 or pos + length > len(candidate):
                break
            if candidate[pos + 5] not in S7_COTP:
                break
            header = pos + 5 + candidate[pos + 4]
            if header + 2 <= pos + length and candidate[header] == 0x32 \
                    and candidate[header + 1] in S7_PDU_TYPES:
                return True
            pos += length
    return False


def parse_s7comm(buf):
    """Every complete TPKT frame in one direction of a stream.

    Returns {"pdus": [...], "parsed_bytes": n}. A frame that does not fit the
    buffer stops the walk rather than being guessed at, so the bytes stay parked
    and the ledger keeps them unread with a reason.
    """
    pdus = []
    pos = 0
    undecoded = 0
    end = len(buf)
    view = memoryview(buf)
    while pos + 7 <= end:
        if buf[pos] != 0x03 or buf[pos + 1] != 0x00:
            break
        length = _u16(buf, pos + 2)
        if length < 7 or pos + length > end:
            break
        frame = view[pos:pos + length]
        li = frame[4]
        cotp = frame[5]
        entry = {"offset": pos, "bytes": length, "cotp": cotp,
                 "cotp_name": S7_COTP.get(cotp, "cotp 0x%02x" % cotp)}
        header = 5 + li
        if not (header + 10 <= length and frame[header] == 0x32):
            # TPKT and COTP framing is read; whatever the frame carries after
            # it is not S7 and is counted as unread rather than inspected.
            undecoded += max(0, length - header)
        if header + 10 <= length and frame[header] == 0x32:
            s7 = frame[header:]
            rosctr = s7[1]
            plen = _u16(s7, 6)
            dlen = _u16(s7, 8)
            param = s7[10:10 + plen]
            entry.update({"rosctr": rosctr, "pdu": S7_PDU_TYPES.get(rosctr, "rosctr 0x%02x" % rosctr),
                          "ref": _u16(s7, 4), "data_bytes": dlen})
            service = None
            if rosctr == 0x01 and len(param) >= 1:
                service = param[0]
            elif rosctr in (0x02, 0x03) and len(param) >= 3:
                entry["error_class"] = param[0]
                entry["error_code"] = param[1]
                service = param[2]
            if service is not None:
                entry["service"] = service
                entry["service_name"] = S7_SERVICES.get(service, "service 0x%02x" % service)
            if service in (0x04, 0x05):
                items = _s7_items(param)
                if items:
                    entry["items"] = items
            if service == 0x28:
                names = _s7_strings(param)
                if names:
                    entry["pi_service"] = names[-1]
                    entry["pi_meaning"] = S7_PI_SERVICES.get(names[-1])
            if service in (0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x28):
                names = _s7_strings(param)
                if names:
                    entry["param_text"] = names[0]
            if rosctr == 0x07 and len(param) >= 8 and param[2] == 0x12:
                group = param[5] & 0x3f
                sub = param[6]
                entry["userdata"] = {
                    "type": (param[5] & 0xc0) >> 6, "group": group,
                    "group_name": S7_USERDATA_GROUPS.get(group, "group 0x%02x" % group),
                    "subfunction": sub,
                    "subfunction_name": S7_USERDATA_SUBFUNCTIONS.get(
                        (group, sub), "subfunction 0x%02x" % sub),
                    "sequence": param[7]}
        pdus.append(entry)
        pos += length
    return {"pdus": pdus, "parsed_bytes": pos, "undecoded_bytes": undecoded}


def _s7_items(param):
    """The item list of a Read Var or Write Var request.

    Each item is 0x12, a length, a syntax id, a transport size, a count, a DB
    number, an area and a 24-bit address. The area and the DB are what an
    analyst needs: a write to DB1 is a different event from a write to M.
    """
    if len(param) < 2:
        return []
    count = param[1]
    items = []
    pos = 2
    for _ in range(min(count, 20)):
        if pos + 12 > len(param) or param[pos] != 0x12:
            break
        area = param[pos + 8]
        items.append({"area": S7_AREAS.get(area, "area 0x%02x" % area),
                      "db": _u16(param, pos + 6),
                      "address": (param[pos + 9] << 16) | (param[pos + 10] << 8) | param[pos + 11],
                      "length": _u16(param, pos + 4),
                      "transport": param[pos + 3]})
        pos += 12
    return items


# --- IEC 60870-5-104 (port 2404) --------------------------------------------
# IEC 104 is how a utility's control centre talks to the remote terminal units in
# its substations: measurements in, and single, double and setpoint commands out.
# The commands are the reason to parse it - a C_SC_NA_1 activation on the wire is
# somebody operating a breaker - and the framing is simple enough that parking
# those bytes as unread is a choice rather than a limitation.
IEC104_TYPE_NAMES = {
    1: "M_SP_NA_1 single-point", 3: "M_DP_NA_1 double-point", 5: "M_ST_NA_1 step position",
    7: "M_BO_NA_1 bitstring", 9: "M_ME_NA_1 measured, normalised",
    11: "M_ME_NB_1 measured, scaled", 13: "M_ME_NC_1 measured, float",
    15: "M_IT_NA_1 integrated totals", 30: "M_SP_TB_1 single-point, time-tagged",
    31: "M_DP_TB_1 double-point, time-tagged", 34: "M_ME_TD_1 normalised, time-tagged",
    35: "M_ME_TE_1 scaled, time-tagged", 36: "M_ME_TF_1 float, time-tagged",
    37: "M_IT_TB_1 integrated totals, time-tagged", 45: "C_SC_NA_1 single command",
    46: "C_DC_NA_1 double command", 47: "C_RC_NA_1 regulating step command",
    48: "C_SE_NA_1 setpoint, normalised", 49: "C_SE_NB_1 setpoint, scaled",
    50: "C_SE_NC_1 setpoint, float", 51: "C_BO_NA_1 bitstring command", 58: "C_SC_TA_1 single command, time-tagged",
    59: "C_DC_TA_1 double command, time-tagged", 60: "C_RC_TA_1 regulating step, time-tagged",
    61: "C_SE_TA_1 setpoint normalised, time-tagged", 62: "C_SE_TB_1 setpoint scaled, time-tagged",
    63: "C_SE_TC_1 setpoint float, time-tagged", 70: "M_EI_NA_1 end of initialisation",
    100: "C_IC_NA_1 general interrogation", 101: "C_CI_NA_1 counter interrogation",
    102: "C_RD_NA_1 read command", 103: "C_CS_NA_1 clock synchronisation",
    104: "C_TS_NA_1 test command", 105: "C_RP_NA_1 reset process command",
    107: "C_TS_TA_1 test command, time-tagged",
}
IEC104_CONTROL_TYPES = frozenset((45, 46, 47, 48, 49, 50, 51, 58, 59, 60, 61, 62, 63))
IEC104_CAUSE_NAMES = {
    1: "periodic", 2: "background", 3: "spontaneous", 4: "initialised", 5: "request",
    6: "activation", 7: "activation confirmation", 8: "deactivation",
    9: "deactivation confirmation", 10: "activation termination",
    20: "interrogated by general interrogation", 44: "unknown type id",
    45: "unknown cause", 46: "unknown common address", 47: "unknown object address",
}
IEC104_U_FORMAT = {0x07: "STARTDT act", 0x0B: "STARTDT con", 0x13: "STOPDT act",
                   0x23: "STOPDT con", 0x43: "TESTFR act", 0x83: "TESTFR con"}


def looks_like_iec104(buf, other=b""):
    """An APDU is 0x68, its own length, and four control octets, and a stream
    carries several of them back to back. Requiring the framing to walk cleanly
    for the first few frames is what keeps a stray 0x68 from claiming a stream.
    """
    for candidate in (buf, other):
        if not candidate or len(candidate) < 6:
            continue
        pos = 0
        seen = 0
        while pos + 6 <= len(candidate) and seen < 3:
            if candidate[pos] != 0x68:
                break
            length = candidate[pos + 1]
            if length < 4 or pos + 2 + length > len(candidate):
                break
            if (candidate[pos + 2] & 0x03) == 2:   # no such control format
                break
            seen += 1
            pos += 2 + length
        if seen:
            return True
    return False


def parse_iec104(buf):
    """Every APDU in one direction of a stream.

    Returns {"apdus": [...], "parsed_bytes": n, "undecoded_bytes": n}. A byte that
    does not start a frame stops the walk, and what is left is reported as
    undecoded so the caller can name it unread instead of counting it inspected.
    """
    apdus = []
    pos = 0
    end = len(buf)
    undecoded = 0
    while pos + 6 <= end:
        if buf[pos] != 0x68:
            undecoded = end - pos
            break
        length = buf[pos + 1]
        total = 2 + length
        if length < 4 or pos + total > end:
            undecoded = end - pos
            break
        ctl = buf[pos + 2:pos + 6]
        entry = {"offset": pos, "bytes": total}
        if (ctl[0] & 0x01) == 0:
            entry["format"] = "I"
            entry["send_seq"] = (ctl[0] | (ctl[1] << 8)) >> 1
            entry["recv_seq"] = (ctl[2] | (ctl[3] << 8)) >> 1
            asdu = buf[pos + 6:pos + total]
            if len(asdu) >= 6:
                type_id = asdu[0]
                vsq = asdu[1]
                cause = asdu[2] & 0x3F
                entry.update({
                    "type_id": type_id,
                    "type_name": IEC104_TYPE_NAMES.get(type_id, "type %d" % type_id),
                    "cause": cause,
                    "cause_name": IEC104_CAUSE_NAMES.get(cause, "cause %d" % cause),
                    "negative": bool(asdu[2] & 0x40),
                    "test": bool(asdu[2] & 0x80),
                    "originator": asdu[3],
                    "common_address": asdu[4] | (asdu[5] << 8),
                    "objects": vsq & 0x7F,
                    "sequence": bool(vsq & 0x80),
                    "command": type_id in IEC104_CONTROL_TYPES,
                })
                if len(asdu) >= 9:
                    entry["ioa"] = asdu[6] | (asdu[7] << 8) | (asdu[8] << 16)
                if len(asdu) >= 10:
                    entry["value"] = asdu[9]
        elif (ctl[0] & 0x03) == 1:
            entry["format"] = "S"
            entry["recv_seq"] = (ctl[2] | (ctl[3] << 8)) >> 1
        else:
            entry["format"] = "U"
            entry["u_function"] = IEC104_U_FORMAT.get(ctl[0], "0x%02x" % ctl[0])
        apdus.append(entry)
        pos += total
    if not undecoded and pos < end:
        # A tail too short to hold another APDU head is not parsed bytes: it is
        # reported so the caller can leave it unread rather than count it read.
        undecoded = end - pos
    return {"apdus": apdus, "parsed_bytes": pos, "undecoded_bytes": undecoded}


# --- DNP3 (IEEE 1815, port 20000) -------------------------------------------
# DNP3 is the protocol North American utilities use between a master and the
# outstations in substations: measurements up, and control operations down. A
# select-then-operate on a control relay output block is a breaker being moved,
# and the protocol has no authentication unless secure authentication is
# deployed. The link layer carries a CRC over the header and one over every
# 16-byte block, so the frames can be checked as well as read.
DNP3_START = b"\x05\x64"
DNP3_FUNCTION_NAMES = {
    1: "read", 2: "write", 3: "select", 4: "operate", 5: "direct operate",
    6: "direct operate, no response", 7: "immediate freeze", 8: "immediate freeze, no response",
    9: "freeze and clear", 10: "freeze and clear, no response", 11: "freeze at time",
    12: "freeze at time, no response", 13: "cold restart", 14: "warm restart",
    15: "initialise data", 16: "initialise application", 17: "start application",
    18: "stop application", 19: "save configuration", 20: "enable unsolicited",
    21: "disable unsolicited", 22: "assign class", 23: "delay measurement",
    24: "record current time", 25: "open file", 26: "close file", 27: "delete file",
    28: "get file info", 29: "authenticate file", 30: "abort file",
    32: "authenticate request", 33: "authenticate request, no response",
    129: "response", 130: "unsolicited response",
}
DNP3_CONTROL_FUNCTIONS = frozenset((3, 4, 5, 6))
DNP3_GROUP_NAMES = {
    1: "binary input", 3: "double-bit binary input", 10: "binary output",
    12: "control relay output block", 13: "binary output command, time",
    20: "counter", 21: "frozen counter", 23: "counter, time",
    30: "analog input", 32: "frozen analog input", 34: "analog input, time",
    40: "analog output status", 41: "analog output command",
    42: "analog output command, float", 43: "analog output command, time",
    50: "time and date", 51: "time and date, common time of occurrence",
    52: "time and date, indexed", 60: "class objects", 70: "file control",
    80: "internal indications", 110: "octet string",
}


def dnp3_crc(data):
    """CRC-16/DNP: reflected polynomial 0x3D65, initial value 0, final xor 0xFFFF."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA6BC
            else:
                crc >>= 1
    return crc ^ 0xFFFF


def _u16le(buf, pos):
    """DNP3 sends every multi-octet field least significant octet first."""
    return buf[pos] | (buf[pos + 1] << 8)


def looks_like_dnp3(buf, other=b""):
    """A link frame is 05 64, a length, and a header CRC that has to check out.
    Verifying the CRC is what keeps a stray 05 64 from claiming a stream."""
    for candidate in (buf, other):
        if not candidate or len(candidate) < 12:
            continue
        if candidate[0:2] != DNP3_START:
            continue
        length = candidate[2]
        if length < 5:
            continue
        blocks = (length - 5 + 15) // 16
        if 3 + length + 2 + 2 * blocks > len(candidate):
            continue
        if dnp3_crc(candidate[0:8]) != _u16le(candidate, 8):
            continue
        return True
    return False


def _dnp3_user_data(buf, pos, length):
    """The user data with the 2-byte CRC stripped from after every 16-byte block."""
    out = bytearray()
    cursor = pos
    limit = pos + length
    while cursor < limit:
        take = min(16, limit - cursor)
        out += buf[cursor:cursor + take]
        cursor += take + 2          # skip this block's CRC
    return bytes(out)


def parse_dnp3(buf):
    """Every link frame in one direction of a stream.

    Returns {"frames": [...], "parsed_bytes": n, "undecoded_bytes": n, "crc_errors": n}.
    A frame whose CRC does not check out stops the walk: the bytes stay unread
    rather than being counted as read.
    """
    frames = []
    pos = 0
    end = len(buf)
    undecoded = 0
    crc_errors = 0
    while pos + 10 <= end:
        if buf[pos:pos + 2] != DNP3_START:
            undecoded = end - pos
            break
        length = buf[pos + 2]
        if length < 5:
            undecoded = end - pos
            break
        # LEN counts the control octet, the two addresses and the user data, and
        # not the CRCs: the header CRC is two octets of its own and each 16-byte
        # block of user data is followed by two more.
        blocks = (length - 5 + 15) // 16
        total = 3 + length + 2 + 2 * blocks
        if pos + total > end:
            undecoded = end - pos
            break
        if dnp3_crc(buf[pos:pos + 8]) != _u16le(buf, pos + 8):
            crc_errors += 1
            undecoded = end - pos
            break
        control = buf[pos + 3]
        frame = {
            "offset": pos, "bytes": total, "length": length,
            # DIR set means the frame came from the master, clear from the outstation
            "direction": "master" if control & 0x80 else "outstation",
            "control": control, "function_code": control & 0x0F,
            "prm": bool(control & 0x40), "fcb": bool(control & 0x20),
            "destination": _u16le(buf, pos + 4), "source": _u16le(buf, pos + 6),
        }
        user = _dnp3_user_data(buf, pos + 10, length - 5)
        if user:
            frame["transport_fin"] = bool(user[0] & 0x80)
            frame["transport_fir"] = bool(user[0] & 0x40)
            frame["transport_seq"] = user[0] & 0x3F
            app = user[1:]
            if len(app) >= 2:
                frame["app_control"] = app[0]
                frame["app_fir"] = bool(app[0] & 0x80)
                frame["app_fin"] = bool(app[0] & 0x40)
                frame["app_seq"] = app[0] & 0x0F
                function = app[1]
                frame["app_function"] = function
                frame["app_function_name"] = DNP3_FUNCTION_NAMES.get(
                    function, "function 0x%02x" % function)
                frame["objects"] = _dnp3_objects(app[2:])
                frame["object_names"] = [o["group_name"] for o in frame["objects"]]
                frame["control_operation"] = function in DNP3_CONTROL_FUNCTIONS
        frames.append(frame)
        pos += total
    if not undecoded and pos < end:
        undecoded = end - pos
    return {"frames": frames, "parsed_bytes": pos, "undecoded_bytes": undecoded,
            "crc_errors": crc_errors}


def _dnp3_objects(data):
    """The object headers in an application request: group, variation, qualifier,
    and the count where the qualifier carries one. Object data is not walked:
    the header is what names the point, and guessing at the body of every
    variation is how a parser invents values it did not read."""
    objects = []
    pos = 0
    while pos + 3 <= len(data) and len(objects) < 16:
        group, variation, qualifier = data[pos], data[pos + 1], data[pos + 2]
        pos += 3
        # A DNP3 qualifier is two fields: the prefix code says whether each object
        # carries an index or a size, the range code says how many objects follow.
        prefix = (qualifier >> 4) & 0x07
        rng = qualifier & 0x0F
        count = None
        width = {1: 1, 2: 2, 3: 4}.get(prefix)
        if width and pos + width <= len(data):
            count = int.from_bytes(data[pos:pos + width], "little")
            pos += width
        objects.append({"group": group, "variation": variation, "qualifier": qualifier,
                        "group_name": DNP3_GROUP_NAMES.get(group, "group %d" % group),
                        "prefix": prefix, "range": rng, "count": count})
        # Object bodies are not walked: the header names the point, and inventing
        # values out of a variation this parser has not been taught would be worse
        # than saying where the header was.
        if rng in (6,):
            continue
        break
    return objects


# --- BACnet/IP (UDP 47808) --------------------------------------------------
# BACnet is the building-automation protocol: HVAC, access control, lighting. A
# WriteProperty on an analog output is a setpoint moved, and a ReinitializeDevice
# is a controller restarted. It runs over UDP with no authentication in the base
# standard, and until this parser existed every one of those datagrams landed in
# the unread column.
#
# The service data is tagged, not fixed-offset, and the tags are not always the
# ones a first reading expects: this capture's i-am carries the device object as
# an application tag 12 rather than context tag 0. Fields are therefore read by
# tag class and length, and anything that does not fit is left unread rather than
# guessed at.
BACNET_BVLC_FUNCTIONS = {
    0x00: "BVLC-Result", 0x01: "Write-BDT", 0x02: "Read-BDT", 0x03: "Read-BDT-Ack",
    0x04: "Forwarded-NPDU", 0x05: "Register-Foreign-Device", 0x06: "Read-FDT",
    0x07: "Read-FDT-Ack", 0x08: "Delete-FDT-Entry", 0x09: "Distribute-Broadcast-To-Network",
    0x0A: "Original-Unicast-NPDU", 0x0B: "Original-Broadcast-NPDU",
}
BACNET_PDU_TYPES = {0x00: "confirmed-request", 0x10: "unconfirmed-request",
                    0x20: "simple-ack", 0x30: "complex-ack", 0x40: "segment-ack",
                    0x50: "error", 0x60: "reject", 0x70: "abort"}
BACNET_CONFIRMED_SERVICES = {
    0: "acknowledge alarm", 1: "confirmed COV notification", 2: "confirmed event notification",
    3: "get alarm summary", 4: "get enrollment summary", 5: "subscribe COV",
    6: "atomic read file", 7: "atomic write file", 8: "add list element",
    9: "remove list element", 10: "create object", 11: "delete object",
    12: "read property", 13: "read property conditional", 14: "read property multiple",
    15: "write property", 16: "write property multiple", 17: "device communication control",
    18: "confirmed private transfer", 19: "confirmed text message",
    20: "reinitialize device", 21: "vt open", 22: "vt close", 23: "vt data",
    24: "authenticate", 25: "request key", 26: "read range",
    27: "life safety operation", 28: "subscribe COV property", 29: "get event information",
}
BACNET_UNCONFIRMED_SERVICES = {
    0: "i-am", 1: "i-have", 2: "unconfirmed COV notification",
    3: "unconfirmed event notification", 4: "unconfirmed private transfer",
    5: "unconfirmed text message", 6: "time synchronisation", 7: "who-has",
    8: "who-is", 9: "UTC time synchronisation", 10: "write group",
}
BACNET_OBJECT_TYPES = {
    0: "analog input", 1: "analog output", 2: "analog value", 3: "binary input",
    4: "binary output", 5: "binary value", 8: "device", 13: "multi-state input",
    14: "multi-state output", 15: "multi-state value", 17: "schedule", 19: "calendar",
    20: "trend log", 23: "accumulator", 24: "pulse converter", 25: "event enrollment",
    29: "file", 32: "notification class", 62: "loop", 64: "program",
}
# Services that change something at the device. A write moves a point; the two
# control services take a device out of service or restart it.
BACNET_WRITE_SERVICES = frozenset((7, 8, 9, 10, 15, 16))
BACNET_CONTROL_SERVICES = frozenset((17, 20))
# Services whose first field is the object they act on.
BACNET_OBJECT_SERVICES = frozenset((6, 7, 8, 9, 10, 12, 14, 15, 16, 26, 28))
BACNET_APPLICATION_OBJECT_ID = 12


def _bacnet_tag(buf, pos):
    """One BACnet tag header: tag number, class, value length and value start.

    Lengths 5, 6 and 254 mean the real length follows in one, two or four octets;
    7 is reserved. Anything that does not fit the buffer returns None, and the
    caller leaves the datagram unread.
    """
    if pos >= len(buf):
        return None
    tag = buf[pos] >> 4
    is_context = bool(buf[pos] & 0x08)
    lvt = buf[pos] & 0x07
    pos += 1
    if lvt <= 4:
        length = lvt
    elif lvt == 5:
        if pos >= len(buf):
            return None
        length = buf[pos]
        pos += 1
    elif lvt == 6:
        if pos + 1 >= len(buf):
            return None
        length = _u16(buf, pos)
        pos += 2
    else:
        return None
    if pos + length > len(buf):
        return None
    return tag, is_context, length, pos


def _bacnet_object_id(buf, pos):
    """A BACnet object identifier: 10 bits of type, 22 of instance.

    The standard puts it in context tag 0, and real devices also send it in
    application tag 12; both are four octets wide, and both are accepted here.
    """
    parsed = _bacnet_tag(buf, pos)
    if not parsed:
        return None
    tag, is_context, length, value_pos = parsed
    if length != 4:
        return None
    if not ((is_context and tag == 0) or (not is_context and tag == BACNET_APPLICATION_OBJECT_ID)):
        return None
    value = int.from_bytes(buf[value_pos:value_pos + 4], "big")
    obj_type = value >> 22
    return {"type": obj_type,
            "type_name": BACNET_OBJECT_TYPES.get(obj_type, "type %d" % obj_type),
            "instance": value & 0x3FFFFF,
            "end": value_pos + 4}


def looks_like_bacnet_ip(payload, other=b""):
    """BACnet/IP starts 0x81 with a BVLC function the standard defines, a length
    that matches the datagram, and an NPDU version of 1 behind it."""
    for candidate in (payload, other):
        if not candidate or len(candidate) < 7:
            continue
        if candidate[0] != 0x81 or candidate[1] not in BACNET_BVLC_FUNCTIONS:
            continue
        if _u16(candidate, 2) != len(candidate):
            continue
        if candidate[4] != 0x01:
            continue
        return True
    return False


def parse_bacnet_ip(payload):
    """One BACnet/IP datagram: BVLC, NPDU (with any routed addresses), APDU.

    Returns {"frame": {...} or None, "parsed_bytes": n, "undecoded_bytes": n,
    "reason": str}. A datagram that is not NPDU version 1, that does not walk to
    its own length, or whose service data is not tagged the way the standard
    says, is left unread and the reason is named.
    """
    end = len(payload)
    if end < 4 or payload[0] != 0x81 or payload[1] not in BACNET_BVLC_FUNCTIONS:
        return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                "reason": "not_bacnet_ip"}
    bvlc_length = _u16(payload, 2)
    if bvlc_length != end:
        return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                "reason": "bvlc_length_mismatch"}
    frame = {"bvlc_function": payload[1],
             "bvlc_name": BACNET_BVLC_FUNCTIONS[payload[1]],
             "bytes": bvlc_length}
    pos = 4
    if payload[1] not in (0x04, 0x09, 0x0A, 0x0B):
        # A BVLC message with no NPDU behind it: the broadcast distribution table
        # and the foreign device registrations. The datagram is read as what it
        # is, rather than reported as a broken NPDU.
        frame["bvlc_only"] = True
        return {"frame": frame, "parsed_bytes": end, "undecoded_bytes": 0, "reason": None}
    if payload[1] == 0x04:
        # Forwarded-NPDU carries the originating B/IP address and port first.
        if pos + 6 > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "bvlc_truncated"}
        frame["originator"] = "%d.%d.%d.%d:%d" % (payload[4], payload[5], payload[6], payload[7],
                                                  _u16(payload, 8))
        pos += 6
    version, control = payload[pos], payload[pos + 1]
    if version != 0x01:
        # The MSTP half of a mixed capture arrives on the same port and is not an
        # NPDU: it is named rather than parsed as if it were.
        return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                "reason": "npdu_version_%d" % version}
    frame["npdu_version"] = version
    frame["npdu_control"] = control
    pos += 2
    if control & 0x20:
        if pos + 3 > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "npdu_truncated"}
        frame["destination_network"] = _u16(payload, pos)
        dlen = payload[pos + 2]
        pos += 3 + dlen
        if pos > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "npdu_truncated"}
    if control & 0x08:
        if pos + 3 > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "npdu_truncated"}
        frame["source_network"] = _u16(payload, pos)
        slen = payload[pos + 2]
        pos += 3 + slen
        if pos > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "npdu_truncated"}
    if control & 0x20:
        # the hop count comes after both address blocks, not after the destination
        if pos >= end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "npdu_truncated"}
        frame["hop_count"] = payload[pos]
        pos += 1
    if control & 0x80:
        frame["network_message"] = True
        return {"frame": frame, "parsed_bytes": end, "undecoded_bytes": 0, "reason": None}
    if pos >= end:
        return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                "reason": "apdu_missing"}
    pdu_type = payload[pos] & 0xF0
    frame["pdu_type"] = BACNET_PDU_TYPES.get(pdu_type, "pdu 0x%02x" % pdu_type)
    pos += 1
    if pdu_type == 0x00:
        # confirmed-request: [type|flags][max-segs|max-resp][invoke id][service]
        if pos + 2 > end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "apdu_truncated"}
        frame["max_resp"] = payload[pos] & 0x0F
        pos += 1
        frame["invoke_id"] = payload[pos]
        pos += 1
    elif pdu_type in (0x20, 0x30, 0x50, 0x60, 0x70):
        if pos >= end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "apdu_truncated"}
        frame["invoke_id"] = payload[pos]
        pos += 1
    if pdu_type in (0x00, 0x10, 0x20, 0x30, 0x50):
        if pos >= end:
            return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                    "reason": "apdu_truncated"}
        service = payload[pos]
        pos += 1
        table = (BACNET_CONFIRMED_SERVICES if pdu_type in (0x00, 0x20, 0x30, 0x50)
                 else BACNET_UNCONFIRMED_SERVICES)
        frame["service"] = service
        frame["service_name"] = table.get(service, "service %d" % service)
        frame["confirmed"] = pdu_type == 0x00
        frame["request"] = pdu_type == 0x00
        frame["write"] = pdu_type == 0x00 and service in BACNET_WRITE_SERVICES
        frame["control_service"] = pdu_type == 0x00 and service in BACNET_CONTROL_SERVICES
        if (pdu_type == 0x00 and service in BACNET_OBJECT_SERVICES) or \
                (pdu_type == 0x10 and service == 0):
            obj = _bacnet_object_id(payload, pos)
            if obj is not None:
                frame["object"] = obj
                pos = obj["end"]
            elif pdu_type == 0x00 and service in BACNET_OBJECT_SERVICES:
                return {"frame": None, "parsed_bytes": 0, "undecoded_bytes": end,
                        "reason": "service_data_not_tagged"}
    return {"frame": frame, "parsed_bytes": end, "undecoded_bytes": 0, "reason": None}


# --- OPC UA (TCP 4840) ------------------------------------------------------
# OPC UA is how a plant's supervisory system talks to its servers: browse, read,
# write, call methods. The transport is a chunked binary protocol whose first
# decision is a security policy, and the policy a session actually got is one of
# the few things a capture can state about it without a key. A session opened
# with SecurityPolicy None is plaintext and unauthenticated at the channel, which
# is the finding an OT analyst looks for first.
OPCUA_MESSAGE_TYPES = {b"HEL": "hello", b"ACK": "acknowledge", b"ERR": "error",
                       b"OPN": "open secure channel", b"MSG": "message", b"CLO": "close"}
OPCUA_CHUNK_TYPES = {ord("F"): "final", ord("C"): "intermediate", ord("A"): "abort"}
OPCUA_NONE_POLICIES = ("http://opcfoundation.org/UA/SecurityPolicy#None",)


def looks_like_opcua(buf, other=b""):
    """An OPC UA TCP message is a three-letter type, a chunk letter, and a
    little-endian size that fits the buffer. A conversation starts with HEL."""
    for candidate in (buf, other):
        if not candidate or len(candidate) < 8:
            continue
        if candidate[:3] not in OPCUA_MESSAGE_TYPES:
            continue
        if candidate[3] not in OPCUA_CHUNK_TYPES:
            continue
        size = int.from_bytes(candidate[4:8], "little")
        if not 8 <= size <= 0x7FFFFFFF:
            continue
        return True
    return False


def _opcua_string(buf, pos):
    """A length-prefixed OPC UA string: 4-byte length, -1 for null."""
    if pos + 4 > len(buf):
        return None
    length = int.from_bytes(buf[pos:pos + 4], "little")
    if length == 0xFFFFFFFF:
        return {"value": None, "end": pos + 4}
    if length < 0 or pos + 4 + length > len(buf):
        return None
    return {"value": buf[pos + 4:pos + 4 + length].decode("utf-8", "replace"),
            "end": pos + 4 + length}


def parse_opcua(buf):
    """Every OPC UA message in one direction of a stream.

    Returns {"messages": [...], "parsed_bytes": n, "undecoded_bytes": n}. What is
    read is the framing and the security header; the service payload behind it is
    reported separately, because calling it inspected would be a lie and calling
    it unread would be one too when the channel is encrypted.
    """
    messages = []
    pos = 0
    end = len(buf)
    undecoded = 0
    while pos + 8 <= end:
        if buf[pos:pos + 3] not in OPCUA_MESSAGE_TYPES or buf[pos + 3] not in OPCUA_CHUNK_TYPES:
            undecoded = end - pos
            break
        size = int.from_bytes(buf[pos + 4:pos + 8], "little")
        if size < 8 or pos + size > end:
            undecoded = end - pos
            break
        entry = {"type": buf[pos:pos + 3].decode("ascii", "replace"),
                 "type_name": OPCUA_MESSAGE_TYPES[buf[pos:pos + 3]],
                 "chunk": OPCUA_CHUNK_TYPES[buf[pos + 3]],
                 "size": size, "offset": pos}
        body = pos + 8
        header_end = body
        if entry["type"] in ("HEL", "ACK"):
            if body + 20 <= pos + size:
                entry["protocol_version"] = int.from_bytes(buf[body:body + 4], "little")
                entry["receive_buffer"] = int.from_bytes(buf[body + 4:body + 8], "little")
                entry["send_buffer"] = int.from_bytes(buf[body + 8:body + 12], "little")
                entry["max_message"] = int.from_bytes(buf[body + 12:body + 16], "little")
                entry["max_chunk_count"] = int.from_bytes(buf[body + 16:body + 20], "little")
                header_end = body + 20
                if entry["type"] == "HEL":
                    string = _opcua_string(buf, header_end)
                    if string:
                        entry["endpoint"] = string["value"]
                        header_end = string["end"]
        elif entry["type"] == "ERR":
            if body + 8 <= pos + size:
                entry["error"] = int.from_bytes(buf[body:body + 4], "little")
                entry["reason"] = buf[body + 4:pos + size].decode("utf-8", "replace")
                header_end = pos + size
        elif entry["type"] in ("OPN", "MSG"):
            if body + 8 > pos + size:
                undecoded = end - pos
                break
            entry["secure_channel_id"] = int.from_bytes(buf[body:body + 4], "little")
            cursor = body + 4
            if entry["type"] == "OPN":
                policy = _opcua_string(buf, cursor)
                if policy:
                    entry["security_policy"] = policy["value"]
                    entry["security_policy_none"] = policy["value"] in OPCUA_NONE_POLICIES
                    cursor = policy["end"]
                    sender = _opcua_string(buf, cursor)
                    if sender:
                        entry["sender_certificate_bytes"] = (len(sender["value"] or "")
                                                             if sender["value"] else 0)
                        cursor = sender["end"]
                    thumb = _opcua_string(buf, cursor)
                    if thumb:
                        cursor = thumb["end"]
            else:
                entry["token_id"] = int.from_bytes(buf[cursor:cursor + 4], "little")
                cursor += 4
            if cursor + 8 <= pos + size:
                entry["sequence_number"] = int.from_bytes(buf[cursor:cursor + 4], "little")
                entry["request_id"] = int.from_bytes(buf[cursor + 4:cursor + 8], "little")
                cursor += 8
            entry["body_bytes"] = max(0, pos + size - cursor)
            header_end = cursor
        entry["header_bytes"] = max(0, header_end - pos)
        entry["payload_bytes"] = max(0, size - entry["header_bytes"])
        messages.append(entry)
        pos += size
    if not undecoded and pos < end:
        undecoded = end - pos
    return {"messages": messages, "parsed_bytes": pos, "undecoded_bytes": undecoded}


# ---------------------------------------------------------------- SMB2 / SMB1

SMB2_SIGNATURE = b"\xfeSMB"
SMB1_SIGNATURE = b"\xffSMB"
SMB3_SIGNATURE = b"\xfdSMB"

SMB2_COMMANDS = {
    0: "negotiate", 1: "session setup", 2: "logoff", 3: "tree connect",
    4: "tree disconnect", 5: "create", 6: "close", 7: "flush", 8: "read",
    9: "write", 10: "lock", 11: "ioctl", 12: "cancel", 13: "echo",
    14: "query directory", 15: "change notify", 16: "query info",
    17: "set info", 18: "oplock break",
}

SMB1_COMMANDS = {
    0x72: "negotiate", 0x73: "session setup", 0x74: "logoff", 0x75: "tree connect",
    0x2E: "create", 0xA2: "nt create andx", 0x2F: "open", 0x03: "close",
    0x04: "write", 0x0A: "read", 0x32: "trans2", 0x25: "trans",
}

SMB2_DIALECTS = {
    0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1",
}

NTLMSSP_SIGNATURE = b"NTLMSSP\x00"
NTLMSSP_TYPES = {1: "negotiate", 2: "challenge", 3: "authenticate"}


def looks_like_smb(data):
    """Where the SMB signature starts in a TCP payload, or None.

    SMB over 445 puts the signature first; over 139 it sits behind a four-byte
    NetBIOS session-service header, and both shapes appear in real captures.
    """
    if len(data) < 8:
        return None
    for offset in (0, 4):
        if data[offset:offset + 4] in (SMB2_SIGNATURE, SMB1_SIGNATURE, SMB3_SIGNATURE):
            return offset
    return None


def _utf16(buf, start, length):
    chunk = buf[start:start + length]
    if len(chunk) < 2:
        return ""
    try:
        return chunk.decode("utf-16-le", "replace").rstrip("\x00")
    except Exception:  # pragma: no cover - decode with replace cannot raise
        return ""


def _smb_string(buf, start, length):
    """A name that may be UTF-16 or, in an OEM session, single-byte text."""
    chunk = buf[start:start + length]
    if not chunk:
        return ""
    # UTF-16 text has a zero in every second byte; OEM text does not.
    if len(chunk) % 2 == 0 and chunk and all(b == 0 for b in chunk[1::2]):
        return chunk.decode("utf-16-le", "replace").rstrip("\x00")
    return chunk.decode("cp437", "replace").rstrip("\x00")


def _ntlmssp(blob):
    """The authentication fields an NTLMSSP message carries, when it carries them."""
    index = blob.find(NTLMSSP_SIGNATURE)
    if index < 0 or len(blob) < index + 12:
        return None
    body = blob[index:]
    kind = int.from_bytes(body[8:12], "little")
    info = {"type": kind, "type_name": NTLMSSP_TYPES.get(kind, str(kind)),
            "domain": None, "user": None, "workstation": None,
            "nt_response_bytes": None, "flags": None, "ntlm_v1": None}
    if kind == 3 and len(body) >= 52:
        def field(offset):
            length, _maxlen, start = int.from_bytes(body[offset:offset + 2], "little"), \
                int.from_bytes(body[offset + 2:offset + 4], "little"), \
                int.from_bytes(body[offset + 4:offset + 8], "little")
            return body[start:start + length]
        info["domain"] = _smb_string(body, 0, 0) or None
        lm = field(12)
        nt = field(20)
        dom = field(28)
        usr = field(36)
        wks = field(44)
        def text(chunk):
            if not chunk:
                return None
            return _smb_string(chunk, 0, len(chunk)) or None
        info["domain"] = text(dom)
        info["user"] = text(usr)
        info["workstation"] = text(wks)
        info["nt_response_bytes"] = len(nt)
        # A 24-byte NT response is NTLMv1; anything longer is NTLMv2.
        info["ntlm_v1"] = len(nt) == 24
        info["lm_response_bytes"] = len(lm)
        if len(body) >= 64:
            info["flags"] = int.from_bytes(body[60:64], "little")
    elif kind == 2 and len(body) >= 32:
        info["flags"] = int.from_bytes(body[20:24], "little")
    elif kind == 1 and len(body) >= 16:
        info["flags"] = int.from_bytes(body[12:16], "little")
    return info


def _smb2_message(body, offset, limit=None):
    """One SMB2 message, read where the header says it is."""
    if len(body) < offset + 48:
        return None
    (structure, credit_charge, status, command, credits, flags, next_command,
     message_id, process_id, tree_id, session_id) = struct.unpack(
        "<HHIHHIIQIIQ", body[offset + 4:offset + 48])
    message = {
        "protocol": "SMB2" if body[offset:offset + 4] == SMB2_SIGNATURE else "SMB3",
        "command": command,
        "command_name": SMB2_COMMANDS.get(command, "0x%02x" % command),
        "flags": flags,
        "response": bool(flags & 0x01),
        "status": status,
        "message_id": message_id,
        "tree_id": tree_id,
        "session_id": session_id,
        "credits": credits,
        "size": offset + next_command if next_command else (len(body) if limit is None else limit),
        "dialects": [],
        "share": None,
        "path": None,
        "ntlmssp": None,
    }
    payload_start = offset + 64
    payload = body[payload_start:]
    if command == 0 and not message["response"] and len(payload) >= 4:
        count = int.from_bytes(payload[2:4], "little")
        dialects = []
        for index in range(min(count, 64)):
            start = 36 + index * 2
            if start + 2 > len(payload):
                break
            dialects.append(int.from_bytes(payload[start:start + 2], "little"))
        message["dialects"] = dialects
        message["dialect_names"] = [SMB2_DIALECTS.get(d, "0x%04x" % d) for d in dialects]
    elif command == 1:
        message["ntlmssp"] = _ntlmssp(payload)
    elif command == 3 and not message["response"] and len(payload) >= 8:
        path_offset = int.from_bytes(payload[4:6], "little")
        path_length = int.from_bytes(payload[6:8], "little")
        message["share"] = _utf16(body, offset + path_offset, path_length) or None
    elif command == 5 and not message["response"] and len(payload) >= 52:
        name_offset = int.from_bytes(payload[44:46], "little")
        name_length = int.from_bytes(payload[46:48], "little")
        message["path"] = _smb_string(body, offset + name_offset, name_length) or None
    elif command == 5 and message["response"] and len(payload) >= 80:
        # The response carries the file id the rest of the session uses, which is how a
        # read or a write is tied back to the name the create asked for.
        message["file_id"] = payload[64:80].hex()
    elif command == 8 and not message["response"] and len(payload) >= 32:
        # SMB2 READ request: StructureSize(2) Padding(1) Flags(1) Length(4) Offset(8)
        # FileId(16). The offset lives here, not in the response, so a response is only
        # placeable in the file by pairing it with the request that asked for it.
        message["file_offset"] = int.from_bytes(payload[8:16], "little")
        message["file_id"] = payload[16:32].hex()
    elif command == 8 and message["response"] and len(payload) >= 12:
        # SMB2 READ response: StructureSize(2) DataOffset(1) Reserved(1) DataLength(4)
        # DataRemaining(4), then the bytes the server sent.
        data_offset = payload[2]
        data_length = int.from_bytes(payload[4:8], "little")
        start = offset + data_offset
        data = body[start:start + data_length]
        if data:
            message["data"] = data
            message["data_length"] = data_length
            message["file_id"] = payload[12:28].hex() if len(payload) >= 28 else None
    elif command == 9 and not message["response"] and len(payload) >= 32:
        # SMB2 WRITE request: StructureSize(2) DataOffset(2) Length(4) Offset(8) FileId(16).
        data_offset = int.from_bytes(payload[2:4], "little")
        data_length = int.from_bytes(payload[4:8], "little")
        start = offset + data_offset
        data = body[start:start + data_length]
        if data:
            message["data"] = data
            message["data_length"] = data_length
            message["file_id"] = payload[16:32].hex()
            # The offset of these bytes inside the file, which is what makes joining two writes
            # of one file a reassembly rather than a guess at the order they arrived in.
            message["file_offset"] = int.from_bytes(payload[8:16], "little")
    return message


def _smb1_message(body, offset):
    if len(body) < offset + 32:
        return None
    command = body[offset + 4]
    response = bool(int.from_bytes(body[offset + 9:offset + 11], "little") & 0x80)
    # The SMB1 negotiate lists the dialects the client offers, as NUL-terminated
    # ASCII after the word count and the byte count. It is left unread rather than
    # half-read: the dialects the session actually used are what the SMB2 side says.
    dialects = []
    message = {
        "protocol": "SMB1",
        "command": command,
        "command_name": SMB1_COMMANDS.get(command, "0x%02x" % command),
        "flags": int.from_bytes(body[offset + 9:offset + 11], "little"),
        "response": response,
        "status": int.from_bytes(body[offset + 5:offset + 9], "little"),
        "message_id": None,
        "tree_id": int.from_bytes(body[offset + 24:offset + 26], "little"),
        "session_id": int.from_bytes(body[offset + 28:offset + 32], "little"),
        "credits": None,
        "size": len(body),
        "dialects": dialects,
        "share": None,
        "path": None,
        "ntlmssp": _ntlmssp(body[offset:]),
    }
    return message


def parse_smb(data):
    """Read every SMB1 and SMB2 message out of one reassembled TCP stream.

    Two shapes appear in real captures and both are handled: a four-byte NetBIOS
    session-service header in front of each frame (what SMB over 139 and most
    modern clients send), and a bare SMB2 message with NextCommand chaining
    several messages into one frame. A frame whose length runs past the bytes
    present is left unread rather than guessed at.
    """
    result = {"messages": [], "parsed_bytes": 0, "undecoded_bytes": len(data),
              "framing": None}
    pos = 0
    while pos + 8 <= len(data):
        if data[pos:pos + 4] in (SMB2_SIGNATURE, SMB3_SIGNATURE, SMB1_SIGNATURE):
            message = (_smb2_message(data, pos)
                       if data[pos:pos + 4] != SMB1_SIGNATURE else _smb1_message(data, pos))
            if message is None:
                break
            result["messages"].append(message)
            result["framing"] = result["framing"] or "direct"
            if message["size"] > pos:
                pos = message["size"]
            else:
                pos = len(data)
            continue
        # a NetBIOS session-service header: one byte of type, three of length
        if data[pos] == 0x00:
            length = int.from_bytes(data[pos + 1:pos + 4], "big")
            if length <= 0 or pos + 4 + length > len(data):
                break
            frame_start = pos + 4
            frame_end = frame_start + length
            if data[frame_start:frame_start + 4] == SMB1_SIGNATURE:
                message = _smb1_message(data, frame_start)
            else:
                message = _smb2_message(data, frame_start, frame_end)
            if message is None:
                break
            result["messages"].append(message)
            result["framing"] = result["framing"] or "netbios"
            pos = frame_end
            continue
        break
    if result["messages"]:
        result["parsed_bytes"] = pos
        result["undecoded_bytes"] = len(data) - pos
    return result


# ------------------------------------------------------------------------ RDP

RDP_NEG_TYPES = {1: "connection request", 2: "connection confirm", 3: "connection failure"}
RDP_PROTOCOLS = [
    (0x00000001, "TLS"),
    (0x00000002, "CredSSP"),
    (0x00000004, "RDSTLS"),
    (0x00000008, "HYBRID"),
    (0x00000010, "HYBRID_EX"),
]


def looks_like_rdp(data):
    """An RDP connection starts with a TPKT header and an X.224 connection PDU."""
    if len(data) < 7:
        return False
    if data[0] != 0x03 or data[1] != 0x00:
        return False
    length = int.from_bytes(data[2:4], "big")
    if length < 7 or length > 65535:
        return False
    return data[5] in (0xE0, 0xD0)


def _rdp_protocols(value):
    names = [name for bit, name in RDP_PROTOCOLS if value & bit]
    if value == 0:
        return ["standard RDP security"]
    return names or ["0x%08x" % value]


def parse_rdp(data):
    """The X.224 connection exchange: who asked, and with what security.

    The account in the mstshash cookie is the one a client offers before any
    authentication happens, which is exactly what a brute-force run leaves behind.
    """
    result = {"messages": [], "parsed_bytes": 0, "undecoded_bytes": len(data)}
    if not looks_like_rdp(data):
        return result
    pos = 0
    while pos + 7 <= len(data):
        if data[pos] != 0x03 or data[pos + 1] != 0x00:
            break
        length = int.from_bytes(data[pos + 2:pos + 4], "big")
        if length < 7 or pos + length > len(data):
            break
        frame = data[pos:pos + length]
        if frame[5] not in (0xE0, 0xD0, 0x80):
            # A data PDU is the session proper, not the connection exchange. RDP is read up
            # to the security handshake, so the walk stops here: the bytes stay unread with a
            # reason instead of being framed as a message that carries nothing, and no record
            # is made from traffic nobody decoded.
            break
        message = {
            "tpkt_length": length,
            "x224_type": frame[5],
            "x224_name": {0xE0: "connection request", 0xD0: "connection confirm",
                          0x80: "disconnect request"}.get(frame[5], "0x%02x" % frame[5]),
            "cookie": None,
            "cookie_account": None,
            "neg_type": None,
            "neg_type_name": None,
            "protocols": [],
            "protocol_bits": None,
        }
        body = frame[7:]
        index = body.find(b"Cookie: ")
        if index >= 0:
            end = body.find(b"\r\n", index)
            cookie = body[index:end if end >= 0 else len(body)].decode("latin-1", "replace")
            message["cookie"] = cookie
            marker = cookie.find("mstshash=")
            if marker >= 0:
                message["cookie_account"] = cookie[marker + len("mstshash="):].strip() or None
        # the RDP negotiation structure follows the cookie, or the X.224 header
        search_from = (end + 2) if index >= 0 and end >= 0 else 0
        for offset in range(search_from, max(search_from, len(body) - 7)):
            if body[offset] in (1, 2, 3) and body[offset + 1] in (0x00, 0x01):
                neg_length = int.from_bytes(body[offset + 2:offset + 4], "little")
                if neg_length in (8, 8 + 0):
                    bits = int.from_bytes(body[offset + 4:offset + 8], "little")
                    message["neg_type"] = body[offset]
                    message["neg_type_name"] = RDP_NEG_TYPES.get(body[offset],
                                                                str(body[offset]))
                    message["protocol_bits"] = bits
                    message["protocols"] = _rdp_protocols(bits)
                    break
        result["messages"].append(message)
        pos += length
    if result["messages"]:
        result["parsed_bytes"] = pos
        result["undecoded_bytes"] = len(data) - pos
    return result


# ------------------------------------------------------------------- Kerberos

KRB_MESSAGE_TAGS = {
    10: "AS-REQ", 11: "AS-REP", 12: "TGS-REQ", 13: "TGS-REP",
    14: "AP-REQ", 15: "AP-REP", 20: "KRB-SAFE", 21: "KRB-PRIV",
    22: "KRB-CRED", 30: "KRB-ERROR",
}

KRB_ERRORS = {
    6: "client principal unknown", 7: "server principal unknown",
    12: "policy rejects the request", 18: "client credentials revoked",
    23: "pre-authentication failed", 24: "pre-authentication failed",
    25: "pre-authentication required", 52: "response too big for UDP",
}

KRB_ETYPES = {
    1: "des-cbc-crc", 3: "des-cbc-md5", 16: "des3-cbc-sha1", 17: "aes128-cts",
    18: "aes256-cts", 23: "rc4-hmac", 24: "rc4-hmac-exp",
}


def looks_like_kerberos(data, tcp=True):
    """Kerberos over TCP is length-prefixed; over UDP it starts with the tag."""
    if tcp:
        if len(data) < 6:
            return False
        length = int.from_bytes(data[0:4], "big")
        if length < 4 or length > 16 * 1024 * 1024:
            return False
        tag = data[4]
        return (tag & 0xE0) == 0x60 and (tag & 0x1F) in KRB_MESSAGE_TAGS
    if len(data) < 2:
        return False
    return (data[0] & 0xE0) == 0x60 and (data[0] & 0x1F) in KRB_MESSAGE_TAGS


def _der(buf, pos):
    """One ASN.1 TLV: its tag, where its value starts and ends, and what follows."""
    if pos + 2 > len(buf):
        return None
    tag = buf[pos]
    index = pos + 1
    first = buf[index]
    index += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or index + count > len(buf):
            return None
        length = int.from_bytes(buf[index:index + count], "big")
        index += count
    else:
        length = first
    end = index + length
    if end > len(buf):
        return None
    return {"tag": tag, "start": index, "end": end, "next": end}


def _explicit(buf, node):
    """The SEQUENCE inside an explicitly tagged field, or the node itself."""
    inner = _der(buf, node["start"])
    if inner is not None and inner["tag"] == 0x30:
        return inner
    return node


def _der_children(buf, node):
    out = []
    pos = node["start"]
    while pos < node["end"]:
        child = _der(buf, pos)
        if child is None:
            break
        out.append(child)
        pos = child["next"]
    return out


def _der_int(buf, node):
    return int.from_bytes(buf[node["start"]:node["end"]], "big") if node["end"] > node["start"] else 0


def _der_text(buf, node):
    chunk = buf[node["start"]:node["end"]]
    if not isinstance(chunk, (bytes, bytearray)):
        chunk = bytes(chunk)
    return chunk.decode("latin-1", "replace")


def _principal(buf, node):
    """A Kerberos principal: a realm plus the name components it is built from."""
    parts = []
    realm = None
    for child in _der_children(buf, _explicit(buf, node)):
        if child["tag"] == 0xA1:                      # name-string
            for name in _der_children(buf, _explicit(buf, child)):
                if name["tag"] in (0x1B, 0x1C, 0x16):
                    parts.append(_der_text(buf, name))
        elif child["tag"] == 0xA2:                    # realm
            inner = _der(buf, child["start"])
            if inner is not None and inner["tag"] in (0x1B, 0x1C, 0x16):
                realm = _der_text(buf, inner)
    return {"realm": realm, "name": "/".join(parts) or None}


def _kerberos_message(buf, start, limit):
    top = _der(buf, start)
    if top is None:
        return None
    if (top["tag"] & 0xE0) != 0x60:
        return None
    kind = top["tag"] & 0x1F
    if kind not in KRB_MESSAGE_TAGS:
        return None
    message = {"kind": kind, "kind_name": KRB_MESSAGE_TAGS[kind], "error_code": None,
               "error_name": None, "client": None, "server": None, "realm": None,
               "etypes": [], "etype_names": [], "size": top["next"] - start}
    body = _der(buf, top["start"])
    if body is None or body["tag"] != 0x30:
        return message
    for child in _der_children(buf, body):
        if child["tag"] == 0xA4:                       # req-body
            inner = _der(buf, child["start"])
            if inner is None:
                continue
            for field in _der_children(buf, inner):
                if field["tag"] == 0xA1:               # cname
                    principal = _principal(buf, field)
                    message["client"] = principal
                elif field["tag"] == 0xA2:             # realm
                    leaf = _der(buf, field["start"])
                    if leaf is not None:
                        message["realm"] = _der_text(buf, leaf)
                elif field["tag"] == 0xA3:             # sname
                    message["server"] = _principal(buf, field)
                elif field["tag"] == 0xA8:             # etype
                    for etype in _der_children(buf, _explicit(buf, field)):
                        if etype["tag"] == 0x02:
                            value = _der_int(buf, etype)
                            message["etypes"].append(value)
                            message["etype_names"].append(KRB_ETYPES.get(value, str(value)))
        elif child["tag"] == 0xA6 and kind == 30:      # error-code, KRB-ERROR only
            leaf = _der(buf, child["start"])
            if leaf is not None:
                message["error_code"] = _der_int(buf, leaf)
                message["error_name"] = KRB_ERRORS.get(message["error_code"],
                                                       str(message["error_code"]))
        elif child["tag"] == 0xA4 and kind == 30:      # sname in a KRB-ERROR
            message["server"] = _principal(buf, child)
        elif child["tag"] == 0xA9 and kind == 30:      # realm in a KRB-ERROR
            leaf = _der(buf, child["start"])
            if leaf is not None:
                message["realm"] = _der_text(buf, leaf)
    if message["realm"] is None and message["client"]:
        message["realm"] = message["client"].get("realm")
    return message


def parse_kerberos(data, tcp=True):
    """Every Kerberos message in one payload, over TCP or UDP."""
    result = {"messages": [], "parsed_bytes": 0, "undecoded_bytes": len(data),
              "transport": "tcp" if tcp else "udp"}
    if not looks_like_kerberos(data, tcp):
        return result
    pos = 0
    while pos < len(data):
        if tcp:
            if pos + 4 > len(data):
                break
            length = int.from_bytes(data[pos:pos + 4], "big")
            if length <= 0 or pos + 4 + length > len(data):
                break
            message = _kerberos_message(data, pos + 4, pos + 4 + length)
            if message is None:
                break
            result["messages"].append(message)
            pos += 4 + length
        else:
            message = _kerberos_message(data, pos, len(data))
            if message is None:
                break
            result["messages"].append(message)
            pos += message["size"]
    if result["messages"]:
        result["parsed_bytes"] = pos
        result["undecoded_bytes"] = len(data) - pos
    return result
