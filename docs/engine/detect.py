"""Detection: turn parsed traffic into ranked findings, each with evidence."""

import json
import math
import re
import statistics

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}

# Every threshold published in docs/METHOD.md is one of these numbers. They are named here
# rather than left as literals in the detectors so that one file holds the value and
# scripts/check_method_thresholds.py can read the document and fail when the two disagree.
# A number in two places, unchecked in one of them, is how a published threshold stops being
# the threshold the code applies.
DGA_WEIGHT = {
    "length_long": 0.18, "length_very_long": 0.10, "entropy": 0.22, "digit_ratio": 0.16,
    "consonant_run": 0.18, "vowel_ratio": 0.14, "no_vowels": 0.08,
    "digits_no_vowels": 0.25, "hex_like": 0.12, "hyphen": 0.10,
}
DGA_FEATURE = {
    "length_long": 12, "length_very_long": 20, "entropy": 3.6, "digit_ratio": 0.15,
    "consonant_run": 4, "vowel_ratio": 0.2, "digits_no_vowels_vowel_ratio": 0.1,
    "hex_length": 10,
}
DGA_GATE = {"score": 0.60, "digit_ratio": 0.2, "vowel_ratio": 0.18, "consonant_run": 5,
            "entropy": 3.95, "label_length": 10}
TUNNEL = {"unique_names": 12, "long_label": 25, "long_labels": 6, "txt_queries": 6,
          "high_unique_names": 30, "high_txt": 10, "high_long_labels": 20}
NXDOMAIN_BURST = 15
BEACON = {"connections": 6, "deltas": 5, "mean_interval": 2.0, "max_cv": 0.35,
          "high_cv": 0.15, "high_connections": 10}
SCAN = {"window": 60.0, "ports": 20, "hosts": 20}


class Finding(object):
    __slots__ = ("id", "key", "title", "severity", "score", "summary", "why", "evidence",
                 "rows", "columns", "kind", "indicators")

    def __init__(self, fid, title, severity, summary, why, evidence=None, rows=None,
                 columns=None, kind="detection", score=0.0):
        # id is the display label (F01, F02...) and is reassigned after sorting; key
        # is what this finding is, and it stays put so two captures can be compared.
        self.id = fid
        self.key = fid
        self.title = title
        self.severity = severity
        self.summary = summary
        self.why = why
        self.evidence = evidence or {}
        self.rows = rows or []
        self.columns = columns or []
        self.kind = kind
        self.score = score + SEVERITY_ORDER[severity]
        # The names and addresses observed in the same traffic as this finding: what the capture
        # itself says, with nothing inferred from them. Filled by attach_indicators().
        self.indicators = []

    def as_dict(self):
        return {
            "id": self.id, "key": self.key, "title": self.title, "severity": self.severity,
            "score": round(self.score, 3), "summary": self.summary, "why": self.why,
            "evidence": self.evidence, "columns": self.columns, "rows": self.rows,
            "kind": self.kind, "indicators": self.indicators,
        }


def dga_features(label):
    label = label.lower()
    n = len(label)
    if n == 0:
        return {}
    counts = {}
    for ch in label:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values())
    vowels = sum(1 for ch in label if ch in "aeiou")
    digits = sum(1 for ch in label if ch.isdigit())
    longest_consonant = 0
    run = 0
    for ch in label:
        if ch.isalpha() and ch not in "aeiou":
            run += 1
            longest_consonant = max(longest_consonant, run)
        else:
            run = 0
    hexlike = all(ch in "0123456789abcdef" for ch in label)
    return {
        "length": n,
        "entropy": round(entropy, 3),
        "vowel_ratio": round(vowels / n, 3),
        "digit_ratio": round(digits / n, 3),
        "consonant_run": longest_consonant,
        "hex_like": hexlike,
        "hyphens": label.count("-"),
    }


def dga_score(features):
    """Weighted heuristic; weights are published in docs/METHOD.md."""
    score = 0.0
    fired = []
    if features["length"] >= DGA_FEATURE["length_long"]:
        score += DGA_WEIGHT["length_long"]
        fired.append("label length %d" % features["length"])
    if features["length"] >= DGA_FEATURE["length_very_long"]:
        score += DGA_WEIGHT["length_very_long"]
        fired.append("very long label")
    if features["entropy"] >= DGA_FEATURE["entropy"]:
        score += DGA_WEIGHT["entropy"]
        fired.append("entropy %.2f bits" % features["entropy"])
    if features["digit_ratio"] >= DGA_FEATURE["digit_ratio"]:
        score += DGA_WEIGHT["digit_ratio"]
        fired.append("%.0f%% digits" % (features["digit_ratio"] * 100))
    if features["consonant_run"] >= DGA_FEATURE["consonant_run"]:
        score += DGA_WEIGHT["consonant_run"]
        fired.append("consonant run %d" % features["consonant_run"])
    if features["vowel_ratio"] <= DGA_FEATURE["vowel_ratio"]:
        score += DGA_WEIGHT["vowel_ratio"]
        fired.append("vowel ratio %.2f" % features["vowel_ratio"])
    if features["vowel_ratio"] == 0:
        score += DGA_WEIGHT["no_vowels"]
        fired.append("no vowels at all")
    if (features["digit_ratio"] >= DGA_FEATURE["digit_ratio"]
            and features["vowel_ratio"] <= DGA_FEATURE["digits_no_vowels_vowel_ratio"]):
        # Letters and digits mixed with almost no vowels is the shape of a
        # generated label, so the two signals reinforce each other.
        score += DGA_WEIGHT["digits_no_vowels"]
        fired.append("digits with almost no vowels")
    if features["hex_like"] and features["length"] >= DGA_FEATURE["hex_length"]:
        score += DGA_WEIGHT["hex_like"]
        fired.append("hex-looking label")
    if features["hyphens"] >= 1:
        # People put hyphens in names; generators rarely do. Deliberate penalty
        # so "some-cdn-prod" style hostnames do not score.
        score -= DGA_WEIGHT["hyphen"] * features["hyphens"]
        fired.append("hyphenated (penalty)")
    return min(1.0, round(score, 3)), fired


def _entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _base_domain(name):
    parts = [p for p in name.lower().strip(".").split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return name


def _is_ip(text):
    if not text:
        return False
    if text.count(":") >= 2:
        return True
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _is_public_ip(text):
    """Private, loopback, link-local and multicast addresses are not indicators."""
    if not text or not _is_ip(text):
        return False
    if ":" in text:
        low = text.lower()
        return not (low.startswith("fe80") or low.startswith("fc") or low.startswith("fd")
                    or low == "::1" or low.startswith("ff"))
    try:
        parts = [int(p) for p in text.split(".")]
    except ValueError:
        return False
    a, b = parts[0], parts[1]
    if a in (10, 127, 0):
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 169 and b == 254:
        return False
    if a >= 224:
        return False
    return True


def detect_credentials(analysis):
    findings = []
    if not analysis.creds:
        return findings
    by_proto = {}
    for cred in analysis.creds:
        by_proto.setdefault(cred["protocol"], []).append(cred)
    for proto, items in by_proto.items():
        rows = []
        for c in items[:40]:
            rows.append([c.get("src", ""), c.get("dst", ""), proto,
                         c.get("username") or "", c.get("password") or "",
                         str(c.get("packet") if c.get("packet") is not None else ""),
                         c.get("detail", "")])
        packets = [c.get("packet") for c in items if c.get("packet") is not None]
        findings.append(Finding(
            "cleartext-creds-%s" % proto.lower().replace(" ", "-"),
            "Cleartext credentials: %s" % proto,
            "high",
            "%d credential%s recovered from unencrypted %s traffic." % (
                len(items), "" if len(items) == 1 else "s", proto),
            "The username and password appear in plaintext in the captured bytes. "
            "Anyone who can see this traffic can replay them.",
            evidence={"packets": packets[:40], "count": len(items)},
            rows=rows,
            columns=["client", "server", "protocol", "username", "password", "packet", "detail"],
            score=1.5))
    return findings


def detect_snmp(analysis):
    findings = []
    default_communities = {"public", "private", "cisco", "admin", "default", "read", "write"}
    for entry in analysis.snmp[:20]:
        weak = entry["community"].lower() in default_communities
        findings.append(Finding(
            "snmp-community-%s" % entry["packet"],
            "SNMP community string in cleartext: %s" % entry["community"],
            "medium" if weak else "low",
            "Community string '%s' sent to %s." % (entry["community"], entry["dst"]),
            "SNMP v1/v2c authenticates with a shared community string sent in cleartext."
            + (" This one is a well-known default." if weak else ""),
            evidence={"packets": [entry["packet"]], "src": entry["src"], "dst": entry["dst"]},
            rows=[[entry["src"], entry["dst"], entry["community"], str(entry["version"]),
                   str(entry["packet"])]],
            columns=["client", "server", "community", "version", "packet"]))
    return findings


EXECUTABLE_KINDS = {"PE/Windows executable", "ELF executable", "Mach-O 64-bit",
                    "Mach-O 32-bit", "Mach-O universal binary"}


def detect_files(analysis):
    findings = []
    for f in analysis.files:
        kind = f["kind"]
        executable = kind in EXECUTABLE_KINDS
        if not executable and kind not in ("ZIP archive", "RAR archive", "7-Zip archive"):
            continue
        severity = "high" if executable and f["direction"] == "download" else "medium"
        findings.append(Finding(
            "file-%s" % f["sha256"][:12],
            "%s transferred over cleartext HTTP" % kind,
            severity,
            "%s (%d bytes) sent from %s to %s." % (kind, f["size"], f["src"], f["dst"]),
            "The file body was carried in cleartext, so it could be read and modified in transit. "
            "The hash below is of the bytes as they appeared in the capture.",
            evidence={"packets": f.get("packets", []), "sha256": f["sha256"],
                      "md5": f["md5"], "stream": f.get("url")},
            rows=[[kind, str(f["size"]), f["sha256"], f["md5"],
                   f.get("url") or "", str(f.get("status") or "")]],
            columns=["type", "bytes", "sha256", "md5", "url", "status"],
            score=0.8))
    return findings


def detect_dga(analysis):
    findings = []
    seen = set()
    scored = []
    for msg in analysis.dns:
        if msg["is_response"]:
            continue
        for question in msg["questions"]:
            name = question["name"].rstrip(".").lower()
            if not name or name in seen:
                continue
            seen.add(name)
            labels = name.split(".")
            if len(labels) < 2:
                continue
            # Score the registrable label, not a subdomain: DGA families
            # generate the domain itself, and random-looking subdomains under a
            # real domain (CDN tokens, sharding) are a different signal.
            features = dga_features(labels[-2])
            score, fired = dga_score(features)
            # Precision gate: a long name alone is not evidence. At least one
            # strong indicator must be present, which keeps real words like
            # "cloudflareinsights" out at the cost of missing word-like DGAs.
            strong = (features["digit_ratio"] >= DGA_GATE["digit_ratio"]
                      or features["vowel_ratio"] <= DGA_GATE["vowel_ratio"]
                      or features["consonant_run"] >= DGA_GATE["consonant_run"]
                      or features["entropy"] >= DGA_GATE["entropy"])
            if (score >= DGA_GATE["score"] and strong
                    and len(labels[-2]) >= DGA_GATE["label_length"]):
                scored.append((score, name, features, fired, msg))
    scored.sort(key=lambda x: -x[0])
    for score, name, features, fired, msg in scored[:25]:
        findings.append(Finding(
            "dga-%s" % name,
            "DGA-like domain: %s" % name,
            "medium" if score < 0.8 else "high",
            "Query for %s scored %.2f on the DGA heuristic." % (name, score),
            "Features that fired: " + ", ".join(fired) + ". "
            "This is a heuristic, not proof: a random-looking label can be legitimate "
            "(CDN tokens, tracking IDs). The features are shown so the call is checkable.",
            evidence={"packets": [msg["packet"]], "dns_id": msg["id"], "features": features,
                      "score": score},
            rows=[[name, "%.2f" % score, str(features["length"]),
                   "%.2f" % features["entropy"], "%.2f" % features["vowel_ratio"],
                   "%.2f" % features["digit_ratio"], str(features["consonant_run"])]],
            columns=["domain", "score", "label len", "entropy", "vowel ratio",
                     "digit ratio", "consonant run"],
            score=score))
    return findings


def detect_dns_tunneling(analysis):
    findings = []
    groups = {}
    for msg in analysis.dns:
        if msg["is_response"]:
            continue
        for question in msg["questions"]:
            name = question["name"].rstrip(".").lower()
            labels = name.split(".")
            if len(labels) < 3:
                continue
            parent = _base_domain(name)
            groups.setdefault(parent, []).append((name, question["type"], labels[0], msg))
    for parent, items in groups.items():
        unique = {i[0] for i in items}
        if len(unique) < TUNNEL["unique_names"]:
            continue
        long_labels = sum(1 for i in items if len(i[2]) >= TUNNEL["long_label"])
        txt = sum(1 for i in items if i[1] in ("TXT", "NULL", "ANY"))
        avg_entropy = statistics.mean(_entropy(i[2]) for i in items)
        if long_labels < TUNNEL["long_labels"] and txt < TUNNEL["txt_queries"]:
            continue
        severity = "high" if (len(unique) >= TUNNEL["high_unique_names"]
                              and (txt >= TUNNEL["high_txt"]
                                   or long_labels >= TUNNEL["high_long_labels"])) else "medium"
        findings.append(Finding(
            "dns-tunnel-%s" % parent,
            "Possible DNS tunnelling under %s" % parent,
            severity,
            "%d unique names under %s, %d with labels of 25+ characters, %d TXT/NULL/ANY queries."
            % (len(unique), parent, long_labels, txt),
            "Many unique, long, high-entropy names under one parent domain is the shape of "
            "DNS tunnelling or a high-volume beacon that hides in DNS. It can also be a CDN or "
            "telemetry pattern, so the counts are shown rather than a verdict.",
            evidence={"packets": [i[3]["packet"] for i in items[:20]], "parent": parent,
                      "unique_names": len(unique)},
            rows=[[parent, str(len(unique)), str(long_labels), str(txt), "%.2f" % avg_entropy]],
            columns=["parent", "unique names", "long labels", "txt/null", "mean entropy"],
            score=1.0 if severity == "high" else 0.5))
    return findings


def detect_beacons(analysis):
    findings = []
    groups = {}
    for key, flow in analysis.flows.flows.items():
        src, sport, dst, dport, proto = key
        if not flow.starts:
            continue
        groups.setdefault((src, dst, dport, proto), []).extend(flow.starts)
    candidates = []
    for (src, dst, dport, proto), times in groups.items():
        times = sorted(times)
        if len(times) < BEACON["connections"]:
            continue
        deltas = [b - a for a, b in zip(times, times[1:]) if b - a > 0.001]
        if len(deltas) < BEACON["deltas"]:
            continue
        mean = statistics.mean(deltas)
        if mean < BEACON["mean_interval"]:
            continue
        stdev = statistics.pstdev(deltas)
        cv = stdev / mean if mean else 99
        if cv > BEACON["max_cv"]:
            continue
        candidates.append((cv, mean, stdev, len(times), src, dst, dport, proto, times))
    candidates.sort(key=lambda c: c[0])
    for cv, mean, stdev, n, src, dst, dport, proto, times in candidates[:20]:
        severity = ("high" if cv <= BEACON["high_cv"] and n >= BEACON["high_connections"]
                    else "medium")
        findings.append(Finding(
            "beacon-%s-%s-%s" % (src, dst, dport),
            "Beaconing: %s -> %s:%s every %.1fs" % (src, dst, dport, mean),
            severity,
            "%d connections with a mean interval of %.1fs and a coefficient of variation of %.2f."
            % (n, mean, cv),
            "Regular timing to one destination is what command-and-control check-ins look like. "
            "The interval, its spread and the connection times are listed so a human can judge "
            "whether this is a heartbeat or a scheduled job.",
            evidence={"src": src, "dst": dst, "dport": dport, "proto": proto,
                      "count": n, "mean_interval": round(mean, 3),
                      "stdev": round(stdev, 3), "cv": round(cv, 3),
                      "connection_times": [round(t, 3) for t in times[:40]]},
            rows=[[src, dst, str(dport), proto, str(n), "%.2f" % mean, "%.2f" % stdev, "%.3f" % cv]],
            columns=["source", "destination", "port", "proto", "connections",
                     "mean interval (s)", "stdev (s)", "CV"],
            score=1.2 if severity == "high" else 0.6))
    return findings


def detect_scans(analysis, window=None, port_threshold=None, host_threshold=None):
    window = SCAN["window"] if window is None else window
    port_threshold = SCAN["ports"] if port_threshold is None else port_threshold
    host_threshold = SCAN["hosts"] if host_threshold is None else host_threshold
    findings = []
    per_source = {}
    for key, flow in analysis.flows.flows.items():
        src, sport, dst, dport, proto = key
        if proto != "TCP":
            continue
        if not flow.syn or flow.payload_bytes > 0:
            continue
        per_source.setdefault(src, []).append((flow.first_ts, dst, dport, key))
    for src, events in per_source.items():
        events.sort()
        best = None
        for i in range(len(events)):
            window_end = events[i][0] + window
            ports, hosts, keys = set(), set(), []
            j = i
            while j < len(events) and events[j][0] <= window_end:
                ports.add(events[j][2])
                hosts.add(events[j][1])
                keys.append(events[j][3])
                j += 1
            if best is None or len(ports) > len(best[0]):
                best = (ports, hosts, keys)
        if not best:
            continue
        ports, hosts, keys = best
        if len(ports) < port_threshold and len(hosts) < host_threshold:
            continue
        kind = "port scan" if len(ports) >= len(hosts) else "host sweep"
        sample = []
        for key in keys[:30]:
            flow = analysis.flows.flows.get(key)
            if flow:
                sample.append([key[2], str(key[3]), "%.3f" % flow.first_ts])
        findings.append(Finding(
            "scan-%s" % src,
            "%s from %s" % (kind.capitalize(), src),
            "medium",
            "%d distinct ports across %d hosts in a %ds window, all SYN without payload."
            % (len(ports), len(hosts), int(window)),
            "Connection attempts that never carry data, spread across many ports or hosts, are "
            "the signature of reconnaissance. This can also be a scanner you run yourself or a "
            "load balancer health check, so the destination list is included.",
            evidence={"src": src, "distinct_ports": len(ports), "distinct_hosts": len(hosts),
                      "window_seconds": int(window), "ports": sorted(ports)[:60]},
            rows=sample,
            columns=["destination", "port", "first seen"],
            score=0.7))
    return findings


def detect_tls_gaps(analysis):
    findings = []
    bare = []
    for session in analysis.tls:
        if session.get("kind") == "quic":
            continue
        sni = session.get("sni")
        if not sni and session.get("dst") and _is_public_ip(session["dst"]):
            bare.append(session)
    if bare:
        rows = [[s.get("dst", ""), str(s.get("dport", "")), s.get("ja3") or "",
                 str(len(s.get("certs") or []))] for s in bare[:30]]
        findings.append(Finding(
            "tls-no-sni-ip",
            "TLS to a bare IP address with no SNI",
            "low",
            "%d TLS sessions went to an IP address without a server name." % len(bare),
            "Normal clients send SNI. A session with no SNI to a raw address is worth a look: "
            "it is how some implants and some legitimate appliances both behave.",
            evidence={"count": len(bare),
                      "packets": [p for s in bare[:10] for p in (s.get("packets") or [])][:40]},
            rows=rows,
            columns=["destination", "port", "ja3", "certs"]))
    return findings


def detect_http_cleartext(analysis):
    """Bulk or repeated plaintext submission, and plaintext to a bare IP."""
    findings = []
    posts = {}
    for h in analysis.http:
        if h["method"] not in ("POST", "PUT") or not h.get("body_length"):
            continue
        key = h.get("host") or h.get("dst") or "?"
        entry = posts.setdefault(key, {"count": 0, "bytes": 0, "targets": set(),
                                       "clients": set(), "packets": []})
        entry["count"] += 1
        entry["bytes"] += h["body_length"]
        entry["targets"].add(h.get("target") or "")
        entry["clients"].add(h.get("src") or "")
        entry["packets"].extend(h.get("packets") or [])
    for host, entry in sorted(posts.items(), key=lambda kv: -kv[1]["bytes"]):
        if entry["count"] < 3 and entry["bytes"] < 256:
            continue
        findings.append(Finding(
            "http-post-%s" % host,
            "Data submitted in cleartext to %s" % host,
            "medium",
            "%d request%s carrying %d bytes of body sent to %s, unencrypted."
            % (entry["count"], "" if entry["count"] == 1 else "s", entry["bytes"], host),
            "The request bodies are readable in the capture. Submissions like this are how "
            "credentials, host details and stolen files leave a network when TLS is not used. "
            "Whether this destination is expected is a judgement for the analyst; the counts "
            "and packets are here to make it.",
            evidence={"packets": entry["packets"][:25], "count": entry["count"],
                      "body_bytes": entry["bytes"], "clients": sorted(entry["clients"])[:10]},
            rows=[[sorted(entry["clients"])[0] if entry["clients"] else "", host,
                   str(entry["count"]), str(entry["bytes"]),
                   "; ".join(sorted(t for t in entry["targets"] if t)[:3])]],
            columns=["client", "host", "requests", "body bytes", "targets"],
            score=0.9))
    raw_ip = {}
    for h in analysis.http:
        host = h.get("host") or h.get("dst") or ""
        if _is_public_ip(host.split(":")[0]):
            raw_ip.setdefault(host, []).append(h)
    for host, items in raw_ip.items():
        findings.append(Finding(
            "http-raw-ip-%s" % host,
            "HTTP straight to a bare IP address: %s" % host,
            "low",
            "%d request%s went to %s with no hostname." % (
                len(items), "" if len(items) == 1 else "s", host),
            "Clients normally address servers by name. A bare address is not proof of anything, "
            "but it is how a lot of payload delivery and staging traffic looks, because there is "
            "no domain to take down.",
            evidence={"packets": [p for i in items[:10] for p in (i.get("packets") or [])][:30],
                      "requests": len(items)},
            rows=[[i.get("src", ""), i.get("method", ""), (i.get("target") or "")[:80],
                   str(i.get("body_length", 0))] for i in items[:15]],
            columns=["client", "method", "target", "body bytes"],
            score=0.2))
    return findings


def detect_dns_failures(analysis):
    """A burst of NXDOMAIN answers is what a DGA looks like from the resolver."""
    failures = {}
    for msg in analysis.dns:
        if not msg["is_response"] or msg["rcode"] != 3:
            continue
        for q in msg["questions"]:
            name = q["name"].lower().rstrip(".")
            if name:
                failures.setdefault(name, msg)
    if len(failures) < NXDOMAIN_BURST:
        return []
    rows = [[name, str(msg.get("packet", ""))] for name, msg in list(failures.items())[:30]]
    return [Finding(
        "dns-nxdomain-burst",
        "DNS failure burst: %d names did not resolve" % len(failures),
        "medium",
        "%d distinct queries returned NXDOMAIN in this capture." % len(failures),
        "Malware that generates domain names leaves a trail of failed lookups. Some of this is "
        "normal (typos, retired hosts), so the names are listed rather than a verdict.",
        evidence={"count": len(failures),
                  "packets": [m.get("packet") for m in list(failures.values())[:20]]},
        rows=rows,
        columns=["name", "packet"],
        score=0.4)]


def coverage_finding(analysis):
    led = analysis.ledger
    stats = analysis.stats
    total = stats.packet_bytes
    if not total:
        return None
    gap = led.gap_bytes()
    pct = 100.0 * gap / total
    reasons = []
    for reason in sorted(led.reasons, key=lambda r: -led.reasons[r])[:6]:
        if led.reasons[reason] > 0:
            reasons.append("%s %d B" % (reason, led.reasons[reason]))
    severity = "info"
    if pct >= 10:
        severity = "medium"
    elif pct >= 2:
        severity = "low"
    return Finding(
        "coverage",
        "Unread traffic: %.1f%% of captured bytes were not inspected" % pct,
        severity,
        "%d of %d packet bytes (%d B) fell into a blind spot; %d B were encrypted by design "
        "and named as such." % (gap, total, gap, led.counts.get("encrypted", 0)),
        "Every byte is accounted for. Bytes below are ones no parser read: the reasons are "
        "listed with counts so you can decide whether the blind spot matters."
        + (" Top reasons: " + ", ".join(reasons) + "." if reasons else ""),
        evidence={"gap_bytes": gap, "total_bytes": total, "percent": round(pct, 2),
                  "reconciliation_delta": stats.reconciliation_delta()},
        rows=[[r["reason"], r["group"], str(r["bytes"]), "%.2f%%" % r["percent"],
               str(r["occurrences"])] for r in led.to_dict(total)["reasons"][:15]],
        columns=["reason", "group", "bytes", "share", "occurrences"],
        kind="coverage",
        score=0.0)


def _cited(entries, limit=8):
    """The packet numbers a finding cites, each once, in the order they were seen.

    Two frames of one command can arrive in the same packet (a select and an
    operate read out of one segment), and a finding that lists "packets: 3, 3"
    reads like a mistake rather than evidence.
    """
    seen = []
    for entry in entries:
        packet = entry.get("packet")
        if packet is None or packet in seen:
            continue
        seen.append(packet)
        if len(seen) >= limit:
            break
    return seen


def detect_modbus_writes(analysis):
    """A write to a controller is a setpoint change, and the protocol carries no
    authentication to say who sent it. Reads are context; writes are the finding.
    """
    findings = []
    writes = [e for e in analysis.modbus if e["kind"] == "write"]
    exceptions = [e for e in analysis.modbus if e["exception"]]
    if writes:
        units = sorted({str(e["unit"]) for e in writes})
        pairs = sorted({"%s->%s" % (e["src"], e["dst"]) for e in writes})
        findings.append(Finding(
            "modbus-write-%s" % writes[0]["packet"],
            "Modbus write to a controller: %d operation%s, unit%s %s" % (
                len(writes), "" if len(writes) == 1 else "s", "" if len(units) == 1 else "s",
                ", ".join(units[:6])),
            "high",
            "%d write operation%s over Modbus/TCP from %s, with no authentication in the protocol." % (
                len(writes), "" if len(writes) == 1 else "s", ", ".join(pairs[:4])),
            "Modbus/TCP has no authentication and no encryption: anything that can reach port 502 "
            "can change a setpoint. The write itself is the event; whether it was authorised is a "
            "question for the operator, not for this capture.",
            evidence={"packets": _cited(writes),
                      "streams": sorted({e["stream"] for e in writes})[:6]},
            rows=[[e["src"], e["dst"], str(e["unit"]), str(e["function"]), e["name"],
                   str(e.get("address")), str(e.get("value")), str(e["packet"])]
                  for e in writes[:20]],
            columns=["client", "server", "unit", "function", "operation", "address", "value", "packet"]))
    if exceptions:
        findings.append(Finding(
            "modbus-exception-%s" % exceptions[0]["packet"],
            "Modbus exception responses: %d" % len(exceptions),
            "low",
            "The controller rejected %d request%s; an analyst reading a rejected write should know the "
            "write was refused rather than applied." % (len(exceptions), "" if len(exceptions) == 1 else "s"),
            "An exception response is the device saying no. It is kept because a burst of them is how a "
            "misconfigured or probing client looks on an OT network.",
            evidence={"packets": _cited(exceptions)},
            rows=[[e["src"], e["dst"], str(e["unit"]), str(e["function"]), str(e["packet"])]
                  for e in exceptions[:10]],
            columns=["client", "server", "unit", "function", "packet"]))
    return findings


def detect_opcua_session(analysis):
    """What an OPC UA capture can say without a key is which security policy the
    session got. SecurityPolicy None means the channel is plaintext and the
    application has no authenticated peer at the transport level.
    """
    findings = []
    none_policy = [e for e in analysis.opcua if e.get("security_policy_none")]
    if none_policy:
        endpoints = sorted({e["endpoint"] for e in none_policy if e.get("endpoint")})
        findings.append(Finding(
            "opcua-none-policy-%s" % none_policy[0]["packet"],
            "OPC UA secure channel opened with SecurityPolicy None",
            "high",
            "%d OpenSecureChannel request%s with SecurityPolicy None from %s."
            % (len(none_policy), "" if len(none_policy) == 1 else "s",
               ", ".join(sorted({"%s->%s" % (e["src"], e["dst"]) for e in none_policy})[:4])),
            "SecurityPolicy None is the OPC UA setting with no signing and no encryption: anything "
            "that can reach port 4840 can read the session and change what it says. The capture "
            "cannot tell whether the server meant it, which is exactly why it is worth reporting.",
            evidence={"packets": _cited(none_policy)},
            rows=[[e["src"], e["dst"], e.get("security_policy") or "",
                   str(e.get("secure_channel_id")), str(e["packet"])] for e in none_policy[:20]],
            columns=["client", "server", "security policy", "secure channel", "packet"]))
    errors = [e for e in analysis.opcua if e.get("type") == "ERR"]
    if errors:
        findings.append(Finding(
            "opcua-error-%s" % errors[0]["packet"],
            "OPC UA error messages: %d" % len(errors),
            "low",
            "The server answered with an ERR message, which is how a rejected handshake looks.",
            "Listed because a rejected handshake is what a scanner or a wrong endpoint produces, "
            "and it is the context a later successful session is read in.",
            evidence={"packets": _cited(errors)},
            rows=[[e["src"], e["dst"], str(e["packet"])] for e in errors[:10]],
            columns=["client", "server", "packet"]))
    return findings



def detect_smb_sessions(analysis):
    """What an SMB session says about the machine it ran on.

    SMB1, NTLMv1 and a failed or anonymous session setup are the three shapes a
    lateral-movement or ransomware capture is full of, and all three are visible
    without a key. The shares and files are reported with the user that opened
    them, because "who touched what" is the question an SMB capture exists to
    answer.
    """
    findings = []
    messages = getattr(analysis, "smb", [])
    if not messages:
        return findings

    smb1 = [m for m in messages if m["protocol"] == "SMB1"]
    if smb1:
        findings.append(Finding(
            "smb1-in-use-%s" % smb1[0]["packet"],
            "SMB1 in use: %d message%s" % (len(smb1), "" if len(smb1) == 1 else "s"),
            "high",
            "The session negotiated SMB1, the dialect every piece of SMB ransomware from "
            "WannaCry onward has used, from %s." % ", ".join(
                sorted({"%s->%s" % (m["src"], m["dst"]) for m in smb1})[:3]),
            "SMB1 has no pre-authentication integrity, no encryption and a decades-long list of "
            "remote-code-execution bugs; Microsoft ships it off by default. A host still "
            "speaking it is a host whose SMB hardening never happened.",
            evidence={"packets": _cited(smb1)},
            rows=[[m["src"], m["dst"], m["command_name"], str(m["packet"])] for m in smb1[:20]],
            columns=["client", "server", "command", "packet"]))

    v1 = [m for m in messages if m.get("ntlm_v1")]
    if v1:
        findings.append(Finding(
            "smb-ntlmv1-%s" % v1[0]["packet"],
            "NTLMv1 authentication over SMB",
            "high",
            "%d session setup%s carried a 24-byte NT response, which is NTLMv1."
            % (len(v1), "" if len(v1) == 1 else "s"),
            "An NTLMv1 response is crackable with rainbow tables in minutes, and relaying it "
            "needs no cracking at all. The capture proves the response was accepted, because "
            "the session continued afterwards.",
            evidence={"packets": _cited(v1)},
            rows=[[m["src"], m["dst"], m.get("ntlm_user") or "", m.get("ntlm_domain") or "",
                   str(m["packet"])] for m in v1[:20]],
            columns=["client", "server", "user", "domain", "packet"]))

    # 0xc0000016 is MORE_PROCESSING_REQUIRED, which is how a normal handshake continues.
    failed = [m for m in messages if m["command_name"] == "session setup" and m["response"]
              and m["status"] not in (0, 0xC0000016)]
    anonymous = [m for m in messages if m.get("ntlm_type") == "authenticate"
                 and not m.get("ntlm_user")]
    if failed or anonymous:
        evidence_rows = failed + anonymous
        findings.append(Finding(
            "smb-auth-failed-%s" % evidence_rows[0]["packet"],
            "SMB authentication refused or anonymous: %d attempt%s"
            % (len(evidence_rows), "" if len(evidence_rows) == 1 else "s"),
            "medium",
            "%d session setup%s were refused (status 0x%08x) and %d carried no user name."
            % (len(failed), "" if len(failed) == 1 else "s",
               failed[0]["status"] if failed else 0, len(anonymous)),
            "A refused session setup is what a password spray or a wrong credential looks like, "
            "and an anonymous one is what a null session looks like. Both are worth a look when "
            "they repeat.",
            evidence={"packets": _cited(evidence_rows)},
            rows=[[m["src"], m["dst"], m["command_name"], "0x%08x" % m["status"],
                   str(m["packet"])] for m in evidence_rows[:20]],
            columns=["client", "server", "command", "status", "packet"]))

    users = [m for m in messages if m.get("ntlm_user")]
    if users:
        rows = []
        seen = set()
        for m in users:
            who = "%s\\%s" % (m.get("ntlm_domain") or ".", m["ntlm_user"])
            if who in seen:
                continue
            seen.add(who)
            rows.append([who, m.get("ntlm_workstation") or "", m["src"], m["dst"],
                         str(m["packet"])])
        findings.append(Finding(
            "smb-users-%s" % users[0]["packet"],
            "SMB sessions authenticated as %d account%s"
            % (len(rows), "" if len(rows) == 1 else "s"),
            "info",
            "The capture names who authenticated: %s." % ", ".join(
                r[0] for r in rows[:4]),
            "An SMB capture answers who touched the file server. The password is not in the "
            "capture and this does not claim to have it: what is here is the account, the "
            "workstation it came from and the packets that prove it.",
            evidence={"packets": _cited(users)},
            rows=rows[:20],
            columns=["account", "workstation", "client", "server", "packet"]))

    shares = {}
    for m in messages:
        if m.get("share"):
            shares.setdefault(m["share"], []).append(m)
    if shares:
        rows = []
        for share in sorted(shares):
            touches = shares[share]
            files = sorted({t["path"] for t in touches if t.get("path")})[:5]
            rows.append([share, str(len(touches)), ", ".join(files) or "-",
                         str(touches[0]["packet"])])
        findings.append(Finding(
            "smb-shares-%s" % messages[0]["packet"],
            "SMB shares accessed: %d" % len(shares),
            "low",
            "Tree connects name the shares: %s." % ", ".join(sorted(shares)[:4]),
            "A share name is the first half of lateral movement: ADMIN$, C$ and IPC$ are the "
            "ones an operator reaches for, and a file name next to them is the payload.",
            evidence={"packets": _cited([m for m in messages if m.get("share")])},
            rows=rows[:20],
            columns=["share", "messages", "files seen", "packet"]))
    return findings



def detect_rdp_sessions(analysis):
    """What an RDP connection says before it is encrypted.

    The X.224 exchange carries the account the client offers in its cookie and the
    security it asks for. A connection that falls back to standard RDP security has
    no TLS in front of it, and the account in the cookie is what a brute-force run
    leaves behind whether or not it succeeded.
    """
    findings = []
    events = getattr(analysis, "rdp", [])
    if not events:
        return findings
    requests = [e for e in events if e["x224"] == "connection request"]
    standard = [e for e in events if "standard RDP security" in (e["protocols"] or [])]
    if standard:
        findings.append(Finding(
            "rdp-standard-security-%s" % standard[0]["packet"],
            "RDP without TLS: standard RDP security negotiated",
            "high",
            "%d X.224 message%s selected or offered standard RDP security instead of TLS or "
            "CredSSP, from %s." % (len(standard), "" if len(standard) == 1 else "s",
                                   ", ".join(sorted({e["src"] for e in standard})[:4])),
            "Standard RDP security is RC4 with a server key that anyone on the path can take "
            "part in; it is the setting behind most RDP man-in-the-middle tooling. A session "
            "that negotiates it is readable and alterable in transit.",
            evidence={"packets": _cited(standard)},
            rows=[[e["src"], e["dst"], e["x224"], ", ".join(e["protocols"] or []),
                   str(e["packet"])] for e in standard[:20]],
            columns=["client", "server", "message", "protocols", "packet"]))
    if requests:
        accounts = sorted({e["account"] for e in requests if e.get("account")})
        clients = sorted({e["src"] for e in requests})
        findings.append(Finding(
            "rdp-attempts-%s" % requests[0]["packet"],
            "RDP connection attempts: %d from %d client%s"
            % (len(requests), len(clients), "" if len(clients) == 1 else "s"),
            "medium" if len(requests) > 2 else "low",
            "The X.224 cookies name %s." % (", ".join(accounts[:6]) or "no account"),
            "The mstshash cookie is offered before authentication, so it names the account a "
            "client tried and proves nothing about whether it worked. Repeated attempts with "
            "different names is what a password spray looks like on the wire.",
            evidence={"packets": _cited(requests)},
            rows=[[e["src"], e["dst"], e.get("account") or "-", e["negotiation"] or "-",
                   ", ".join(e["protocols"] or []) or "-", str(e["packet"])]
                  for e in requests[:20]],
            columns=["client", "server", "account offered", "negotiation", "protocols", "packet"]))
    failures = [e for e in events if e.get("negotiation") == "connection failure"]
    if failures:
        findings.append(Finding(
            "rdp-negotiation-failure-%s" % failures[0]["packet"],
            "RDP negotiation refused: %d" % len(failures),
            "low",
            "The server answered a connection request with a failure, which is what a "
            "downgrade attempt or a client offering only a protocol the server refuses looks like.",
            "A refusal followed by a second connection request with weaker protocols is a "
            "downgrade in progress; the packets are here so the order can be read.",
            evidence={"packets": _cited(failures)},
            rows=[[e["src"], e["dst"], ", ".join(e["protocols"] or []), str(e["packet"])]
                  for e in failures[:20]],
            columns=["client", "server", "protocols offered", "packet"]))
    return findings



def detect_kerberos_activity(analysis):
    """What a Kerberos capture says about who asked, and how it went.

    The KDC answers in the clear, so the error code is visible: pre-authentication
    failure is a wrong password, an unknown principal is an enumeration attempt, and
    RC4 in the encryption-type list is the legacy cipher Kerberoasting still leans on.
    """
    findings = []
    events = getattr(analysis, "kerberos", [])
    if not events:
        return findings
    errors = [e for e in events if e["kind_name"] == "KRB-ERROR"]
    preauth = [e for e in errors if e.get("error_code") in (23, 24)]
    if preauth:
        findings.append(Finding(
            "krb-preauth-failed-%s" % preauth[0]["packet"],
            "Kerberos pre-authentication failed: %d" % len(preauth),
            "high" if len(preauth) > 3 else "medium",
            "%d KDC error%s with code 23 or 24 (pre-authentication failed) from %s."
            % (len(preauth), "" if len(preauth) == 1 else "s",
               ", ".join(sorted({e["src"] for e in preauth})[:4])),
            "Pre-authentication failure means the client's timestamp was not encrypted with the "
            "account's key, which in practice is a wrong password. One is a typo; a run of them "
            "from one client across several accounts is a password spray.",
            evidence={"packets": _cited(preauth)},
            rows=[[e["src"], e["dst"], e.get("error_name") or "", (e.get("client") or {}).get("name") or "",
                   str(e["packet"])] for e in preauth[:20]],
            columns=["client", "kdc", "error", "principal", "packet"]))
    unknown = [e for e in errors if e.get("error_code") == 6]
    if unknown:
        findings.append(Finding(
            "krb-principal-unknown-%s" % unknown[0]["packet"],
            "Kerberos principal unknown: %d" % len(unknown),
            "medium",
            "The KDC answered %d request%s with client-principal-unknown, which names the account "
            "the client tried." % (len(unknown), "" if len(unknown) == 1 else "s"),
            "An unknown-principal error confirms which accounts exist: it is how user enumeration "
            "over Kerberos looks, and it costs the attacker one packet per guess.",
            evidence={"packets": _cited(unknown)},
            rows=[[e["src"], e["dst"], (e.get("client") or {}).get("name") or "",
                   str(e["packet"])] for e in unknown[:20]],
            columns=["client", "kdc", "principal", "packet"]))
    rc4 = [e for e in events if 23 in (e.get("etypes") or [])]
    if rc4:
        findings.append(Finding(
            "krb-rc4-%s" % rc4[0]["packet"],
            "RC4-HMAC offered in %d Kerberos request%s"
            % (len(rc4), "" if len(rc4) == 1 else "s"),
            "medium",
            "rc4-hmac is in the encryption types of %d request%s, alongside or instead of AES."
            % (len(rc4), "" if len(rc4) == 1 else "s"),
            "RC4 tickets are what Kerberoasting cracks offline, and RC4 is what a domain that "
            "never raised its functional level still issues. A client asking for it is either old "
            "or choosing it deliberately.",
            evidence={"packets": _cited(rc4)},
            rows=[[e["src"], e["dst"], e["kind_name"], ", ".join(e.get("etype_names") or []),
                   str(e["packet"])] for e in rc4[:20]],
            columns=["client", "kdc", "message", "encryption types", "packet"]))
    requests = [e for e in events if e["kind_name"] in ("AS-REQ", "TGS-REQ")]
    if requests:
        principals = sorted({(e.get("client") or {}).get("name") for e in requests
                             if (e.get("client") or {}).get("name")})
        services = sorted({(e.get("server") or {}).get("name") for e in requests
                           if (e.get("server") or {}).get("name")})
        realms = sorted({e.get("realm") for e in requests if e.get("realm")})
        findings.append(Finding(
            "krb-requests-%s" % requests[0]["packet"],
            "Kerberos requests: %d to %s" % (len(requests), ", ".join(realms) or "no realm"),
            "info",
            "Principals: %s. Services: %s." % (", ".join(principals[:5]) or "none",
                                               ", ".join(services[:5]) or "none"),
            "The realm and the service a ticket was asked for say which part of the estate the "
            "capture is looking at; the principal says who was asking.",
            evidence={"packets": _cited(requests)},
            rows=[[e["src"], e["dst"], e["kind_name"], (e.get("client") or {}).get("name") or "",
                   (e.get("server") or {}).get("name") or "", ", ".join(e.get("etype_names") or []),
                   str(e["packet"])] for e in requests[:20]],
            columns=["client", "kdc", "message", "principal", "service", "encryption types",
                     "packet"]))
    return findings


def detect_bacnet_control(analysis):
    """BACnet commands plant: a WriteProperty moves a setpoint, and
    DeviceCommunicationControl or ReinitializeDevice takes a controller off the
    network or restarts it. The base standard has no authentication.
    """
    findings = []
    writes = [e for e in analysis.bacnet if e.get("write")]
    if writes:
        objects = sorted({"%s %d" % (e["object"]["type_name"], e["object"]["instance"])
                          for e in writes if e.get("object")})
        services = sorted({e["service_name"] for e in writes})
        findings.append(Finding(
            "bacnet-write-%s" % writes[0]["packet"],
            "BACnet write to a device: %d request%s, %s" % (
                len(writes), "" if len(writes) == 1 else "s", ", ".join(services[:2])),
            "high",
            "%d write service%s sent over BACnet/IP to %s, with no authentication in the base "
            "standard." % (len(writes), "" if len(writes) == 1 else "s",
                           ", ".join(objects[:4]) or "an unnamed object"),
            "A WriteProperty on an analog or binary output is a setpoint or a relay moved. The "
            "capture names the object it wrote; whether anyone meant it is a question for the "
            "building operator.",
            evidence={"packets": _cited(writes)},
            rows=[[e["src"], e["dst"], e["service_name"],
                   (e.get("object") or {}).get("type_name", ""),
                   str((e.get("object") or {}).get("instance", "")),
                   str(e["packet"])] for e in writes[:20]],
            columns=["host", "device", "service", "object type", "instance", "packet"]))
    control = [e for e in analysis.bacnet if e.get("control_service")]
    if control:
        services = sorted({e["service_name"] for e in control})
        findings.append(Finding(
            "bacnet-control-%s" % control[0]["packet"],
            "BACnet device control: %d request%s, %s" % (
                len(control), "" if len(control) == 1 else "s", ", ".join(services)),
            "high",
            "A device communication control or reinitialise request was sent over BACnet/IP.",
            "These are the two commands that take a controller off the network or restart it: "
            "they are how a station is blinded before something else happens to it.",
            evidence={"packets": _cited(control)},
            rows=[[e["src"], e["dst"], e["service_name"], str(e["packet"])] for e in control[:10]],
            columns=["host", "device", "service", "packet"]))
    clock = [e for e in analysis.bacnet
             if e.get("service_name") in ("time synchronisation", "UTC time synchronisation")
             and e.get("pdu_type") == "unconfirmed-request"]
    if clock:
        findings.append(Finding(
            "bacnet-clock-%s" % clock[0]["packet"],
            "BACnet time synchronisation: %d broadcast%s" % (
                len(clock), "" if len(clock) == 1 else "s"),
            "low",
            "A time synchronisation broadcast sets the clock every device on the network stamps "
            "its events with.",
            "Listed because moving the clock moves the timeline a building investigation is built "
            "on, and because it is rare in a capture that is otherwise steady.",
            evidence={"packets": _cited(clock)},
            rows=[[e["src"], e["dst"], e["service_name"], str(e["packet"])] for e in clock[:10]],
            columns=["host", "device", "service", "packet"]))
    return findings


def detect_dnp3_control(analysis):
    """DNP3 carries control operations to outstations: a select-then-operate on a
    control relay output block is a breaker being moved. It has no authentication
    unless secure authentication is deployed, and the capture cannot say whether
    an operator meant it.
    """
    findings = []
    operations = [e for e in analysis.dnp3 if e.get("control_operation")]
    if operations:
        # Wire order, not alphabetical: SELECT then OPERATE is the safe handshake,
        # and OPERATE first would be a different and more alarming story.
        functions = []
        for e in operations:
            if e["app_function_name"] not in functions:
                functions.append(e["app_function_name"])
        groups = sorted({name for e in operations for name in (e.get("object_names") or [])})
        stations = sorted({str(e["destination"]) for e in operations})
        findings.append(Finding(
            "dnp3-control-%s" % operations[0]["packet"],
            "DNP3 control operation: %s on %s, outstation%s %s" % (
                " then ".join(functions).upper() if len(functions) > 1 else functions[0].upper(),
                ", ".join(groups[:2]) or "an unnamed object",
                "" if len(stations) == 1 else "s", ", ".join(stations[:4])),
            "high",
            "%d control operation frame%s over DNP3 from %s, with no authentication in the "
            "protocol." % (len(operations), "" if len(operations) == 1 else "s",
                           ", ".join(sorted({"%s->%s" % (e["src"], e["dst"]) for e in operations})[:4])),
            "Select-before-operate exists to make an accidental operation less likely, not to "
            "prove who sent it. The frames name the outstation and the object group; whether the "
            "operation was authorised is a question for the operator.",
            evidence={"packets": _cited(operations),
                      "streams": sorted({e["stream"] for e in operations})[:6]},
            rows=[[e["src"], e["dst"], str(e["source"]), str(e["destination"]),
                   e["app_function_name"], ", ".join(e.get("object_names") or []),
                   str(e["packet"])] for e in operations[:20]],
            columns=["master", "outstation address", "source", "destination", "function",
                     "objects", "packet"]))
    writes = [e for e in analysis.dnp3
              if e.get("app_function") == 2 and e.get("link_direction") == "master"]
    if writes:
        groups = sorted({name for e in writes for name in (e.get("object_names") or [])})
        findings.append(Finding(
            "dnp3-write-%s" % writes[0]["packet"],
            "DNP3 write to an outstation: %d request%s, %s" % (
                len(writes), "" if len(writes) == 1 else "s", ", ".join(groups[:3]) or "unnamed"),
            "medium",
            "A write changes state at the outstation without the select/operate handshake.",
            "A write to the time and date object moves the clock an outstation stamps its events "
            "with; a write to an output group moves a point directly. Both are listed because the "
            "capture cannot tell an operator from anyone else who reached port 20000.",
            evidence={"packets": _cited(writes)},
            rows=[[e["src"], e["dst"], str(e["destination"]), e["app_function_name"],
                   ", ".join(e.get("object_names") or []), str(e["packet"])] for e in writes[:10]],
            columns=["master", "outstation address", "destination", "function", "objects", "packet"]))
    restarts = [e for e in analysis.dnp3 if e.get("app_function") in (13, 14, 15, 16, 18)]
    if restarts:
        findings.append(Finding(
            "dnp3-restart-%s" % restarts[0]["packet"],
            "DNP3 restart or stop command: %s" % ", ".join(
                sorted({e["app_function_name"] for e in restarts})),
            "high",
            "A restart or stop-application command takes an outstation out of service.",
            "Listed because it is the command an attacker uses to blind a station before acting "
            "elsewhere, and because it is rare in a capture that is otherwise steady.",
            evidence={"packets": _cited(restarts)},
            rows=[[e["src"], e["dst"], str(e["destination"]), e["app_function_name"],
                   str(e["packet"])] for e in restarts[:10]],
            columns=["master", "outstation address", "destination", "function", "packet"]))
    crc = [e for e in analysis.dnp3 if e.get("crc_errors")]
    if crc:
        findings.append(Finding(
            "dnp3-crc-%s" % crc[0]["packet"],
            "DNP3 frames that failed their CRC: %d" % len(crc),
            "low",
            "A link frame whose CRC does not check out is corrupt, truncated, or not DNP3 at all.",
            "The frame is left unread rather than parsed, so the bytes are counted against the "
            "blind spot instead of being reported as inspected.",
            evidence={"packets": _cited(crc)},
            rows=[[e["src"], e["dst"], str(e["packet"])] for e in crc[:10]],
            columns=["master", "outstation", "packet"]))
    return findings


def detect_iec104_commands(analysis):
    """IEC 104 carries the commands that operate plant. A control command with
    cause activation is somebody operating a breaker, a tap changer or a
    setpoint, and the protocol has no authentication to say who. An
    interrogation is the reconnaissance that usually comes first.
    """
    findings = []
    commands = [e for e in analysis.iec104
                if e.get("command") and e.get("cause") == 6 and not e.get("negative")]
    if commands:
        types = sorted({e["type_name"] for e in commands})
        pairs = sorted({"%s->%s" % (e["src"], e["dst"]) for e in commands})
        findings.append(Finding(
            "iec104-command-%s" % commands[0]["packet"],
            "IEC 104 control command: %d activation%s, %s" % (
                len(commands), "" if len(commands) == 1 else "s", ", ".join(types[:3])),
            "high",
            "%d control command%s sent over IEC 60870-5-104 from %s, with no authentication in "
            "the protocol." % (len(commands), "" if len(commands) == 1 else "s",
                               ", ".join(pairs[:4])),
            "A single, double or setpoint command is how a control centre operates a switch or "
            "changes a value the process reads. The capture shows the command, its common address "
            "and its object address; whether the operator meant it is a question for the operator.",
            evidence={"packets": _cited(commands),
                      "streams": sorted({e["stream"] for e in commands})[:6]},
            rows=[[e["src"], e["dst"], str(e.get("common_address")), str(e.get("ioa")),
                   e["type_name"], str(e.get("value")), str(e["packet"])] for e in commands[:20]],
            columns=["client", "server", "common address", "object address", "command", "value",
                     "packet"]))
    interrogations = [e for e in analysis.iec104
                      if e.get("type_id") == 100 and e.get("cause") == 6]
    if interrogations:
        stations = sorted({str(e.get("common_address")) for e in interrogations})
        findings.append(Finding(
            "iec104-interrogation-%s" % interrogations[0]["packet"],
            "IEC 104 general interrogation: %d request%s, station%s %s" % (
                len(interrogations), "" if len(interrogations) == 1 else "s",
                "" if len(stations) == 1 else "s", ", ".join(stations[:6])),
            "medium",
            "A general interrogation asks a station for every measurement it holds. It is how a "
            "control centre starts up, and also how a client maps a substation before acting.",
            "Context rather than a verdict: an interrogation on its own is routine, and it is "
            "listed because it is the step that precedes the commands above when the two appear "
            "in the same capture.",
            evidence={"packets": _cited(interrogations)},
            rows=[[e["src"], e["dst"], str(e.get("common_address")), str(e["packet"])]
                  for e in interrogations[:10]],
            columns=["client", "server", "common address", "packet"]))
    clocks = [e for e in analysis.iec104
              if e.get("type_id") == 103 and e.get("cause") == 6]
    if clocks:
        findings.append(Finding(
            "iec104-clock-%s" % clocks[0]["packet"],
            "IEC 104 clock synchronisation: %d request%s" % (
                len(clocks), "" if len(clocks) == 1 else "s"),
            "low",
            "A clock synchronisation command sets the time a station stamps its events with. "
            "Moving it moves the timeline an investigation is built on.",
            "Listed because it is rare in a steady-state capture and it is one of the commands "
            "that changes how the rest of the evidence reads.",
            evidence={"packets": _cited(clocks)},
            rows=[[e["src"], e["dst"], str(e.get("common_address")), str(e["packet"])]
                  for e in clocks[:10]],
            columns=["client", "server", "common address", "packet"]))
    return findings


def detect_s7_control(analysis):
    """S7 carries its control traffic in clear text and, in the older families,
    with no authentication at all. A block download rewrites the logic a PLC
    runs; a PLC control stops or starts it; a Write Var moves a setpoint. Reads
    and block listings are the context those events happened in.
    """
    findings = []
    downloads = [e for e in analysis.s7
                 if e["service"] in ("request download", "download block", "download ended")]
    if downloads:
        block = next((e.get("param_text") for e in downloads if e.get("param_text")), None)
        pairs = sorted({"%s->%s" % (e["src"], e["dst"]) for e in downloads})
        findings.append(Finding(
            "s7-download-%s" % downloads[0]["packet"],
            "Program block downloaded to a PLC: %d PDU%s%s" % (
                len(downloads), "" if len(downloads) == 1 else "s",
                ", block %s" % block if block else ""),
            "high",
            "%d download PDU%s over S7comm from %s. The parameter block names the object being "
            "written to the controller." % (len(downloads), "" if len(downloads) == 1 else "s",
                                            ", ".join(pairs[:4])),
            "Downloading a block replaces logic the PLC executes. S7 has no transport security: "
            "whether the download was authorised is a question for the operator, not for this capture.",
            evidence={"packets": _cited(downloads),
                      "streams": sorted({e["stream"] for e in downloads})[:6]},
            rows=[[e["src"], e["dst"], e["direction"], str(e["service"]),
                   e.get("param_text") or "", str(e.get("packet", ""))] for e in downloads[:20]],
            columns=["client", "server", "direction", "service", "parameter text", "packet"]))

    controls = [e for e in analysis.s7 if e.get("pi_service")]
    if controls:
        services = sorted({e["pi_service"] for e in controls})
        findings.append(Finding(
            "s7-control-%s" % controls[0]["packet"],
            "PLC control command: %s" % ", ".join(services[:4]),
            "high",
            "%d PLC control PDU%s carrying %s." % (
                len(controls), "" if len(controls) == 1 else "s",
                ", ".join("%s (%s)" % (s, next((e.get("pi_meaning") for e in controls
                                                if e["pi_service"] == s and e.get("pi_meaning")),
                                               "no gloss"))
                          for s in services[:4])),
            "P_PROGRAM starts or stops the CPU and _INSE or _DELE changes the module list. A "
            "controller that stops is a process that stops, so the command is worth reading next "
            "to whoever was allowed to send it.",
            evidence={"packets": _cited(controls)},
            rows=[[e["src"], e["dst"], e["direction"], e["pi_service"],
                   e.get("pi_meaning") or "", e.get("param_text") or "", str(e.get("packet", ""))]
                  for e in controls[:20]],
            columns=["client", "server", "direction", "PI service", "meaning", "parameter text",
                     "packet"]))

    writes = []
    for e in analysis.s7:
        if e["service"] != "write var":
            continue
        for item in (e.get("items") or []):
            writes.append((e, item))
    if writes:
        targets = sorted({"%s%s" % (item["area"], item["db"] if item["area"] in ("DB", "DI") else "")
                          for _, item in writes})
        pdus = len({e["packet"] for e, _ in writes})
        findings.append(Finding(
            "s7-write-%s" % writes[0][0]["packet"],
            "S7 write to %s: %d item%s" % (", ".join(targets[:4]), len(writes),
                                           "" if len(writes) == 1 else "s"),
            "medium",
            "%d Write Var item%s across %d PDU%s, with the area and address of each." % (
                len(writes), "" if len(writes) == 1 else "s", pdus, "" if pdus == 1 else "s"),
            "A write to a data block or to a marker changes a value the process reads. The write "
            "itself is the event; the capture cannot say whether it was the operator or not.",
            evidence={"packets": [e["packet"] for e, _ in writes[:8]]},
            rows=[[e["src"], e["dst"], item["area"], str(item["db"]), str(item["address"]),
                   str(item["length"]), str(e.get("packet", ""))] for e, item in writes[:20]],
            columns=["client", "server", "area", "DB", "address", "length", "packet"]))

    passwords = [e for e in analysis.s7
                 if e.get("userdata") and e["userdata"].get("group") == 0x05]
    if passwords:
        findings.append(Finding(
            "s7-password-%s" % passwords[0]["packet"],
            "S7 password exchange with a PLC: %d PDU%s" % (
                len(passwords), "" if len(passwords) == 1 else "s"),
            "medium",
            "The client ran the S7 security function against %s." % passwords[0]["dst"],
            "The legacy S7 password exchange is obfuscation, not encryption, and it travels on "
            "the same unprotected connection as everything else. The exchange is kept as an event "
            "and the credential itself is not decoded here.",
            evidence={"packets": _cited(passwords)},
            rows=[[e["src"], e["dst"], e["direction"], str(e.get("packet", ""))]
                  for e in passwords[:10]],
            columns=["client", "server", "direction", "packet"]))

    clock = [e for e in analysis.s7 if e.get("userdata")
             and e["userdata"].get("subfunction_name") == "set PLC time"]
    if clock:
        findings.append(Finding(
            "s7-clock-%s" % clock[0]["packet"],
            "PLC clock set over S7: %d PDU%s" % (len(clock), "" if len(clock) == 1 else "s"),
            "low",
            "The client wrote the controller's clock from %s." % clock[0]["src"],
            "Moving a PLC's clock is how a log that is compared across devices stops lining up. "
            "On its own it is housekeeping; next to a download it is worth reading in order.",
            evidence={"packets": _cited(clock)},
            rows=[[e["src"], e["dst"], e["direction"], str(e.get("packet", ""))] for e in clock[:10]],
            columns=["client", "server", "direction", "packet"]))
    return findings


def build_findings(analysis):
    findings = []
    findings.extend(detect_credentials(analysis))
    findings.extend(detect_snmp(analysis))
    findings.extend(detect_modbus_writes(analysis))
    findings.extend(detect_s7_control(analysis))
    findings.extend(detect_iec104_commands(analysis))
    findings.extend(detect_dnp3_control(analysis))
    findings.extend(detect_bacnet_control(analysis))
    findings.extend(detect_opcua_session(analysis))
    findings.extend(detect_smb_sessions(analysis))
    findings.extend(detect_rdp_sessions(analysis))
    findings.extend(detect_kerberos_activity(analysis))
    findings.extend(detect_files(analysis))
    findings.extend(detect_dga(analysis))
    findings.extend(detect_dns_tunneling(analysis))
    findings.extend(detect_beacons(analysis))
    findings.extend(detect_scans(analysis))
    findings.extend(detect_tls_gaps(analysis))
    findings.extend(detect_http_cleartext(analysis))
    findings.extend(detect_dns_failures(analysis))
    coverage = coverage_finding(analysis)
    if coverage:
        findings.append(coverage)
    findings.sort(key=lambda f: (-f.score, f.title))
    for i, f in enumerate(findings, 1):
        f.id = "F%02d" % i
    attach_indicators(analysis, findings)
    return findings


IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def indicator_map(analysis):
    """ip -> the names the capture itself associates with it, from DNS answers, TLS and HTTP.

    Nothing here is inferred: a name is attached to an address only because a DNS answer said so,
    or because a ClientHello or a request in this capture carried that name to that address. The
    point is to let a finding say what else the traffic it describes carried, so a reader does not
    have to cross-reference the indicator list by hand.
    """
    found = {}
    for record in analysis.dns or []:
        for answer in record.get("answers") or []:
            name, value = answer.get("name"), answer.get("value")
            if name and value and answer.get("type") in ("A", "AAAA", "CNAME"):
                found.setdefault(str(value), set()).add(str(name).rstrip("."))
    for hello in analysis.tls or []:
        sni = hello.get("sni")
        if sni and hello.get("dst"):
            found.setdefault(hello["dst"], set()).add(sni)
    for request in analysis.http or []:
        host = request.get("host")
        if host and request.get("dst"):
            found.setdefault(request["dst"], set()).add(host)
    return found


def attach_indicators(analysis, findings):
    """Give each finding the indicators observed in the traffic it names.

    The evidence dict is where a finding says which addresses it is about, so the addresses are
    read from there and the names come from the capture. A finding with no address in its evidence
    gets nothing rather than a guess, and the list is capped so a scan finding cannot paste the
    whole capture into one line.
    """
    mapping = indicator_map(analysis)
    for finding in findings:
        blob = " ".join([json.dumps(finding.evidence, default=str), finding.title,
                         finding.summary or ""])
        names, addresses = [], []
        for address in dict.fromkeys(IPV4.findall(blob)):
            for name in sorted(mapping.get(address, ())):
                if name not in names:
                    names.append(name)
            if mapping.get(address):
                addresses.append(address)
        # A finding that names its own indicator should lead with it: the addresses in its text
        # come first, then the names the capture associates with them, capped so a scan finding
        # cannot paste a whole address book into one line.
        in_text = [a for a in addresses if a in blob]
        ordered = in_text + [n for n in names if n not in in_text]
        finding.indicators = ordered[:4]
