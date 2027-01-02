#!/usr/bin/env python3
"""Measure sakshi on a real corpus and write the numbers used in the README.

1. Coverage: for every capture, do the byte classes add up to the packet
   bytes, and how much traffic fell into a blind spot.
2. Indicator surfacing: the published answer for each malware capture is a
   list of domains and IPs. We check, independently of the parser, whether
   each indicator is present in the capture file at all (string or packed-IP
   search over the raw bytes), then whether the report surfaced it.
3. URL surfacing: the notes also publish full URLs, which the domain count
   does not cover, because a URL is a host plus a path and an HTTPS path is
   inside TLS. Measured on its own (--urls-out) with the rule stated in
   docs/MEASUREMENTS.md: a URL is observable when its host appears in the
   capture bytes, and surfaced when the report names that host.
4. Baseline: a plain scapy flow extractor over the same files.

Every capture is real and from a published source; nothing here is a mock.
"""

import argparse
import json
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from sakshi.analyzer import Analysis          # noqa: E402
from sakshi.detect import build_findings      # noqa: E402
import baseline_scapy                          # noqa: E402
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
import atomic_io  # noqa: E402

# Corpora measured into their own results file, so the default run covers only the
# main corpus. bench/results.json is the file the page and MEASUREMENTS.md read, and
# it must keep describing the same eight captures it always has: adding a capture to
# the manifest for a corpus that has its own file must not silently change it.
SEPARATE_CORPORA = {"industrial", "smb", "rdp", "kerberos"}

CAPTURES = [
    ("2026-08-10-traffic.pcap", "2026-08-10-notes", "malware"),
    ("2026-09-08-XWorm-post-infection-traffic.pcap", None, "malware"),
    ("2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap",
     "2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows-notes", "malware"),
    ("2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap",
     "2026-11-16-Unidentified-ClickFix-notes", "malware"),
    ("2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap",
     "2026-12-01-notes-from-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign", "malware"),
    ("2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap",
     "2026-12-10-IOCs-for-Macfinger-ClickFix-pushes-DowntheDRAIN-infostealer", "malware"),
    ("hao123-com_packet-injection.pcap", None, "benign"),
    ("id1-cn_packet-injection.pcap", None, "benign"),
    # The industrial captures are measured as their own corpus: they come from
    # the repository's own fixtures rather than a publisher download, so they
    # cannot go missing behind a publisher's outage, and their numbers live in
    # bench/results-industrial.json instead of results.json.
    ("modbus-write.pcap", None, "industrial"),
    ("s7comm-download-db1.pcap", None, "industrial"),
    ("iec104-interrogation.pcap", None, "industrial"),
    ("dnp3-read.pcap", None, "industrial"),
    ("dnp3-select-operate.pcap", None, "industrial"),
    ("dnp3-write.pcap", None, "industrial"),
    ("bacnet-array-elements.pcap", None, "industrial"),
    ("bacnet-ip-mstp-mix.pcap", None, "industrial"),
    ("opcua-securitypolicy-none.pcap", None, "industrial"),
    # SMB is its own corpus: real SMB sessions from Zeek's test traces, shipped as
    # fixtures so they reproduce without a download.
    ("smb2-session.pcap", None, "smb"),
    ("smb2-file-copy.pcap", None, "smb"),
    ("smb2-ntlm-auth.pcap", None, "smb"),
    ("smb2-smbghost-probe.pcap", None, "smb"),
    # RDP likewise: real connections from Zeek's traces, shipped as fixtures.
    ("rdp-downgrade.pcap", None, "rdp"),
    ("rdp-to-tls.pcap", None, "rdp"),
    ("rdp-standard-security.pcap", None, "rdp"),
    ("rdp-no-cookie.pcap", None, "rdp"),
    # Kerberos: real exchanges from Zeek's traces, shipped as fixtures.
    ("kerberos-kinit.pcap", None, "kerberos"),
    ("kerberos-tgs.pcap", None, "kerberos"),
    ("kerberos-preauth-error.pcap", None, "kerberos"),
]


def peak_rss_kb(path):
    """Peak resident memory for parsing one capture, measured in its own process.

    ru_maxrss is a high-water mark for the whole process, so measuring eight captures
    in one process would report the largest one eight times. Each capture is parsed in
    a child that prints its own peak and exits. This is the number a reader needs to
    know whether the tool runs on their laptop, and before this nothing recorded it.
    """
    import subprocess
    # A child forked from this process inherits its high-water mark, so ru_maxrss in
    # the child starts at whatever the parent had already reached. The child therefore
    # reports its own growth: (peak - inherited peak) + its own resident set at start.
    code = (
        "import sys\n"
        "def vm(field):\n"
        "    for line in open('/proc/self/status'):\n"
        "        if line.startswith(field):\n"
        "            return int(line.split()[1])\n"
        "    return 0\n"
        "hwm0, rss0 = vm('VmHWM:'), vm('VmRSS:')\n"
        "from sakshi.analyzer import Analysis\n"
        "Analysis(sys.argv[1]).run()\n"
        "hwm1 = vm('VmHWM:')\n"
        "print(max(0, hwm1 - hwm0) + rss0)\n")
    out = subprocess.check_output([sys.executable, "-c", code, path])
    return int(out.strip())


def environment():
    """What produced the timings, so a speed claim can be attributed to hardware.

    Without this a parse time is a number nobody can reproduce or explain: the
    committed results were measured on one machine and re-measuring them on a
    single-core Xeon gives a different total for the same bytes. The environment
    travels with the numbers so the difference is visible rather than mysterious.
    """
    import platform
    model = ""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("model name"):
                    model = line.split(":", 1)[1].strip()
                    break
    except OSError:
        model = platform.processor()
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_model": model,
        "cpu_count": os.cpu_count(),
    }


def capture_dir() -> str:
    """Where the captures live.

    The path used to be hardcoded to /workspace/caps, which meant nobody but the
    machine that produced the numbers could re-run them. It now comes from
    --captures, then $SAKSHI_CAPTURES, then ./captures - the directory
    bench/fetch_captures.py fills - and a missing directory is a stated error
    rather than eight "skip missing" lines and an empty result.
    """
    for candidate in (os.environ.get("SAKSHI_CAPTURES"), os.path.join(ROOT, "captures")):
        if candidate and os.path.isdir(candidate):
            return candidate
    return ""


def capture_path(name: str, directory: str) -> str:
    return os.path.join(directory, name) if directory else name


def _host_only(value):
    """A host as it is written, with a trailing port removed.

    An HTTP Host header carries the port when it is not the scheme's default - `83.141.88.113:8133`
    is what the malware sent - while a published URL's host is the address alone. Comparing the two
    without this was the whole difference between "the report parsed this request" and "the report
    only listed the address as a conversation endpoint": measured 2026-12-10, three URLs on one
    host, parsed by the tool and credited to nothing. Bracketed IPv6 keeps its address intact.
    """
    text = str(value).strip().lower()
    if text.startswith("["):
        return (text.split("]")[0] + "]").rstrip(".") if "]" in text else text
    return text.split(":")[0].rstrip(".") if text.count(":") == 1 else text.rstrip(".")


def _is_ipish(text):
    parts = text.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def surface(a):
    """Everything the report names explicitly, plus the findings it raises."""
    names, ips = set(), set()
    for msg in a.dns:
        for q in msg["questions"]:
            names.add(q["name"].lower().rstrip("."))
        for ans in msg["answers"]:
            if ans.get("value"):
                names.add(str(ans["value"]).lower().rstrip("."))
    for s in a.tls:
        if s.get("sni"):
            names.add(s["sni"].lower().rstrip("."))
        for cert in s.get("certs") or []:
            for san in cert.get("san") or []:
                names.add(str(san).lower().rstrip("."))
    for h in a.http:
        if h.get("host"):
            names.add(h["host"].lower().rstrip("."))
            # The host as the report names it and the host as a URL writes it: a Host header with a
            # non-default port must count as naming the address, or a parsed request is scored as
            # one the report never read.
            names.add(_host_only(h["host"]))
        target = h.get("target") or ""
        if "://" in target:
            names.add(target.split("://", 1)[1].split("/")[0].lower())
    for f in a.files:
        url = f.get("url") or ""
        if url:
            names.add(url.split("/")[0].lower().rstrip("."))
            names.add(_host_only(url.split("/")[0]))
    findings = build_findings(a)
    for f in findings:
        for row in f.rows:
            for cell in row:
                text = str(cell).lower()
                names.add(text)
                # A cell can be a host written with its port; only a cell shaped like one is
                # stripped, so an arbitrary string with a colon in it does not become a name.
                if text and " " not in text and "." in text:
                    names.add(_host_only(text))
                if _is_ipish(text):
                    ips.add(text)
        ev = f.evidence or {}
        for key in ("dst", "src"):
            if ev.get(key):
                ips.add(str(ev[key]))
    return names, ips, findings


def observable(raw, indicator, kind):
    if kind == "ip":
        try:
            return socket.inet_aton(indicator) in raw
        except OSError:
            return False
    return indicator.encode("ascii", "ignore") in raw


def url_host(url):
    """The host of a published URL, lowercased, without scheme, port or path."""
    rest = url.split("://", 1)[1] if "://" in url else url
    return rest.split("/", 1)[0].split("?")[0].split(":")[0].lower().rstrip(".")


def url_path(url):
    """The path of a published URL with its query, as a request line would carry it."""
    rest = url.split("://", 1)[1] if "://" in url else url
    if "/" not in rest:
        return "/"
    return "/" + rest.split("/", 1)[1]


def flow_endpoints(a):
    """Every address the report lists as a conversation endpoint."""
    seen = set()
    for f in a.flows.flows.values():
        seen.add(str(f.src))
        seen.add(str(f.dst))
    return seen


def url_recall(raw, names, urls, endpoints=None, requests=None):
    """Score published URLs the way the domains are scored, and say what was seen.

    A URL is two different observables. The host travels in the clear even when the
    path does not (a TLS server name, a DNS question, an HTTP Host header), so the
    host is what a capture can show for an HTTPS download; the path is only there
    when the request itself is cleartext or when the whole URL is written inside a
    body. Scoring the URL as one string would count every HTTPS URL as missing, and
    scoring the host alone without saying so would hide that the path was never
    seen. So each record carries both: whether the host is in the capture bytes,
    whether the whole URL is, and whether the report named the host.

    The path is a third observable and it is kept apart from the host for the same reason. It is
    on the wire when the request was cleartext - a parsed request carrying this host and this path
    is the capture showing it - and it is in the capture when the URL was written inside some other
    cleartext body. Neither is decryption, and neither is the literal whole URL, so each is its own
    kind: `path seen as a request target`, `path seen inside a cleartext body`, `root path: the host
    is the whole observable`, and `path not in the capture`. A path of three characters or fewer is
    not evidence of anything and is never counted as seen in a body.

    `where` keeps two kinds of naming apart. A host named by a parsed section - a DNS
    question, a TLS server name, an HTTP host or target, a carved file, a finding row -
    is an address the report has said something about. A host that appears only as a
    conversation endpoint is an address the report lists without parsing anything on
    it, which is a weaker claim and a different one, so the two are counted separately
    rather than merged into one "surfaced" figure that hides which happened.
    """
    endpoints = endpoints or set()
    requests = requests or []
    records = []
    for url in urls:
        host = url_host(url)
        target = url_path(url)
        full = url.encode("ascii", "ignore") in raw
        host_seen = full or host.encode("ascii", "ignore") in raw
        parsed = any(n == host or n.endswith("." + host) for n in names)
        flow_only = bool(not parsed and host in endpoints)
        as_request = any(_host_only(rh) == host and rt == target for rh, rt in requests)
        if target in ("", "/"):
            path_kind = "root path: the host is the whole observable"
        elif as_request:
            path_kind = "path seen as a request target"
        elif len(target) > 3 and target.encode("ascii", "ignore") in raw:
            path_kind = "path seen inside a cleartext body"
        else:
            path_kind = "path not in the capture"
        if full:
            seen = "whole url in the capture"
        elif host_seen:
            seen = "host only: the path is not in the capture"
        else:
            seen = "not in the capture"
        records.append({"url": url, "host": host, "path": target, "seen": seen,
                        "host_in_capture": bool(host_seen),
                        "full_url_in_capture": bool(full),
                        "path_kind": path_kind,
                        "path_in_capture": path_kind != "path not in the capture",
                        "surfaced_in_parsed_section": bool(parsed),
                        "surfaced_as_flow_endpoint_only": flow_only,
                        "where": ("parsed section" if parsed else
                                  ("flow endpoint only" if flow_only else "not named"))})
    return records


def write_url_recall(directory, truth, out, labels=None):
    """The published URLs, per capture, with what the capture shows and what the report says."""
    wanted = set(labels) if labels else None
    captures, missing = [], []
    totals = {"urls": 0, "host_in_capture": 0, "full_url_in_capture": 0,
              "surfaced_in_parsed_section": 0, "surfaced_as_flow_endpoint_only": 0,
              "not_named": 0, "not_in_capture": 0,
              "root_path": 0, "path_as_request": 0, "path_in_body": 0, "path_not_in_capture": 0}
    for name, notes, label in CAPTURES:
        if wanted is None and label in SEPARATE_CORPORA:
            continue
        if wanted is not None and label not in wanted:
            continue
        if not notes or notes not in truth:
            continue
        path = capture_path(name, directory)
        if not os.path.exists(path):
            missing.append(name)
            continue
        a = Analysis(path).run()
        names, _ips, _findings = surface(a)
        raw = open(path, "rb").read()
        requests = [(_host_only(str(h.get("host") or "")), str(h.get("target") or ""))
                    for h in a.http]
        records = url_recall(raw, names, truth[notes]["urls"], flow_endpoints(a), requests)
        counts = {"urls": len(records),
                  "host_in_capture": sum(1 for r in records if r["host_in_capture"]),
                  "full_url_in_capture": sum(1 for r in records if r["full_url_in_capture"]),
                  "surfaced_in_parsed_section": sum(
                      1 for r in records if r["surfaced_in_parsed_section"]),
                  "surfaced_as_flow_endpoint_only": sum(
                      1 for r in records if r["surfaced_as_flow_endpoint_only"]),
                  "not_named": sum(1 for r in records if r["where"] == "not named"),
                  "not_in_capture": sum(1 for r in records if not r["host_in_capture"]),
                  "root_path": sum(1 for r in records
                                   if r["path_kind"].startswith("root path")),
                  "path_as_request": sum(1 for r in records
                                         if r["path_kind"] == "path seen as a request target"),
                  "path_in_body": sum(1 for r in records
                                      if r["path_kind"] == "path seen inside a cleartext body"),
                  "path_not_in_capture": sum(1 for r in records
                                             if r["path_kind"] == "path not in the capture")}
        captures.append({"capture": os.path.basename(path), "notes": notes,
                         "counts": counts, "urls": records})
        for key in totals:
            totals[key] += counts[key]
        print("%-52s urls %2d  host in capture %2d  whole url %2d  parsed %2d  flow-only %2d"
              % (os.path.basename(path)[:52], counts["urls"], counts["host_in_capture"],
                 counts["full_url_in_capture"], counts["surfaced_in_parsed_section"],
                 counts["surfaced_as_flow_endpoint_only"]))
    if missing:
        print("%d capture(s) not on disk: %s" % (len(missing), ", ".join(missing)))
    payload = {
        "environment": environment(),
        "rule": ("A URL is observable when its host appears in the capture bytes (or the "
                 "whole URL does); a URL whose host never appears cannot be found by any "
                 "tool and is counted as not_in_capture rather than as a miss. Of the "
                 "observable ones, surfaced_in_parsed_section counts the hosts a parsed "
                 "section named (DNS, TLS, HTTP, carved file, finding row, by the same "
                 "suffix rule as the domain count), surfaced_as_flow_endpoint_only counts "
                 "the hosts the report lists only as a conversation endpoint, and not_named "
                 "counts the rest. The three are kept apart because they are different "
                 "claims: parsed, listed, and absent. The path is recorded the same way and "
                 "kept apart from the host: path_as_request is a parsed cleartext request "
                 "carrying this host and this path, path_in_body is the path string inside some "
                 "other cleartext payload, root_path is a URL whose path is / and has nothing "
                 "beyond the host to show, and path_not_in_capture is the only case where the "
                 "capture cannot show the path at all. None of these is decryption."),
        "captures": captures,
        "missing": missing,
        "totals": totals,
    }
    atomic_io.write_json(out, payload, indent=2)
    print(json.dumps(totals, indent=2))
    print("wrote", out)


def main():
    ap = argparse.ArgumentParser(description="Measure sakshi on the published corpus")
    ap.add_argument("--captures", default=None,
                    help="directory holding the captures (default: $SAKSHI_CAPTURES, then ./captures)")
    ap.add_argument("--out", default=os.path.join(HERE, "results.json"))
    ap.add_argument("--urls-out", default=None,
                    help="measure only the published URLs and write them here "
                         "(bench/url-recall.json). Kept in its own file so the figures "
                         "in results.json keep describing the host they were measured "
                         "on; this file carries its own environment block.")
    ap.add_argument("--label", action="append", default=None,
                    help="measure only captures carrying this label (repeatable). The default is "
                         "every published capture; the industrial corpus is measured on its own "
                         "(bench/results-industrial.json), because it is served from the "
                         "repository's fixtures rather than a publisher's download")
    args = ap.parse_args()
    if args.captures:
        os.environ["SAKSHI_CAPTURES"] = args.captures
    directory = capture_dir()
    if not directory:
        raise SystemExit(
            "measure: no capture directory. Run\n"
            "  python bench/fetch_captures.py --dest captures\n"
            "or pass --captures /path/to/captures. The numbers in docs/MEASUREMENTS.md\n"
            "come from the files listed in bench/captures.json, not from anything generated.")
    print("captures: %s" % directory)
    truth_path = os.path.join(HERE, "ground-truth", "mta-2026.json")
    truth = json.load(open(truth_path, encoding="utf-8")) if os.path.exists(truth_path) else {}
    if args.urls_out:
        write_url_recall(directory, truth, args.urls_out, args.label)
        return
    results = {"captures": [], "totals": {}, "environment": environment()}
    counters = {"obs": 0, "surf": 0, "dom_obs": 0, "dom_surf": 0, "ip_obs": 0, "ip_surf": 0}
    missing = []
    wanted = set(args.label) if args.label else None
    for name, notes, label in CAPTURES:
        if wanted is None and label in SEPARATE_CORPORA:
            continue
        if wanted is not None and label not in wanted:
            continue
        path = capture_path(name, directory)
        if not os.path.exists(path):
            missing.append(name)
            continue
        a = Analysis(path).run()
        names, ips, findings = surface(a)
        raw = open(path, "rb").read()
        led = a.ledger.to_dict(a.stats.packet_bytes)
        entry = {
            "capture": os.path.basename(path), "label": label,
            "packets": a.stats.packets, "bytes": a.stats.packet_bytes,
            "file_bytes": a.stats.file_size, "format": a.stats.format,
            "parse_seconds": round(a.duration_s, 3),
            "reconciled_delta": a.stats.reconciliation_delta(),
            "classes": {k: v["bytes"] for k, v in led["classes"].items()},
            "gap_bytes": a.ledger.gap_bytes(),
            "gap_percent": round(100.0 * a.ledger.gap_bytes() / max(1, a.stats.packet_bytes), 3),
            # Where the blind spot sits, by the protocol that carried the bytes. The
            # reasons say why a byte went unread; this says what it was, which is the
            # question "which protocols does this tool not read" - a claim the page
            # makes and, before this field, nothing measured.
            "unread_by_protocol": led.get("by_protocol", {}),
            "peak_rss_kb": peak_rss_kb(path),
            "encrypted_percent": round(100.0 * a.ledger.counts["encrypted"] / max(1, a.stats.packet_bytes), 3),
            "stream_gap_bytes": a.stream_gap_bytes,
            "findings": [{"id": f.id, "severity": f.severity, "title": f.title} for f in findings],
            "indicators": [],
        }
        if notes and notes in truth:
            for dom in truth[notes]["domains"]:
                present = observable(raw, dom, "domain")
                hit = any(dom == n or n.endswith("." + dom) or dom in n for n in names)
                entry["indicators"].append({"indicator": dom, "kind": "domain",
                                            "in_capture": present, "surfaced": bool(hit)})
                if present:
                    counters["obs"] += 1
                    counters["dom_obs"] += 1
                    if hit:
                        counters["surf"] += 1
                        counters["dom_surf"] += 1
            for ip in truth[notes]["ips"]:
                present = observable(raw, ip, "ip")
                hit = ip in ips or any(ip in n for n in names)
                entry["indicators"].append({"indicator": ip, "kind": "ip",
                                            "in_capture": present, "surfaced": bool(hit)})
                if present:
                    counters["obs"] += 1
                    counters["ip_obs"] += 1
                    if hit:
                        counters["surf"] += 1
                        counters["ip_surf"] += 1
            published = set(truth[notes]["sha256"])
            carved = {f["sha256"] for f in a.files}
            entry["published_hashes"] = len(published)
            entry["carved_hashes_matched"] = len(published & carved)
        try:
            flows, packets, unknown = baseline_scapy.main(path)
            entry["baseline"] = {"conversations": len(flows), "packets": packets,
                                 "unparsed_packets": unknown}
        except Exception as exc:
            entry["baseline"] = {"error": str(exc)}
        # Two counts, because they answer different questions and one number would answer
        # neither: a body the server sent is a file carved from a response, and a body the
        # client sent is a request body captured. Merging them lets a capture full of exfil
        # POSTs read as a tool that carves files it never saw a response for.
        entry["files_carved_from_responses"] = sum(
            1 for f in a.files if f.get("direction") != "upload")
        entry["request_bodies_captured"] = sum(
            1 for f in a.files if f.get("direction") == "upload")
        # The flows count is what the baseline section of docs/MEASUREMENTS.md
        # compares against; without it the renderer prints "-" and the comparison
        # silently disappears from the document.
        try:
            entry["flows"] = len(a.flows.flows)
        except AttributeError:
            entry["flows"] = None
        results["captures"].append(entry)
        print("%-52s %6d pkts gap %6.2f%% enc %6.2f%% delta %d finds %2d base-conv %s"
              % (os.path.basename(path)[:52], a.stats.packets, entry["gap_percent"],
                 entry["encrypted_percent"], entry["reconciled_delta"], len(findings),
                 entry.get("baseline", {}).get("conversations")))
    if missing:
        print("\n%d capture(s) the manifest lists are not on disk: %s"
              % (len(missing), ", ".join(missing)))
    results["captures_dir"] = directory
    results["missing"] = missing
    results["totals"] = {
        "captures": len(results["captures"]),
        "packets": sum(c["packets"] for c in results["captures"]),
        "bytes": sum(c["bytes"] for c in results["captures"]),
        "reconciled_all": all(c["reconciled_delta"] == 0 for c in results["captures"]),
        "indicators_observable": counters["obs"],
        "indicators_surfaced": counters["surf"],
        "domains_observable": counters["dom_obs"],
        "domains_surfaced": counters["dom_surf"],
        "ips_observable": counters["ip_obs"],
        "ips_surfaced": counters["ip_surf"],
    }
    out = args.out
    atomic_io.write_json(out, results, indent=2)
    print(json.dumps(results["totals"], indent=2))
    print("wrote", out)


if __name__ == "__main__":
    main()
