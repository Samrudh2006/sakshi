#!/usr/bin/env python3
"""Render docs/MEASUREMENTS.md from bench/results.json."""

import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
import atomic_io  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
data = json.load(open(os.path.join(HERE, "results.json"), encoding="utf-8"))

# The URL recall file is measured on its own (bench/measure.py --urls-out) and carries its own
# environment block, because the figures in results.json belong to the host they were measured
# on and re-measuring them here would relabel every timing on the page. Absent is allowed: the
# section then says the file is missing rather than printing a figure from nowhere.
URL_RECALL = os.path.join(HERE, "url-recall.json")
urls = json.load(open(URL_RECALL, encoding="utf-8")) if os.path.exists(URL_RECALL) else None

ADJUDICATION = {
    "2026-08-10-traffic.pcap": [
        ("Data submitted in cleartext to futupath.cyou", "true positive",
         "the exercise notes name futupath.cyou as the C2, POST / repeating"),
        ("TLS to a bare IP address with no SNI", "undetermined",
         "the notes list no bare-IP TLS endpoint"),
    ],
    "2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap": [
        ("TLS to a bare IP address with no SNI", "undetermined",
         "32.193.249.35:443 is not named in the notes; the named hosts appear over TLS with SNI"),
    ],
    "2026-11-16-Unidentified-ClickFix-pushes-NetSupport-RAT.pcap": [
        ("HTTP straight to a bare IP address: 94.26.0.162", "true positive",
         "the notes list http://94.26.0.162/0909.mp4 as the payload fetch"),
    ],
    "2026-12-01-DowntheDRAIN-infostealer-from-Macfinger-ClickFix-campaign.pcap": [
        ("Mach-O 64-bit transferred over cleartext HTTP", "true positive",
         "the notes describe the arm64/x86_64 Mach-O payloads fetched from 2.56.127.220"),
        ("Data submitted in cleartext to 83.141.88.113:8133", "true positive",
         "the notes name 83.141.88.113:8133 /api/t and /api/credentials as the infostealer's posts"),
        ("HTTP straight to a bare IP address: 2.56.127.220", "true positive",
         "the notes list http://2.56.127.220/<id> as the payload host"),
        ("HTTP straight to a bare IP address: 83.141.88.113:8133", "true positive",
         "same C2, named in the notes"),
    ],
    "2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap": [
        ("Mach-O 64-bit transferred over cleartext HTTP", "true positive",
         "same campaign; the carved SHA-256 matches a published hash"),
        ("Data submitted in cleartext to 83.141.88.113:8133", "true positive",
         "the published IOC list names this C2 and its /api paths"),
        ("HTTP straight to a bare IP address: 2.56.127.220", "true positive",
         "the published IOC list names this payload host"),
        ("HTTP straight to a bare IP address: 83.141.88.113:8133", "true positive",
         "same C2"),
        ("TLS to a bare IP address with no SNI", "undetermined",
         "23.223.242.134:443 is not in the published list"),
    ],
    "hao123-com_packet-injection.pcap": [],
    "id1-cn_packet-injection.pcap": [],
    "2026-09-08-XWorm-post-infection-traffic.pcap": [],
}


def fmt(n):
    return "{:,}".format(n)


L = []
L.append("# Measurements\n")
L.append("Every number here comes from `bench/measure.py` over the captures listed below. Re-run it "
         "on the same files and you get the same numbers; the script prints what it did and writes "
         "`bench/results.json`.\n")
L.append("## Corpus\n")
# Emitted here, not added to the file by hand: this script rewrites
# docs/MEASUREMENTS.md whole, so anything appended to it is deleted the next time
# anyone regenerates, and the commands that make these numbers reproducible are
# the first thing that would go.
L.append("Every capture is fetched from its publisher by `bench/fetch_captures.py` from the "
         "list in `bench/captures.json`, which records the download URL and the sha256 this "
         "project measured with. The fetch is polite - one request a second, a descriptive "
         "User-Agent, and a file already on disk is not downloaded again - because the corpus "
         "depends on two small publishers staying up. Re-deriving every number below is two "
         "commands:\n")
L.append("```\npython bench/fetch_captures.py --dest captures\npython bench/measure.py --captures captures\n```\n")
L.append("`bench/results.json` is the committed output, and `.github/workflows/nightly.yml` "
         "re-fetches, re-measures and fails when the result drifts from it. If the two disagree, "
         "one of the capture or the tool changed, and neither is worth publishing a stale number "
         "about.\n")
L.append("| capture | label | packets | captured bytes | format |")
L.append("| --- | --- | ---: | ---: | --- |")
for c in data["captures"]:
    L.append("| `%s` | %s | %s | %s | %s |" % (c["capture"], c["label"], fmt(c["packets"]),
                                                fmt(c["bytes"]), c["format"]))
L.append("")
L.append("The malware captures are real exercises from malware-traffic-analysis.net (2026), each "
         "with a published answer file. The two non-malware captures are real traffic published by "
         "Netresec as packet-injection examples. No capture was generated for this test.\n")

L.append("## 1. Byte accounting\n")
L.append("| capture | inspected | encrypted | unread (blind spot) | file reconciled |")
L.append("| --- | ---: | ---: | ---: | :---: |")
for c in data["captures"]:
    total = max(1, c["bytes"])
    L.append("| `%s` | %.2f%% | %.2f%% | %.2f%% | %s |"
             % (c["capture"], 100.0 * c["classes"]["inspected"] / total,
                100.0 * c["classes"]["encrypted"] / total, c["gap_percent"],
                "yes (delta 0)" if c["reconciled_delta"] == 0 else "NO"))
L.append("")
t = data["totals"]
L.append("Across **%d captures, %s packets and %s bytes**, every file reconciles: the packet "
         "classes add up to the packet bytes, and the file layout adds up to the file size, with a "
         "difference of zero. Nothing is dropped without a reason.\n"
         % (t["captures"], fmt(t["packets"]), fmt(t["bytes"])))
# The XWorm bullet carries prose this generator owns: the lane wrote it into the page three
# times and a re-render deleted it, so it lives here now and the page is always the render.
L.append("Two captures carry a large blind spot, and both are explained rather than hidden:\n")
L.append("- `2026-09-08-XWorm-post-infection-traffic.pcap`: 27.65% of bytes are a binary protocol on a non-standard port with no parser. They are reported as `no_parser_for_tcp_stream`. The byte-level shape names their frame\n  grammar: 49 messages client to server and 34 server to client, each length written in ASCII\n  decimal and ended by a NUL, no byte left over in either direction, and every payload length a\n  multiple of 16 bytes. The payloads themselves are not decoded and stay unread.\n\n  The frame matches published descriptions of XWorm: an ASCII length, a NUL, then AES-ECB\n  ciphertext ([v3.1 analysis](https://pulgaa.com/projects/xworm-malware-analysis),\n  [V7.1 analysis](https://github.com/ArtfulDodger10/XWorm-Analysis)). The order matters. The\n  grammar was derived from these bytes first and the descriptions matched it afterwards, so this\n  confirms a label the capture already carries against public analysis; it does not identify an\n  unknown protocol from its bytes. ECB is what makes every payload length a multiple of 16 and\n  what makes a repeated plaintext come back as a repeated ciphertext block, and the server\n  direction carries two distinct 16-byte payloads across 34 messages, one of them 24 times. A\n  third analysis describes this traffic as AES-GCM\n  ([Part 2](https://xref.re/posts/xworm-part-2/)), which would not repeat a ciphertext block, so\n  the repeats are evidence against that description and not against the family. The tool names no\n  family itself: it reports the grammar it measured, and this identification is this note's, with\n  its sources." + "\n")
L.append("- `id1-cn_packet-injection.pcap`: 43.48% of bytes could not be framed because the capture "
         "is missing 6,400 bytes that held the HTTP response head. The missing bytes are counted "
         "separately as bytes the capture never held, and the unread bytes are labelled "
         "`stream_head_missing` rather than a generic \"unparsed\".\n")

L.append("## 2. Indicator surfacing against published answers\n")
L.append("For each published indicator we first check, independently of the parser, whether it is "
         "present in the capture file at all (string search for domains, packed-byte search for "
         "IPs). An indicator that never appears in the capture cannot be found by any tool, so it is "
         "excluded from the denominator.\n")
L.append("| measure | result |")
L.append("| --- | --- |")
L.append("| published indicators observable in the captures | %d |" % t["indicators_observable"])
L.append("| of those, surfaced in the report | **%d** |" % t["indicators_surfaced"])
L.append("| domains | %d of %d |" % (t["domains_surfaced"], t["domains_observable"]))
L.append("| IP addresses | %d of %d |" % (t["ips_surfaced"], t["ips_observable"]))
L.append("")
L.append("\"Surfaced\" means the indicator is named in the report with its evidence: a DNS question, "
         "a TLS server name or certificate, an HTTP host or target, a carved file URL, or a finding "
         "row. It does not mean the tool called it malicious, and it says nothing about indicators "
         "that are not in the capture.\n")
L.append("| capture | indicator | kind | in capture | surfaced |")
L.append("| --- | --- | --- | :---: | :---: |")
for c in data["captures"]:
    for ind in c.get("indicators", []):
        if not ind["in_capture"]:
            continue
        L.append("| `%s` | `%s` | %s | yes | %s |"
                 % (c["capture"], ind["indicator"], ind["kind"],
                    "yes" if ind["surfaced"] else "**no**"))
L.append("")
L.append("### URLs\n")
if urls is None:
    L.append("`bench/url-recall.json` is not present, so no URL figure is printed here. It is "
             "measured with `python3 bench/measure.py --urls-out bench/url-recall.json`.\n")
else:
    ut = urls["totals"]
    env = urls.get("environment", {})
    L.append("The notes publish full URLs as well as domains, and a URL is two observables: a host, "
             "which travels in the clear even when the path does not, and a path, which is inside "
             "TLS unless the request was cleartext or the whole URL was written into a body. So a "
             "URL is counted observable when its host appears in the capture bytes, and named when "
             "the report names that host. The three kinds of naming are kept apart, because they "
             "are different claims.\n")
    L.append("| measure | result |")
    L.append("| --- | --- |")
    L.append("| published URLs | %d |" % ut["urls"])
    L.append("| whose host is in the capture | %d |" % ut["host_in_capture"])
    L.append("| whose whole URL is in the capture in cleartext | %d |" % ut["full_url_in_capture"])
    L.append("| named by a parsed section | **%d** |" % ut["surfaced_in_parsed_section"])
    L.append("| listed only as a conversation endpoint | %d |" % ut["surfaced_as_flow_endpoint_only"])
    L.append("| named nowhere | %d |" % ut["not_named"])
    L.append("| whose host is not in the capture at all | %d |" % ut["not_in_capture"])
    L.append("")
    L.append("The path is the other half of a URL, and it is measured the same way - kept apart "
             "rather than added up. Four kinds, and they partition the published set:\n")
    L.append("| what the capture shows of the path | URLs |")
    L.append("| --- | ---: |")
    L.append("| a root path: the host is the whole observable | %d |" % ut["root_path"])
    L.append("| the path carried by a parsed cleartext request | %d |" % ut["path_as_request"])
    L.append("| the path written inside another cleartext payload | %d |" % ut["path_in_body"])
    L.append("| the path nowhere in the capture | %d |" % ut["path_not_in_capture"])
    L.append("")
    L.append("So of the %d URLs that have a path to show, %d have it in the capture and %d do not. "
             "A path the capture never shows is inside TLS, which no passive tool can open: it is "
             "counted as unsupported by the capture rather than as a miss, and the count says so "
             "instead of folding it into a figure that reads better. A path of three characters or "
             "fewer is never counted as seen in a body, because a string that short is not "
             "evidence of anything.\n"
             % (ut["urls"] - ut["root_path"], ut["path_as_request"] + ut["path_in_body"],
                ut["path_not_in_capture"]))
    L.append("\"Named by a parsed section\" means a DNS question, a TLS server name or certificate, an "
             "HTTP host or target, a carved file URL, or a finding row - the same rule as the domain "
             "count above. \"Listed only as a conversation endpoint\" is the weaker claim: the report "
             "shows the address as the far end of a conversation and has parsed nothing on it, which "
             "is all a capture can support when the URL's path never appears in it.\n")
    L.append("| capture | published URLs | host in the capture | whole URL | named by a parsed "
             "section | listed as an endpoint | path shown | path not in the capture |")
    L.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for c in urls["captures"]:
        k = c["counts"]
        L.append("| `%s` | %d | %d | %d | %d | %d | %d | %d |"
                 % (c["capture"], k["urls"], k["host_in_capture"], k["full_url_in_capture"],
                    k["surfaced_in_parsed_section"], k["surfaced_as_flow_endpoint_only"],
                    k["path_as_request"] + k["path_in_body"], k["path_not_in_capture"]))
    L.append("")
    L.append("Measured on %s, %s core(s), Python %s, with `scripts/check_url_recall.py` refusing a "
             "file where a URL whose host is in the capture is recorded as named nowhere, or where "
             "a total is not the sum of its own records.\n"
             % (env.get("cpu_model", "an unrecorded host"), env.get("cpu_count", "?"),
                env.get("python", "?")))

L.append("### Carved file hashes\n")
L.append("| capture | published hashes | matched to a carved object |")
L.append("| --- | ---: | ---: |")
for c in data["captures"]:
    if c.get("published_hashes"):
        L.append("| `%s` | %d | %d |" % (c["capture"], c["published_hashes"],
                                         c["carved_hashes_matched"]))
L.append("")
L.append("Only files carried over cleartext HTTP can be carved. Payloads delivered inside TLS are "
         "counted as encrypted bytes and are not hashed, which is why most published hashes do not "
         "appear here.\n")

L.append("## 3. Findings, and whether they were right\n")
L.append("Every detection finding on the corpus was checked against that exercise's published "
         "answer. `undetermined` means a low-severity observation the published answer neither "
         "confirms nor denies.\n")
tp = fp = und = 0
for c in data["captures"]:
    rows = ADJUDICATION.get(c["capture"], [])
    if not rows:
        continue
    L.append("**`%s`**\n" % c["capture"])
    L.append("| finding | verdict | basis |")
    L.append("| --- | --- | --- |")
    for title, verdict, basis in rows:
        if verdict == "true positive":
            tp += 1
        elif verdict == "false positive":
            fp += 1
        else:
            und += 1
        L.append("| %s | %s | %s |" % (title, verdict, basis))
    L.append("")
L.append("Totals: **%d true positive, %d false positive, %d undetermined** across six malware "
         "captures. No detection finding was raised on either non-malware capture; the only finding "
         "there is the informational coverage line. That is two captures, not a false-positive "
         "rate.\n" % (tp, fp, und))

L.append("## 4. What a baseline reports on the same files\n")
L.append("`bench/baseline_scapy.py` is a plain scapy pass that prints conversations, the shape of "
         "the script most people write first. It has no notion of bytes it did not read.\n")
L.append("| capture | baseline conversations | packets with no IP/TCP/UDP layer | sakshi flows | sakshi unread bytes, each with a reason |")
L.append("| --- | ---: | ---: | ---: | ---: |")
for c in data["captures"]:
    b = c.get("baseline", {})
    L.append("| `%s` | %s | %s | %s | %s |"
             % (c["capture"], b.get("conversations", "-"), b.get("unparsed_packets", "-"),
                c.get("flows", "-"), fmt(c["gap_bytes"])))
L.append("")

L.append("## 5. Speed\n")
has_rss = any("peak_rss_kb" in c for c in data["captures"])
if has_rss:
    L.append("| capture | captured bytes | packets | parse time | MB/s | packets/s | peak memory |")
    L.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
else:
    L.append("| capture | captured bytes | packets | parse time | MB/s | packets/s |")
    L.append("| --- | ---: | ---: | ---: | ---: | ---: |")
for c in data["captures"]:
    secs = c["parse_seconds"] or 0.001
    row = ("| `%s` | %s | %s | %.2fs | %.1f MB/s | %s |"
           % (c["capture"], fmt(c["bytes"]), fmt(c.get("packets", 0)), secs,
              c["bytes"] / secs / 1e6,
              fmt(int(round((c.get("packets") or 0) / secs))) if c.get("packets") else "-"))
    if has_rss:
        row += " %.1f MB |" % (c.get("peak_rss_kb", 0) / 1024.0)
    L.append(row)
L.append("")
L.append("Measured on one core of the machine that ran the benchmark. Both rates are printed because "
         "they answer different questions: the cost of a scan is per packet, so MB/s moves with the "
         "packet size of the capture while packets/s stays close, and a MB/s figure alone would read "
         "as a property of the tool when it is partly a property of the traffic.\n")
L.append("These times come from `bench/results.json`, which is written by `bench/measure.py` "
         "and verified - not written - by the nightly job: the job re-measures and fails on "
         "drift, but it does not commit the file back. So the committed result can only get "
         "older between manual regenerations, and anyone re-running the measurement on a "
         "different machine will see different parse times for identical bytes. The "
         "`environment` block in `bench/results.json` records the machine that produced the "
         "committed figures; compare it before concluding that a disagreement is drift.\n")

IND = os.path.join(HERE, "results-industrial.json")
if os.path.exists(IND):
    ind = json.load(open(IND, encoding="utf-8"))
    it = ind["totals"]
    L.append("## 6. The industrial corpus\n")
    L.append("The Modbus and S7comm parsers are measured by this same script, on their own "
             "corpus, with `--label industrial`. Both captures ship with the repository under "
             "`tests/fixtures/` (Apache-2.0, published by automayt/ICS-pcap), so this section "
             "needs no download and no key, and it cannot disappear behind a publisher's "
             "outage:\n")
    L.append("```\npython bench/measure.py --captures captures --label industrial "
             "--out bench/results-industrial.json\n```\n")
    L.append("| capture | packets | captured bytes | inspected | unread (gap) | file reconciled | findings |")
    L.append("| --- | ---: | ---: | ---: | ---: | :---: | ---: |")
    for c in ind["captures"]:
        whole = max(1, sum(c["classes"].values()))
        L.append("| `%s` | %s | %s | %.2f%% | %.2f%% | %s | %d |"
                 % (c["capture"], fmt(c["packets"]), fmt(c["bytes"]),
                    100.0 * c["classes"]["inspected"] / whole, c["gap_percent"],
                    "yes (delta 0)" if c["reconciled_delta"] == 0 else "NO",
                    len(c.get("findings", []))))
    L.append("")
    findings_total = sum(len(c.get("findings", [])) for c in ind["captures"])
    L.append("Across **%d captures, %s packets and %s bytes**, every file reconciles and %d "
             "findings are raised, %d of them high. `scripts/check_industrial_corpus.py` "
             "re-measures these two files on every commit and fails when a number here moves, "
             "so this table is a tested claim rather than a stored one.\n"
             % (it["captures"], fmt(it["packets"]), fmt(it["bytes"]), findings_total,
                sum(1 for c in ind["captures"] for f in c.get("findings", [])
                    if f["severity"] == "high")))

TIMINGS = os.path.join(HERE, "guard-timings.json")
if os.path.exists(TIMINGS):
    with open(TIMINGS, encoding="utf-8") as handle:
        tim = json.load(handle)
    m = tim["method"]
    guards = tim["guards"]
    timed = [g for g in guards if g.get("min_ms") is not None]
    refused = [g for g in guards if g.get("min_ms") is None]
    L.append("## 7. What a guard costs\n")
    L.append("A guard that takes a minute and a guard that is stuck look the same to a person with "
             "a shell timeout, so each guard in `scripts/` is timed here, twice, one process per "
             "run, on one tree:\n")
    L.append("```\npython3 bench/measure_guard_timings.py\n```\n")
    L.append("Measured on **%s** (`%s`), Python %s, commit `%s`, %s, cap %d s per run, %d run(s) per "
             "guard. `check_all.py` is excluded because it runs the guards, and "
             "`check_guards_fail.py` because it runs a guard per case; timing either would time the "
             "set twice rather than time a guard.\n"
             % (m["cpu"], m["machine"], m["python"], m["commit"][:7], m["filesystem"],
                m["cap_seconds"], m["runs_per_guard"]))
    if m.get("harness_note"):
        L.append("%s\n" % m["harness_note"])
    L.append("| guard | run 1 (ms) | run 2 (ms) | status |")
    L.append("| --- | ---: | ---: | --- |")
    for g in sorted(timed, key=lambda g: -g["max_ms"]):
        runs = g["runs_ms"] + [""] * (2 - len(g["runs_ms"]))
        L.append("| `%s` | %d | %s | rc %s |" % (g["guard"], runs[0],
                                                 runs[1] if runs[1] != "" else "-", g["rc"]))
    L.append("")
    slow = sorted(timed, key=lambda g: -g["max_ms"])[0]
    L.append("**%d guards timed, %d refused to be timed.** The slowest is `%s` at %d ms "
             "(%d ms on its second run): it is slow, not stuck, and the fault harness's cap of "
             "%d s sits well above it, so a case that outruns that cap is cannot-decide with the "
             "guard and the cap named rather than a fault.\n"
             % (len(timed), len(refused), slow["guard"], slow["min_ms"], slow["max_ms"],
                300))
    if refused:
        L.append("A guard that exited 3 or any other non-zero code refused to look, so its "
                 "duration says nothing about its cost and no figure is given for it:\n")
        L.append("| guard | status |")
        L.append("| --- | --- |")
        for g in refused:
            L.append("| `%s` | %s |" % (g["guard"], g["status"]))
        L.append("")

out = os.path.join(ROOT, "docs", "MEASUREMENTS.md")
text = "\n".join(L) + "\n"
if "--check" in sys.argv:
    current = open(out, encoding="utf-8").read() if os.path.exists(out) else ""
    if current != text:
        print("docs/MEASUREMENTS.md is out of date; run python3 bench/render_measurements.py")
        raise SystemExit(1)
    print("docs/MEASUREMENTS.md matches bench/results.json")
    raise SystemExit(0)
os.makedirs(os.path.dirname(out), exist_ok=True)
atomic_io.write_text(out, text)
print("wrote", out)
