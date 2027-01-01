#!/usr/bin/env python3
"""Publish every figure sakshi stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance:
it says where a number came from, and it stops being a useful gate the moment a
history is rewritten or a clone is shallow, because then a correct number looks
untraceable. This file is the gate instead. Each figure names the file it lives in
and the key inside it, so anyone - a person, a hub page, a guard - can read the
value at HEAD and compare it without knowing a single commit id.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees

Nothing here is typed from memory: every value is read out of the file that owns
it, and the check re-reads that file, so a number that moves in the measurement
and not here is a red build rather than a stale page.
"""

from __future__ import annotations

import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

MALWARE = "bench/results.json"
INDUSTRIAL = "bench/results-industrial.json"
MODBUS = "eval/modbus-write.json"
OPCUA = "eval/opcua-securitypolicy-none.json"
SMB = "bench/results-smb.json"
RDP = "bench/results-rdp.json"
KRB = "bench/results-kerberos.json"
BROWSER = "bench/browser-path.json"
# URL recall is measured into its own file, on its own box: the corpus timings in results.json
# belong to the host they were taken on, and re-measuring them here would relabel every one.
URL_RECALL = "bench/url-recall.json"

# (name, file, keys, format, note, hub_name). hub_name is the label the soc-suite hub
# publishes the same number under, so a reader can join the two without guessing which
# of its labels means which of ours. A figure with no hub label carries hub_name None.
FIGURES = [
    dict(name="Captures measured", file=MALWARE, keys=["totals.captures"], format="int",
         note="six malware exercises and two benign captures, all public",
         hub_name="Captures scored"),
    dict(name="Packets measured", file=MALWARE, keys=["totals.packets"], format="int",
         note="every packet in the eight captures", hub_name="Packets reconciled"),
    dict(name="Bytes measured", file=MALWARE, keys=["totals.bytes"], format="int",
         note="captured bytes, every one classed", hub_name=None),
    dict(name="Published indicators surfaced", file=MALWARE,
         keys=["totals.indicators_surfaced"], format="int",
         note="33 domains and 5 IPs from the publishers' own answer files", hub_name=None),
    dict(name="Observable indicators surfaced", file=MALWARE,
         keys=["totals.indicators_surfaced", "totals.indicators_observable"], format="of",
         note="the same 38, written the way the hub writes it: surfaced of observable",
         hub_name="Observable indicators surfaced"),
    dict(name="Domains surfaced", file=MALWARE, keys=["totals.domains_surfaced"], format="int",
         note="of the 33 the answers name", hub_name=None),
    dict(name="IP addresses surfaced", file=MALWARE, keys=["totals.ips_surfaced"], format="int",
         note="of the 5 the answers name", hub_name=None),
    dict(name="Published URLs observable", file=URL_RECALL,
         keys=["totals.host_in_capture", "totals.urls"], format="of",
         note="the five exercises that publish URLs. A URL is a host and a path, and an HTTPS "
              "path is inside TLS, so the host is what a capture can show; 5 of the 49 appear in "
              "their capture whole", hub_name=None),
    dict(name="Published URLs named by a parsed section", file=URL_RECALL,
         keys=["totals.surfaced_in_parsed_section"], format="int",
         note="named with evidence - a DNS question, a server name, an HTTP host or target, a "
              "carved file, a finding row", hub_name=None),
    dict(name="Published URLs listed only as a conversation endpoint", file=URL_RECALL,
         keys=["totals.surfaced_as_flow_endpoint_only"], format="int",
         note="one address, 83.141.88.113:8133, in the 2026-12-10 capture: the report lists the "
              "conversations and has parsed nothing on them, because those paths never appear in "
              "the capture. A weaker claim than the figure above, and a different one", hub_name=None),
    dict(name="Published URLs named nowhere", file=URL_RECALL,
         keys=["totals.not_named"], format="int",
         note="the direction that would read as a clean result: a URL in the capture the report "
              "never names. scripts/check_url_recall.py refuses the file if this stops being zero",
         hub_name=None),
    dict(name="Benign captures in the bench", file=MALWARE,
         count={"path": "captures", "field": "label", "equals": "benign"}, format="int",
         note="hao123-com_packet-injection.pcap and id1-cn_packet-injection.pcap, both "
              "carrying no malware answers to score against",
         hub_name="Benign captures in the bench"),
    dict(name="Industrial captures", file=INDUSTRIAL, keys=["totals.captures"], format="int",
         note="OT captures shipped as fixtures, so they reproduce without a publisher",
         hub_name=None),
    dict(name="Industrial packets", file=INDUSTRIAL, keys=["totals.packets"], format="int",
         note="across the nine OT captures", hub_name=None),
    dict(name="Industrial bytes", file=INDUSTRIAL, keys=["totals.bytes"], format="int",
         note="across the nine OT captures", hub_name=None),
    dict(name="SMB captures", file=SMB, keys=["totals.captures"], format="int",
         note="real SMB1/SMB2 sessions from Zeek's test traces, shipped as fixtures",
         hub_name=None),
    dict(name="SMB packets", file=SMB, keys=["totals.packets"], format="int",
         note="across the four SMB fixtures", hub_name=None),
    dict(name="RDP captures", file=RDP, keys=["totals.captures"], format="int",
         note="real RDP connections from Zeek's test traces, shipped as fixtures",
         hub_name=None),
    dict(name="RDP packets", file=RDP, keys=["totals.packets"], format="int",
         note="across the four RDP fixtures", hub_name=None),
    dict(name="Kerberos captures", file=KRB, keys=["totals.captures"], format="int",
         note="real Kerberos exchanges from Zeek's test traces, shipped as fixtures",
         hub_name=None),
    dict(name="Kerberos packets", file=KRB, keys=["totals.packets"], format="int",
         note="across the three Kerberos fixtures", hub_name=None),
    dict(name="Modbus capture inspected", file=MODBUS,
         keys=["coverage.classes.inspected.percent"], format="pct",
         note="share of the 118-packet Modbus capture's bytes a parser read", hub_name=None),
    dict(name="Modbus capture unread bytes", file=MODBUS,
         keys=["coverage.classes.unread.bytes"], format="int",
         note="the bytes no parser read on the Modbus capture, named by reason", hub_name=None),
    dict(name="OPC UA capture inspected", file=OPCUA,
         keys=["coverage.classes.inspected.percent"], format="pct",
         note="share of the 90-packet OPC UA capture's bytes a parser read", hub_name=None),
    dict(name="Time to a verdict in the browser, first visit", file=BROWSER,
         keys=["summary.first_visit_seconds"], format="seconds",
         note="drop to verdict in headless Chrome with nothing cached, an 8.2 MB capture: includes "
              "the one-time runtime fetch, so it is not a scan time; the machine and network are "
              "named in the file", hub_name=None),
    dict(name="Time to a verdict in the browser, later capture", file=BROWSER,
         keys=["summary.second_scan_seconds"], format="seconds",
         note="48.2 MB capture in the same tab once the runtime is cached; 1.21 s of it is the "
              "scan itself, so this is the figure a visitor sees on a second file", hub_name=None),
    dict(name="Runtime fetched by the console page", file=BROWSER,
         keys=["runtime_transfer_bytes"], format="int",
         note="every byte the page fetched on a first visit, 18 files compressed: 85 KB of engine "
              "source, the rest the Python runtime it runs in", hub_name=None),
]


def read_json(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def resolve(document, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def formatted(number, style: str) -> str:
    if style == "pct":
        return "%.2f%%" % float(number)
    # A wall clock read by a person carries its unit in the value: "3.9 s" says what "3" cannot.
    if style == "seconds":
        return "%.1f s" % float(number)
    return "{:,}".format(int(number))


def counted(document, spec: dict) -> int:
    """How many entries under spec['path'] carry spec['field'] == spec['equals']."""
    return sum(1 for item in resolve(document, spec["path"])
               if item.get(spec["field"]) == spec["equals"])


def build() -> dict:
    figures = []
    for spec in FIGURES:
        document = read_json(spec["file"])
        keys = spec.get("keys") or []
        style = spec["format"]
        if "count" in spec:
            computed = [counted(document, spec["count"])]
            keys = []
        else:
            computed = [resolve(document, key) for key in keys]
        if style == "of":
            value = "%s of %s" % (formatted(computed[0], "int"), formatted(computed[1], "int"))
            total = computed[0]
        else:
            value = formatted(computed[0], style)
            total = computed[0] if len(computed) == 1 else sum(computed)
        figures.append({
            "name": spec["name"],
            "value": value,
            "file": spec["file"],
            "keys": keys,
            "computed": total,
            "format": style,
            "note": spec["note"],
            "hub_name": spec.get("hub_name"),
            "derivable": True,
        })
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key "
                    "inside it. A citation reads this file at HEAD; a commit is provenance, "
                    "not the gate.",
        "tool": "sakshi",
        "figures": figures,
    }


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)",
              file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        published = json.load(handle)
    wanted = build()
    problems = []
    for figure in wanted["figures"]:
        match = next((f for f in published.get("figures", [])
                      if f["name"] == figure["name"]), None)
        if not match:
            problems.append("%r is not published in results/figures.json" % figure["name"])
            continue
        if match.get("value") != figure["value"]:
            problems.append("%r publishes %s; %s says %s"
                            % (figure["name"], match.get("value"), figure["file"], figure["value"]))
        if match.get("hub_name") != figure["hub_name"]:
            problems.append("%r carries hub_name %r; the generator says %r"
                            % (figure["name"], match.get("hub_name"), figure["hub_name"]))
        if match.get("file") != figure["file"] or match.get("keys") != figure["keys"]:
            problems.append("%r cites %s %s; the generator reads %s %s"
                            % (figure["name"], match.get("file"), match.get("keys"),
                               figure["file"], figure["keys"]))
    extra = {f["name"] for f in published.get("figures", [])} - {f["name"] for f in wanted["figures"]}
    for name in sorted(extra):
        problems.append("%r is published but no longer generated" % name)
    if problems:
        for problem in problems:
            print("figures: " + problem, file=sys.stderr)
        return 1
    print("figures: %d published, every value matches its file at HEAD" % len(published["figures"]))
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--check" in argv:
        return check()
    document = build()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    atomic_io.write_json(OUT, document, indent=1)
    print("wrote %s: %d figures" % (os.path.relpath(OUT, ROOT), len(document["figures"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
