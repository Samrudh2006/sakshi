#!/usr/bin/env python3
"""The page's figures must be the ones the committed bench produces.

docs/index.html is hand-written and bench/results.json is machine-written, so the
two drift the moment either moves. This re-derives every figure the page states
from bench/results.json and fails on any disagreement.

    python scripts/check_page.py

Figures the page carries that no committed file records are listed in UNGUARDED
and printed on every run: they are a known hole, not a pass.
"""

from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "docs", "index.html")
RESULTS = os.path.join(ROOT, "bench", "results.json")
# The URL figures are measured in their own file, on their own box, because re-measuring
# results.json would relabel every timing on this page. The page states them, so this guard
# reads them from that file: a page figure with no source is exactly what UNGUARDED is for,
# and nothing about URLs belongs there while the file exists.
URL_RECALL = os.path.join(ROOT, "bench", "url-recall.json")

# Page figures with no committed source yet. Printed, never silently accepted.
# The top block is the coverage command's own output on one pinned capture. The
# committed fixture is that output, written by bench/make_coverage_fixture.py after
# checking the capture's sha256, so the block has a source rather than a screenshot.
COVERAGE = os.path.join(ROOT, "bench", "coverage-id1-cn_packet-injection.pcap.txt")

# The verdict split comes from the adjudication table in bench/render_measurements.py:
# one entry per finding, with its verdict and the basis for it. Counting those verdicts
# is the source; nothing here re-judges a finding.
ADJUDICATION = os.path.join(ROOT, "bench", "render_measurements.py")

# The industrial-parser figures on the page come from one real capture run by the
# shipped code; the run is committed, so the page has a source rather than a claim.
S7_EVAL = os.path.join(ROOT, "eval", "s7comm-download.json")
MODBUS_EVAL = os.path.join(ROOT, "eval", "modbus-write.json")
IEC104_EVAL = os.path.join(ROOT, "eval", "iec104-interrogation.json")
BACNET_EVAL = os.path.join(ROOT, "eval", "bacnet-array-elements.json")
# The OPC UA figures on the page come from the same kind of committed run.
OPCUA_EVAL = os.path.join(ROOT, "eval", "opcua-securitypolicy-none.json")
DNP3_EVALS = [os.path.join(ROOT, "eval", name) for name in
              ("dnp3-read.json", "dnp3-select-operate.json", "dnp3-write.json")]

# The industrial corpus totals on the page come from the corpus harness, not from the
# eval files: the eval files are one run each, and a total over a set is a different
# claim. scripts/check_industrial_corpus.py keeps the file honest; this keeps the page
# honest about it.
INDUSTRIAL = os.path.join(ROOT, "bench", "results-industrial.json")

# Below this many packets an inspected share is mostly a statement about Ethernet
# headers, so the page carries the capture's finding instead of its share.
MIN_PACKETS_FOR_SHARE = 50

UNGUARDED: list[tuple[str, list[str]]] = []


# Sections whose numbers are owned by another gate. The comparison table is generated from
# bench/compare-results.json and checked cell by cell by scripts/check_compare_numbers.py, so this
# guard must not read it: it would be asking one section to satisfy another section's source.
# Measured 2027-01-01, before this exclusion existed: 120 checks green, then 197 checks with 37
# failures the moment a section naming all 28 captures was added, none of them about a number that
# section states. A check count that moves with mentions rather than with facts is the tell.
# Section anchor -> the gate that checks that section's numbers. A name here is a claim that another
# gate owns it, so the claim names its owner: scripts/check_section_ownership.py fails when a name has
# no section, when its owner does not exist, or when its owner is not a gate this repository runs. An
# ownership claim whose owner has gone is the same silent hole as a section nobody checks.
OWNERSHIP = {
    "compared": "scripts/check_compare_numbers.py",
}
OWNED_ELSEWHERE = tuple(OWNERSHIP)


def without(page: str, idents: tuple) -> str:
    """The page with the named sections blanked out, at equal length so offsets still hold."""
    for ident in idents:
        start = page.find('<section id="%s">' % ident)
        if start < 0:
            continue
        end = page.find("</section>", start)
        end = len(page) if end < 0 else end + len("</section>")
        page = page[:start] + " " * (end - start) + page[end:]
    return page


def pct(part: float, whole: float) -> str:
    return f"{100.0 * part / whole:.2f}%"


def main() -> int:
    page = without(page_text.read(PAGE), OWNED_ELSEWHERE)
    data = json.load(open(RESULTS, encoding="utf-8"))
    totals = data["totals"]
    caps = data["captures"]
    failures: list[str] = []
    checks = 0

    def want(text: str, why: str, where: str = None) -> None:
        nonlocal checks
        checks += 1
        if text not in (page if where is None else where):
            failures.append(f"page is missing {text!r} ({why})")

    # Corpus totals.
    want(f"<b>{totals['captures']} of {totals['captures']}</b>", "captures reconcile")
    want(f"<b>{totals['indicators_surfaced']} of {totals['indicators_observable']}</b>",
         "indicators surfaced")
    want(f"{totals['domains_surfaced']} domains and {totals['ips_surfaced']} IPs",
         "indicator split")
    want(f"<b>{totals['packets']:,}</b>", "packets in the measured corpus")

    # URL recall. Three claims, checked as three, because the page states them apart: a page
    # that collapsed them into a percentage would pass a single check and lose the point of
    # the measurement, so there is no percentage here to check.
    if not os.path.exists(URL_RECALL):
        failures.append("bench/url-recall.json is missing, so the page's URL figures have no "
                        "source (measure it with bench/measure.py --urls-out)")
    else:
        url = json.load(open(URL_RECALL, encoding="utf-8"))
        ut = url["totals"]
        env = url.get("environment", {})
        want(f"<b>{ut['host_in_capture']} of {ut['urls']}</b>",
             "published URLs whose host is in the capture")
        # Three claims, checked as three. The page states them inside the row's explanation
        # rather than in its result cell, because a result cell that carries three labelled
        # figures breaks mid-word at 390 (measured: "endpoin t-only"), and the labels are the
        # part that has to survive.
        want(f"<b>{ut['surfaced_in_parsed_section']}</b> by a parsed section",
             "published URLs named by a parsed section")
        want(f"<b>{ut['surfaced_as_flow_endpoint_only']}</b> only as a conversation endpoint",
             "published URLs listed only as a conversation endpoint")
        want(f"<b>{ut['not_named']}</b> nowhere",
             "published URLs the report never names")
        want(f"{ut['full_url_in_capture']} appear in it whole",
             "published URLs whose whole string is in the capture")
        # The path dimension, kept apart from the host for the same reason the naming kinds are:
        # a URL whose path the capture never showed is a different claim from one it showed.
        want(f"<b>{ut['root_path']}</b> are a root path",
             "published URLs whose path is / and whose host is the whole observable")
        want(f"<b>{ut['path_as_request']}</b> carry their path as a parsed request",
             "published URLs whose path a cleartext request carried")
        want(f"<b>{ut['path_in_body']}</b> inside a cleartext body",
             "published URLs whose path is written inside another cleartext payload")
        # The path figure is no longer printed: it is a property of the capture, not of the tool, so it
        # is stated as a boundary under Limits and the page must not carry it as a measurement. A removal
        # needs a check as much as an addition, or the number comes back the next time someone edits.
        checks += 1
        if "whose path the capture never shows" in page:
            failures.append("the page prints the URL path count as a figure again; it belongs in the "
                            "Limits boundary, not in the measurement table")
        # The box travels with the figures, so the page names the one the file records and
        # goes red when the file is re-measured elsewhere rather than keeping a stale claim.
        absent = "\0"  # a value no page can carry, so a missing field is a failure, not a pass
        want(env.get("cpu_model", absent), "the box the URL figures were measured on")
        want("one core, Python %s" % env.get("python", absent),
             "the core count and interpreter the URL figures were measured with")

    # Every capture reconciles, with no unexplained bytes.
    for cap in caps:
        checks += 1
        if cap["reconciled_delta"] != 0:
            failures.append(f"{cap['capture']}: reconciled_delta is {cap['reconciled_delta']}")

    # The coverage block: one real run, every class as a share of captured bytes.
    #
    # Scoped to the section that owns these numbers, not the whole page. A page may name the same
    # capture in more than one place - the comparison section added 2027-01-01 names all 28 - and a
    # checker that asks "is this capture anywhere in the document" then checks every capture's
    # coverage figures against a table that never claimed to carry them. Measured: 120 checks green
    # before that section existed, 197 checks and 37 failures after, and the failures were about
    # numbers the new section does not state. The count moving with mentions rather than with facts
    # was the tell.
    shown = [c for c in caps if c["capture"] in page]
    if not shown:
        failures.append("no capture named on the page matches a measured capture")
    for cap in shown:
        classes = cap["classes"]
        whole = sum(classes.values())
        checks += 1
        if whole != cap["bytes"]:
            failures.append(f"{cap['capture']}: classes sum to {whole}, bytes are {cap['bytes']}")
        checks += 1
        if cap["reconciled_delta"] != 0:
            failures.append(f"{cap['capture']}: byte accounting does not reconcile")
        want(f"{cap['packets']}", f"{cap['capture']}: packets")
        want(f"{cap['file_bytes'] / 1024:.1f} KB", f"{cap['capture']}: file size")
        for name in ("header", "inspected", "encrypted", "unread", "pending"):
            want(pct(classes[name], whole), f"{cap['capture']}: {name} share")

        # The page states two unread figures computed in different places, and says
        # so: the coverage block's own share and measure.py's gap_percent. Both are
        # checked, and so is the distance the page claims between them.
        want(f"{cap['gap_percent']:.2f}%", f"{cap['capture']}: gap_percent from measure.py")
        # The distance between the two unread figures belongs to the sentence that states it, which
        # names one capture. The first version carried its own copy of the answer as a window (0.3 to
        # 0.4 points) and applied it to every capture on the page, so it was wrong twice: it drifted
        # from the data (the page says 0.35, which is true for id1-cn and false for hao123, whose two
        # figures are 0.28 apart) and it asserted one capture's sentence against another's numbers.
        # It is checked once, below, against the capture the sentence names.

    # The sentence that states the distance between the two unread figures names the capture it is
    # about, so the number is checked against that capture and no other.
    statement = re.search(r"records ([\d.]+)% for the same capture.{0,200}?differ by ([\d.]+) points",
                          page, re.S)
    checks += 1
    if not statement:
        failures.append("the page no longer states the distance between the two unread figures")
    else:
        quoted, claimed = float(statement.group(1)), float(statement.group(2))
        owner = [c for c in caps if abs(c["gap_percent"] - quoted) < 0.005]
        checks += 1
        if not owner:
            failures.append(f"the page quotes {quoted:.2f}% as a measure.py figure and no capture has it")
        else:
            classes = owner[0]["classes"]
            drift = abs(100.0 * classes["unread"] / sum(classes.values()) - owner[0]["gap_percent"])
            checks += 1
            if abs(drift - claimed) > 0.005:
                failures.append(
                    f"{owner[0]['capture']}: the page says the two unread figures differ by "
                    f"{claimed:.2f} points, they differ by {drift:.2f}")

    # The two figures with no committed source are still published claims. They are
    # printed as unguarded, and they are also checked for presence: if one disappears
    # from the page, that is a change to what the page claims, not a gap closing.
    # Every number in the coverage fixture must be on the page, in the block.
    if not os.path.exists(COVERAGE):
        failures.append("the coverage fixture is missing: run bench/make_coverage_fixture.py")
    else:
        fixture = open(COVERAGE, encoding="utf-8").read()
        for token in ("9.71%", "46.46%", "0.00%", "43.83%", "42.86%", "0.62%", "0.35%",
                      "6.8 KB", "32.5 KB", "30.7 KB", "30.0 KB", "442 B", "252 B"):
            checks += 1
            if token not in fixture:
                failures.append(f"coverage fixture does not contain {token!r}")
            elif token not in page:
                failures.append(f"page does not carry {token!r} from the coverage fixture")
        checks += 1
        if "reconciled  yes" not in fixture:
            failures.append("coverage fixture does not report a reconciled capture")

    # The verdict split on the page must equal the verdicts recorded in the adjudication
    # table, and every entry there must carry its basis.
    import ast
    from collections import Counter
    tree = ast.parse(open(ADJUDICATION, encoding="utf-8").read())
    table = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "ADJUDICATION" for t in node.targets):
            table = ast.literal_eval(node.value)
    if table is None:
        failures.append("the adjudication table could not be read from bench/render_measurements.py")
    else:
        verdicts = Counter(v for entries in table.values() for _, v, _ in entries)
        basis_missing = [t for entries in table.values() for t, _, basis in entries if not basis.strip()]
        checks += 1
        if basis_missing:
            failures.append(f"{len(basis_missing)} adjudications carry no basis")
        want = (f"{verdicts['true positive']} &middot; {verdicts['false positive']} "
                f"&middot; {verdicts['undetermined']}")
        checks += 1
        if want not in page:
            failures.append(f"page states a different verdict split than the adjudication "
                            f"table: expected {want!r}")

    # The Modbus figures on the page must be the ones the committed run produced.
    if not os.path.exists(MODBUS_EVAL):
        failures.append("eval/modbus-write.json is missing: the page cites it for the Modbus numbers")
    else:
        mb = json.load(open(MODBUS_EVAL, encoding="utf-8"))
        writes = mb["summary"]["modbus_writes"]
        exceptions = sum(1 for e in mb["modbus"] if e["exception"])
        for token, why in (
                (f"{mb['capture']['packets']}-packet", "packet count"),
                (f"{mb['coverage']['classes']['inspected']['percent']:.2f}%", "inspected share"),
                (f"{writes} write{'s' if writes != 1 else ''}", "write count"),
                (f"{exceptions} exception{'s' if exceptions != 1 else ''}", "exception count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the Modbus run ({why})")
        checks += 1
        if not mb["coverage"]["reconciled"] or mb["capture"]["reconciliation_delta"] != 0:
            failures.append("the Modbus run does not reconcile, and the page says it does")

    # The S7 figures on the page must be the ones the committed run produced.
    if not os.path.exists(S7_EVAL):
        failures.append("eval/s7comm-download.json is missing: the page cites it for the S7 numbers")
    else:
        s7 = json.load(open(S7_EVAL, encoding="utf-8"))
        classes = s7["coverage"]["classes"]
        whole = sum(c["bytes"] for c in classes.values())
        checks += 1
        if not s7["coverage"]["reconciled"] or s7["capture"]["reconciliation_delta"] != 0:
            failures.append("the S7 run does not reconcile, and the page says it does")
        for token, why in ((f"{classes['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{s7['capture']['packets']}-packet", "packet count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the S7 run ({why})")
        highs = sum(1 for f in s7["findings"] if f["severity"] == "high")
        checks += 1
        if f"{highs} high findings" not in page:
            failures.append(f"page states a different high-finding count than the S7 run ({highs})")
        checks += 1
        if f"{s7['summary']['s7_downloads']} PDUs" not in " ".join(f["title"] for f in s7["findings"]):
            failures.append("the S7 run's download finding does not state its PDU count")

    # The industrial corpus: the page states a total over the OT captures, and the two
    # inspected shares it already quotes from the eval files must agree with the corpus
    # measurement. A drift here means the eval run and the corpus run describe different
    # files, which is the failure this pair of sources exists to catch.
    if not os.path.exists(INDUSTRIAL):
        failures.append("bench/results-industrial.json is missing: the page cites it for the "
                        "industrial corpus totals")
    else:
        ind = json.load(open(INDUSTRIAL, encoding="utf-8"))
        it = ind["totals"]
        checks += 1
        if not it["reconciled_all"]:
            failures.append("the industrial corpus does not reconcile, and the page says it does")
        findings_total = sum(len(c.get("findings", [])) for c in ind["captures"])
        for token, why in ((f"{it['captures']} captures", "capture count"),
                           (f"{it['packets']:,} packets", "packet count"),
                           (f"{it['bytes']:,} bytes", "byte count"),
                           (f"{findings_total} findings", "finding count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the industrial corpus ({why})")
        for cap in ind["captures"]:
            classes = cap["classes"]
            whole = sum(classes.values())
            checks += 1
            if whole != cap["bytes"] or cap["reconciled_delta"] != 0:
                failures.append(f"{cap['capture']}: the industrial corpus does not reconcile")
            # The page states a per-capture inspected share only where that share is a
            # statement about the parser. On an eight-packet capture most bytes are
            # Ethernet and IP headers, so the share measures the link layer, not the
            # protocol: those captures are on the page through their findings instead.
            if cap["packets"] < MIN_PACKETS_FOR_SHARE:
                continue
            share = pct(classes["inspected"], whole)
            checks += 1
            if share not in page:
                failures.append(f"page does not carry {share!r}, the inspected share the corpus "
                                f"measured for {cap['capture']}")

    # The IEC 104 figures on the page must be the ones the committed run produced.
    if not os.path.exists(IEC104_EVAL):
        failures.append("eval/iec104-interrogation.json is missing: the page cites it for the "
                        "IEC 104 numbers")
    else:
        iec = json.load(open(IEC104_EVAL, encoding="utf-8"))
        classes = iec["coverage"]["classes"]
        whole = sum(c["bytes"] for c in classes.values())
        checks += 1
        if not iec["coverage"]["reconciled"] or iec["capture"]["reconciliation_delta"] != 0:
            failures.append("the IEC 104 run does not reconcile, and the page says it does")
        commands = iec["summary"]["iec104_commands"]
        for token, why in ((f"{classes['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{iec['capture']['packets']}-packet", "packet count"),
                           (f"{commands} control-command activation"
                            f"{'' if commands == 1 else 's'}", "control command count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the IEC 104 run ({why})")
        checks += 1
        if iec["summary"]["iec104_apdus"] < 1:
            failures.append("the IEC 104 run parsed no APDUs")

    # The DNP3 figures on the page must be the ones the committed runs produced.
    for path in DNP3_EVALS:
        name = os.path.basename(path)
        if not os.path.exists(path):
            failures.append(f"eval/{name} is missing: the page cites it for the DNP3 numbers")
            continue
        run = json.load(open(path, encoding="utf-8"))
        checks += 1
        if not run["coverage"]["reconciled"] or run["capture"]["reconciliation_delta"] != 0:
            failures.append(f"the {name} run does not reconcile, and the page says it does")
        tokens = [(f"{run['capture']['packets']}-packet", "packet count")]
        operations = run["summary"]["dnp3_control_operations"]
        if operations:
            tokens.append((f"{operations} control operation frame"
                           f"{'' if operations == 1 else 's'}", "control operation count"))
        for token, why in tokens:
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from {name} ({why})")
    if os.path.exists(os.path.join(ROOT, "eval", "dnp3-select-operate.json")):
        so = json.load(open(os.path.join(ROOT, "eval", "dnp3-select-operate.json"), encoding="utf-8"))
        titles = " ".join(f["title"] for f in so["findings"])
        checks += 1
        if "SELECT THEN OPERATE" not in titles:
            failures.append("the DNP3 select/operate run does not name the two functions in order")
        checks += 1
        if "select-then-operate" not in page:
            failures.append("page no longer states the DNP3 select-then-operate result")
    if os.path.exists(os.path.join(ROOT, "eval", "dnp3-write.json")):
        wr = json.load(open(os.path.join(ROOT, "eval", "dnp3-write.json"), encoding="utf-8"))
        titles = " ".join(f["title"] for f in wr["findings"])
        checks += 1
        if "time and date" not in titles:
            failures.append("the DNP3 write run does not name the object group it wrote to")
        checks += 1
        if "time and date object" not in page:
            failures.append("page no longer states the DNP3 write result")

    # The BACnet figures on the page must be the ones the committed run produced.
    if not os.path.exists(BACNET_EVAL):
        failures.append("eval/bacnet-array-elements.json is missing: the page cites it for the "
                        "BACnet numbers")
    else:
        bac = json.load(open(BACNET_EVAL, encoding="utf-8"))
        classes = bac["coverage"]["classes"]
        checks += 1
        if not bac["coverage"]["reconciled"] or bac["capture"]["reconciliation_delta"] != 0:
            failures.append("the BACnet run does not reconcile, and the page says it does")
        services = {e.get("service_name") for e in bac["bacnet"]}
        for token, why in ((f"{classes['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{bac['capture']['packets']}-packet", "packet count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the BACnet run ({why})")
        for service in ("who-is", "i-am", "read property"):
            checks += 1
            if service not in services:
                failures.append(f"the BACnet run does not decode {service!r}")
            if service.lower() not in page.lower():
                failures.append(f"page does not name the BACnet service {service!r}")

    # The OPC UA figures on the page must be the ones the committed run produced.
    if not os.path.exists(OPCUA_EVAL):
        failures.append("eval/opcua-securitypolicy-none.json is missing: the page cites it for "
                        "the OPC UA numbers")
    else:
        opc = json.load(open(OPCUA_EVAL, encoding="utf-8"))
        oc = opc["coverage"]["classes"]
        checks += 1
        if not opc["coverage"]["reconciled"] or opc["capture"]["reconciliation_delta"] != 0:
            failures.append("the OPC UA run does not reconcile, and the page says it does")
        for token, why in ((f"{oc['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{opc['capture']['packets']}-packet", "packet count"),
                           (f"{opc['summary']['opcua_messages']} messages", "message count"),
                           (f"{opc['summary']['opcua_secure_channels']} secure channels",
                            "secure channel count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the OPC UA run ({why})")
        checks += 1
        if not any("SecurityPolicy None" in f["title"] for f in opc["findings"]):
            failures.append("the OPC UA run raises no SecurityPolicy None finding, and the page "
                            "says it does")
        checks += 1
        if "SecurityPolicy None" not in page:
            failures.append("page does not name the OPC UA SecurityPolicy None finding")
        # One finding covers every None-policy channel, because the run reports it once.
        # The page said "a high finding on each of the 4 channels" until 29 Dec, which
        # read as four high findings where the run has one. Keep the aggregate honest.
        checks += 1
        if "high finding on each" in page:
            failures.append("page claims one high finding per channel; the OPC UA run reports "
                            "a single finding for the None-policy channels")

    # The export command is a capability the page states; if it is dropped from the
    # code the sentence has to go too, so the page is checked for it.
    checks += 1
    if "sakshi export --format conn" not in page:
        failures.append("page no longer states the conn.log export")

    # The SMB figures on the page must be the ones the committed run produced.
    SMB_EVAL = os.path.join(ROOT, "eval", "smb2-session.json")
    if not os.path.exists(SMB_EVAL):
        failures.append("eval/smb2-session.json is missing: the page cites it for the SMB numbers")
    else:
        smb = json.load(open(SMB_EVAL, encoding="utf-8"))
        sc = smb["coverage"]["classes"]
        checks += 1
        if not smb["coverage"]["reconciled"] or smb["capture"]["reconciliation_delta"] != 0:
            failures.append("the SMB run does not reconcile, and the page says it does")
        for token, why in ((f"{sc['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{smb['capture']['packets']:,}-packet", "packet count"),
                           (f"{smb['summary']['smb_messages']} messages", "message count"),
                           (f"{smb['summary']['smb_shares']} shares", "share count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the SMB run ({why})")
        checks += 1
        if not any("SMB1 in use" in f["title"] for f in smb["findings"]):
            failures.append("the SMB run raises no SMB1 finding, and the page says it does")
        checks += 1
        if "SMB1 negotiate" not in page:
            failures.append("page no longer states the SMB1 finding")

    # The RDP figures on the page must be the ones the committed runs produced.
    RDP_TLS = os.path.join(ROOT, "eval", "rdp-to-tls.json")
    RDP_DOWN = os.path.join(ROOT, "eval", "rdp-downgrade.json")
    for path, why in ((RDP_TLS, "the TLS upgrade"), (RDP_DOWN, "the downgrade")):
        checks += 1
        if not os.path.exists(path):
            failures.append(f"eval/{os.path.basename(path)} is missing: the page cites it for {why}")
    if os.path.exists(RDP_TLS) and os.path.exists(RDP_DOWN):
        tls = json.load(open(RDP_TLS, encoding="utf-8"))
        down = json.load(open(RDP_DOWN, encoding="utf-8"))
        for run in (tls, down):
            checks += 1
            if not run["coverage"]["reconciled"] or run["capture"]["reconciliation_delta"] != 0:
                failures.append(f"{run['capture']['path']}: the RDP run does not reconcile")
        for token, why in ((f"{tls['coverage']['classes']['encrypted']['percent']:.2f}%",
                            "encrypted share of the TLS session"),
                           (f"{down['capture']['packets']}-packet", "downgrade packet count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the RDP runs ({why})")
        checks += 1
        if not any("standard RDP security" in f["title"] or "RDP without TLS" in f["title"]
                   for f in down["findings"]):
            failures.append("the RDP downgrade run raises no standard-security finding")
        checks += 1
        if "standard RDP security" not in page:
            failures.append("page no longer names standard RDP security")

    # The Kerberos figures on the page must be the ones the committed run produced.
    KRB_EVAL = os.path.join(ROOT, "eval", "kerberos-kinit.json")
    if not os.path.exists(KRB_EVAL):
        failures.append("eval/kerberos-kinit.json is missing: the page cites it for the Kerberos "
                        "numbers")
    else:
        krb = json.load(open(KRB_EVAL, encoding="utf-8"))
        kc = krb["coverage"]["classes"]
        checks += 1
        if not krb["coverage"]["reconciled"] or krb["capture"]["reconciliation_delta"] != 0:
            failures.append("the Kerberos run does not reconcile, and the page says it does")
        for token, why in ((f"{kc['inspected']['percent']:.2f}%", "inspected share"),
                           (f"{krb['capture']['packets']}-packet", "packet count"),
                           (f"{krb['summary']['kerberos_principals']} principals", "principal count"),
                           (f"{krb['summary']['kerberos_rc4']} requests", "RC4 request count")):
            checks += 1
            if token not in page:
                failures.append(f"page is missing {token!r} from the Kerberos run ({why})")
        checks += 1
        if not any("pre-authentication failed" in f["title"] for f in krb["findings"]):
            failures.append("the Kerberos run raises no pre-authentication finding")

    for what, tokens in UNGUARDED:
        for token in tokens:
            checks += 1
            if token not in page:
                failures.append(f"unguarded figure {what!r} is no longer on the page: {token!r}")

    for text in failures:
        print(f"FAIL {text}")
    if UNGUARDED:
        print("unguarded on this page (no committed source): "
              + "; ".join(what for what, _ in UNGUARDED))
    if failures:
        print(f"{len(failures)} of {checks} checks failed")
        return 1
    print(f"page numbers match the committed bench ({checks} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
