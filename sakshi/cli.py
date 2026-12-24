"""Command line interface: one command to run it anywhere Python runs."""

import argparse
import json
import os
import sys

from . import __version__
from .analyzer import Analysis
from .detect import build_findings
from . import report

SEV_LABEL = {"high": "HIGH", "medium": "MED ", "low": "LOW ", "info": "INFO"}


def _human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def scan(args):
    if not os.path.exists(args.capture):
        print("sakshi: no such file: %s" % args.capture, file=sys.stderr)
        return 2
    analysis = Analysis(args.capture).run(max_seconds=args.max_seconds)
    stats = analysis.stats
    if stats.format == "unknown":
        reason = stats.errors[0][1] if stats.errors else "not a capture file"
        print("sakshi: %s: %s" % (args.capture, reason), file=sys.stderr)
        return 2
    findings = build_findings(analysis)
    led = analysis.ledger.to_dict(stats.packet_bytes)

    if not args.quiet:
        print("sakshi %s  %s" % (__version__, os.path.basename(args.capture)))
        print("  format      %s" % stats.format)
        print("  packets     %d in %s (%s captured)" % (stats.packets, _human(stats.file_size),
                                                        _human(stats.packet_bytes)))
        print("  parsed in   %.2fs" % analysis.duration_s)
        print("  flows       %d   streams %d   dns %d   tls %d   http %d"
              % (len(analysis.flows.flows), len(analysis.stream_records), len(analysis.dns),
                 len(analysis.tls), len(analysis.http)))
        print("  coverage    %.2f%% inspected, %.2f%% encrypted, %.2f%% unread, %.2f%% headers"
              % (100.0 * led["classes"]["inspected"]["bytes"] / max(1, stats.packet_bytes),
                 100.0 * led["classes"]["encrypted"]["bytes"] / max(1, stats.packet_bytes),
                 100.0 * led["classes"]["unread"]["bytes"] / max(1, stats.packet_bytes),
                 100.0 * led["classes"]["header"]["bytes"] / max(1, stats.packet_bytes)))
        delta = stats.reconciliation_delta()
        ok = delta == 0 and led["reconciled"]
        if analysis.stream_gap_bytes:
            print("  wire gaps   %d bytes missing from TCP streams (never in the capture)"
                  % analysis.stream_gap_bytes)
        print("  reconciled  %s" % ("yes, every byte" if ok else
                                    "NO: %d file bytes and %d packet bytes unaccounted"
                                    % (delta, stats.packet_bytes - analysis.ledger.classified)))
        print("")
        if findings:
            print("  findings")
            for f in findings:
                print("    %s  %-72s %s" % (SEV_LABEL.get(f.severity, "????"), f.title[:72], f.id))
        else:
            print("  findings    none (read the coverage line: unread traffic is where blind spots hide)")
        print("")

    if args.html:
        html_text = report.render_html(analysis, findings, redact=args.redact)
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_text)
        if not args.quiet:
            print("  report      %s" % os.path.abspath(args.html))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(report.render_json(analysis, findings, redact=args.redact))
        if not args.quiet:
            print("  json        %s" % os.path.abspath(args.json))

    if args.fail_on:
        threshold = {"high": 3, "medium": 2, "low": 1, "info": 0}[args.fail_on]
        worst = max([{"high": 3, "medium": 2, "low": 1, "info": 0}[f.severity] for f in findings] or [0])
        return 1 if worst >= threshold else 0
    return 0


def coverage(args):
    analysis = Analysis(args.capture).run(max_seconds=args.max_seconds)
    stats = analysis.stats
    led = analysis.ledger.to_dict(stats.packet_bytes)
    total = max(1, stats.packet_bytes)
    print("file        %s (%s, %s)" % (stats.path, stats.format, _human(stats.file_size)))
    print("packets     %d" % stats.packets)
    for cls in ("header", "inspected", "encrypted", "unread", "pending"):
        c = led["classes"].get(cls, {"bytes": 0})
        print("  %-10s %12s  %6.2f%%" % (cls, _human(c["bytes"]), 100.0 * c["bytes"] / total))
    print("reconciled  %s" % ("yes" if stats.reconciliation_delta() == 0
                              else "no, %d bytes unaccounted" % stats.reconciliation_delta()))
    print("")
    print("unread reasons")
    for r in led["reasons"]:
        if r["bytes"]:
            print("  %-34s %-11s %10s  %6.2f%%  x%d"
                  % (r["reason"], r["group"], _human(r["bytes"]), r["percent"], r["occurrences"]))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sakshi",
        description="A packet capture witness: findings that cite their packets, "
                    "and an honest account of what was not parsed.")
    parser.add_argument("--version", action="version", version="sakshi %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="analyse a capture and write a report")
    p_scan.add_argument("capture", help="path to a .pcap or .pcapng file")
    p_scan.add_argument("-o", "--html", default="sakshi-report.html",
                        help="write the single-page HTML report here (default: sakshi-report.html)")
    p_scan.add_argument("--json", default=None, help="also write machine-readable JSON here")
    p_scan.add_argument("--redact", action="store_true", help="mask recovered passwords")
    p_scan.add_argument("--max-seconds", type=float, default=None,
                        help="stop after this many seconds; unread traffic is reported")
    p_scan.add_argument("--fail-on", choices=["high", "medium", "low", "info"], default=None,
                        help="exit 1 if a finding at or above this severity exists (for CI)")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="only write files")
    p_scan.set_defaults(func=scan)

    p_cov = sub.add_parser("coverage", help="show only the byte accounting for a capture")
    p_cov.add_argument("capture")
    p_cov.add_argument("--max-seconds", type=float, default=None)
    p_cov.set_defaults(func=coverage)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
