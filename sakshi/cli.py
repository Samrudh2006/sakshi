"""Command line interface: one command to run it anywhere Python runs."""

import argparse
import atexit
import json
import os
import sys
import tempfile

from . import __version__
from .analyzer import Analysis
from .detect import build_findings
from . import detect
from . import report
from .export import conn_tsv

SEV_LABEL = {"high": "HIGH", "medium": "MED ", "low": "LOW ", "info": "INFO"}

STDIN_TEMP = []


def _drop_stdin_temp():
    for path in STDIN_TEMP:
        try:
            os.unlink(path)
        except OSError:
            pass


atexit.register(_drop_stdin_temp)


def _materialise_stdin():
    """The capture on stdin, written to a temp file so the reader sees a whole file.

    A scan reads the whole capture: it reconciles every byte and reports what it could not
    read, which needs the end of the stream. So stdin is read to the end first, under the same
    ceiling the file reader applies, and the message that refuses a named pipe can point here.
    """
    from .capture import MAX_CAPTURE_BYTES
    data = sys.stdin.buffer.read(MAX_CAPTURE_BYTES + 1)
    if len(data) > MAX_CAPTURE_BYTES:
        raise ValueError("past the %.1f GiB a scan holds in memory" % (MAX_CAPTURE_BYTES / float(1 << 30)))
    handle = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
    with handle:
        handle.write(data)
    STDIN_TEMP.append(handle.name)
    return handle.name


def _source(path):
    """Where to read the capture from, and why not when stdin is too large."""
    if path != "-":
        return path, None
    try:
        return _materialise_stdin(), None
    except ValueError as exc:
        return None, "sakshi: stdin: %s" % exc


def _human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def scan(args):
    if args.max_seconds is not None and args.max_seconds < 0:
        print("sakshi: --max-seconds must be zero or more; zero means no limit", file=sys.stderr)
        return 2
    source, refusal = _source(args.capture)
    if refusal:
        print(refusal, file=sys.stderr)
        return 2
    if not os.path.exists(source):
        print("sakshi: no such file: %s" % args.capture, file=sys.stderr)
        return 2
    analysis = Analysis(source).run(max_seconds=args.max_seconds)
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
        empty_file = stats.packets == 0 and not stats.errors and not analysis.stopped_early
        if stats.errors or stats.trailing_bytes or empty_file or analysis.stopped_early:
            # A capture that ends inside a packet record reconciles - the tail is counted as
            # trailing bytes - so "every byte" is true and still misleading: the file was cut
            # off, and what is missing never reached the ledger. Say so on the console, which
            # is the surface most readers see.
            print("")
            print("  notes")
            if empty_file:
                print("    %-8s this file holds no packet records, so there is nothing to read"
                      % "note")
            for offset, reason, lost in stats.errors:
                print("    %-8s offset %-10d %s" % ("note", offset, reason))
            if stats.trailing_bytes:
                print("    %-8s %d byte(s) of this file could not be read as a record"
                      % ("note", stats.trailing_bytes))
            if analysis.stopped_early:
                # The flag stopped the read. Without this line the console reports a full
                # capture as "reconciled yes" and the reader never learns it was cut short.
                for note in analysis.notes:
                    print("    %-8s %s" % ("note", note))
        print("")
        if findings:
            print("  findings")
            for f in findings:
                print("    %s  %-72s %s" % (SEV_LABEL.get(f.severity, "????"), f.title[:72], f.id))
                # The same line the report carries, so the terminal and the console are not
                # showing a reader less than the HTML does. An indicator the title already names
                # is left out for the same reason it is left out there.
                fresh = [i for i in getattr(f, "indicators", None) or [] if i not in f.title]
                if fresh:
                    print("        also seen in this traffic: %s" % ", ".join(fresh))
        else:
            print("  findings    none (read the coverage line: unread traffic is where blind spots hide)")
        print("")

    if args.html:
        html_text = report.render_html(analysis, findings, redact=args.redact)
        # atomic-exempt: the user's own output path, not a tracked file
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(html_text)
        if not args.quiet:
            print("  report      %s" % os.path.abspath(args.html))
    if args.json:
        # atomic-exempt: the user's own output path, not a tracked file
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



def _finding_key(f):
    """A finding is the same finding across two captures when its id and the thing it
    is about match. The id alone is not enough: two captures both carry one
    "cleartext-http" finding for different hosts."""
    ev = f.evidence or {}
    subject = ev.get("host") or ev.get("qname") or ev.get("sni") or ev.get("indicator") or ""
    # The detector's own name for the finding, not the F01 display label: the label
    # is assigned after sorting, so two captures were compared finding-by-position
    # and a DNP3 control operation in one read as the same finding as a DNP3 write
    # in the other.
    return (getattr(f, "key", f.id), str(subject))


def _hosts(analysis):
    hosts = set()
    for msg in analysis.dns:
        name = (msg.get("qname") or "").rstrip(".").lower()
        if name:
            hosts.add(name)
    for rec in analysis.tls:
        sni = (rec.get("sni") or "").rstrip(".").lower()
        if sni:
            hosts.add(sni)
    for req in analysis.http:
        host = (req.get("host") or "").rstrip(".").lower()
        if host:
            hosts.add(host)
    return hosts


def diff(args):
    for path in (args.before, args.after):
        if not os.path.exists(path):
            print("sakshi: no such file: %s" % path, file=sys.stderr)
            return 2
    before = Analysis(args.before).run()
    after = Analysis(args.after).run()
    for path, analysis in ((args.before, before), (args.after, after)):
        if analysis.stats.format == "unknown":
            print("sakshi: %s: not a capture file" % path, file=sys.stderr)
            return 2

    fb = {_finding_key(f): f for f in build_findings(before)}
    fa = {_finding_key(f): f for f in build_findings(after)}
    new = [fa[k] for k in sorted(fa) if k not in fb]
    gone = [fb[k] for k in sorted(fb) if k not in fa]
    same = [fa[k] for k in sorted(fa) if k in fb]

    hb, ha = _hosts(before), _hosts(after)
    lb = before.ledger.to_dict(before.stats.packet_bytes)
    la = after.ledger.to_dict(after.stats.packet_bytes)

    def pct(led, cls, total):
        return 100.0 * led["classes"][cls]["bytes"] / max(1, total)

    print("sakshi diff  %s -> %s" % (os.path.basename(args.before), os.path.basename(args.after)))
    print("  findings    %d only in before, %d only in after, %d in both"
          % (len(gone), len(new), len(same)))
    for f in new:
        print("    + [%-6s] %s" % (f.severity, f.title))
    for f in gone:
        print("    - [%-6s] %s" % (f.severity, f.title))
    print("  hosts       %d before, %d after, %d added, %d gone"
          % (len(hb), len(ha), len(ha - hb), len(hb - ha)))
    for name in sorted(ha - hb)[:20]:
        print("    + %s" % name)
    for name in sorted(hb - ha)[:20]:
        print("    - %s" % name)
    print("  coverage    inspected %.2f%% -> %.2f%%, encrypted %.2f%% -> %.2f%%, unread %.2f%% -> %.2f%%"
          % (pct(lb, "inspected", before.stats.packet_bytes), pct(la, "inspected", after.stats.packet_bytes),
             pct(lb, "encrypted", before.stats.packet_bytes), pct(la, "encrypted", after.stats.packet_bytes),
             pct(lb, "unread", before.stats.packet_bytes), pct(la, "unread", after.stats.packet_bytes)))

    if args.json:
        payload = {
            "before": os.path.basename(args.before),
            "after": os.path.basename(args.after),
            "new": [f.as_dict() for f in new],
            "gone": [f.as_dict() for f in gone],
            "common": len(same),
            "hosts": {"added": sorted(ha - hb), "gone": sorted(hb - ha)},
        }
        # atomic-exempt: the user's own output path, not a tracked file
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")

    if args.fail_on:
        floor = detect.SEVERITY_ORDER[args.fail_on]
        if any(detect.SEVERITY_ORDER[f.severity] >= floor for f in new):
            return 1
    return 0


def export(args):
    if not os.path.exists(args.capture):
        print("sakshi: no such file: %s" % args.capture, file=sys.stderr)
        return 2
    analysis = Analysis(args.capture).run()
    if analysis.stats.format == "unknown":
        print("sakshi: %s: not a capture file" % args.capture, file=sys.stderr)
        return 2
    text = conn_tsv(analysis)
    if args.out:
        # atomic-exempt: the user's own output path, not a tracked file
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("sakshi export  %d flows -> %s" % (len(text.splitlines()) - 2, args.out))
    else:
        sys.stdout.write(text)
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
                        help="stop after this many seconds; unread traffic is reported "
                             "(0 means no limit)")
    p_scan.add_argument("--fail-on", choices=["high", "medium", "low", "info"], default=None,
                        help="exit 1 if a finding at or above this severity exists (for CI)")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="only write files")
    p_scan.set_defaults(func=scan)

    p_cov = sub.add_parser("coverage", help="show only the byte accounting for a capture")
    p_cov.add_argument("capture")
    p_cov.add_argument("--max-seconds", type=float, default=None)
    p_cov.set_defaults(func=coverage)

    p_diff = sub.add_parser("diff", help="compare two captures and say what changed")
    p_diff.add_argument("before", help="the earlier capture")
    p_diff.add_argument("after", help="the later capture")
    p_diff.add_argument("--json", default=None, help="write the difference as JSON here")
    p_diff.add_argument("--fail-on", choices=["high", "medium", "low", "info"], default=None,
                        help="exit 1 if the later capture has a new finding at or above this severity")
    p_diff.set_defaults(func=diff)

    p_exp = sub.add_parser("export", help="write what the capture said in a format another tool reads")
    p_exp.add_argument("capture", help="path to a .pcap or .pcapng file")
    p_exp.add_argument("--format", choices=["conn"], default="conn",
                       help="conn writes Zeek conn.log columns as TSV (default: conn)")
    p_exp.add_argument("-o", "--out", default=None, help="write here instead of stdout")
    p_exp.set_defaults(func=export)

    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
