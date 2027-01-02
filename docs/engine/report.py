"""Rendering: one self-contained HTML page, plus machine-readable JSON."""

import datetime
import html
import json

from . import __version__

SEVERITY_CLASS = {"high": "sev-high", "medium": "sev-med", "low": "sev-low", "info": "sev-info"}

CSS = """
:root{
/* sakshi: cyan and charcoal, the same family the page and the console use. Cool
   paper ground, charcoal ink, cyan where something happened. Severity keeps its
   own scale because a report has to rank findings: that is a scale, not decoration. */
--bg:#f4f7f8;--panel:#ffffff;--panel2:#eef3f5;--line:#d9e1e5;--text:#1b2226;
--dim:#66737c;--accent:#0f7c88;--accent-soft:#dcf0f2;
--high:#b03a2e;--med:#8a6a1f;--low:#3c6e7a;--info:#66737c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 80px}
header{display:flex;flex-wrap:wrap;gap:16px;align-items:baseline;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:22px}
h1{font-size:22px;margin:0;letter-spacing:.3px}
h1 span{color:var(--accent)}
.sub{color:var(--dim);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0 26px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.card .v{font-size:20px;font-weight:600;margin-top:4px}
h2{font-size:16px;margin:30px 0 10px;letter-spacing:.02em}
h2 .count{color:var(--dim);font-weight:400;font-size:13px}
.tw{max-width:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}
table{width:100%;border-collapse:collapse;font-size:13px}
.tw table{width:max-content;min-width:100%}
.tw th,.tw td{white-space:nowrap}
/* An evidence table scrolls inside its own box on a phone, which is the design: seven columns of
   sentences cannot fit 350px and the document must never scroll sideways. On a desktop there is
   room, and the same table scrolled anyway - measured on the 2026-12-10 report at 1440, finding
   F01's evidence table was 1242px inside a 1103px box, so the status column sat behind a scroll
   that a reader with a 1440 window has no reason to expect. Above the phone breakpoint the table
   now fits its box and the cells wrap; below it, it scrolls as before. */
@media (min-width:701px){
  .tw table:not(.files){width:100%;table-layout:fixed}
  .tw table:not(.files) th,.tw table:not(.files) td{white-space:normal;overflow-wrap:anywhere}
}
/* The file table is the one table that must fit a laptop without a horizontal scroller: nine
   columns could not, so the two hashes moved to a second line and the four scannable columns share
   the first. Fixed layout plus an ellipsis is what makes the url clip honestly instead of
   squeezing into a five-character column. */
.tw table.files{width:100%;min-width:0;table-layout:fixed}
.tw table.files th,.tw table.files td{overflow:hidden;text-overflow:ellipsis}
.tw table.files th.t,.tw table.files td.t{width:24%}
.tw table.files th.n,.tw table.files td.n{width:11%}
.tw table.files th.d,.tw table.files td.d{width:12%}
.tw table.files th.u,.tw table.files td.u{width:53%}
.tw table.files tr.f td{border-bottom:0;padding-bottom:2px}
/* The hash line never clips and never ellipsises: a hash that looks complete and is four
   characters short is worse than a clipped URL, because someone copies it and gets a wrong value.
   It wraps instead, at any width, so the whole value is always on screen. */
.tw table.files tr.h td{border-bottom:1px solid var(--line);padding-top:0;color:var(--dim);
  font-size:11px;white-space:normal;overflow-wrap:anywhere;text-overflow:clip;overflow:visible}
/* Below 700 px a 24/11/12/53 table has no meaning: it truncates every field and hides a hash.
   The same evidence becomes a stacked block - type and bytes, then direction and url, then the
   hashes wrapped in full - with each field labelled inline, because a clipped header is not a
   label. Nothing is dropped at this width; it is the same numbers laid out differently. */
.lbl{display:none}
.dg{display:inline-block;margin-right:14px}
.dg .short{display:none}
@media (max-width:700px){
  .tw table.files thead{display:none}
  .tw table.files,.tw table.files tbody,.tw table.files tr,.tw table.files td{display:block;width:auto}
  /* the percentage columns above are more specific than the reset, so they are reset by name */
  .tw table.files td.t,.tw table.files td.n,.tw table.files td.d,.tw table.files td.u{width:auto}
  .tw table.files tr.f td,.tw table.files tr.h td{border:0;padding:1px 0;white-space:normal;
    overflow:visible;text-overflow:clip}
  .tw table.files tr.f{border-bottom:0;padding:8px 0 0}
  .tw table.files tr.h{border-bottom:1px solid var(--line);padding-bottom:8px}
  .tw table.files tr.f td.t{font-weight:600}
  .tw table.files .lbl{display:inline;color:var(--dim);font-size:10.5px;text-transform:uppercase;
    letter-spacing:.06em;margin-right:6px}
  /* each digest is its own block, so a label can never land at the end of the other hash's line */
  .tw table.files .dg{display:block;margin-right:0}
  /* a whole digest is too long for a phone column: the short form with its length replaces it, and
     the whole value stays in the title, as a clipped url already does */
  .dg .full{display:none}
  .dg .short{display:inline}
}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em}
tr:hover td{background:var(--panel2)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.finding{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:8px;padding:14px 16px;margin:12px 0}
.finding.sev-high{border-left-color:var(--high)}
.finding.sev-med{border-left-color:var(--med)}
.finding.sev-low{border-left-color:var(--low)}
.finding h3{margin:0 0 6px;font-size:15px}
/* A finding carries hashes, urls and packet lists in mono. One unbreakable string inside a card
   was pushing the whole document sideways at 390: the card was 335 wide and the page 520. */
.finding,.finding *{min-width:0;overflow-wrap:anywhere}
.badge{display:inline-block;font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;padding:2px 7px;border-radius:999px;margin-right:8px;border:1px solid}
.sev-high .badge{color:var(--high);border-color:var(--high)}
.sev-med .badge{color:var(--med);border-color:var(--med)}
.sev-low .badge{color:var(--low);border-color:var(--low)}
.sev-info .badge{color:var(--info);border-color:var(--info)}
.finding p{margin:6px 0}
.why{color:var(--dim);font-size:13px}
.evidence{color:var(--dim);font-size:12.5px;margin-top:6px}
details{margin-top:8px}
summary{cursor:pointer;color:var(--accent);font-size:12.5px}
.banner{background:var(--accent-soft);border:1px solid #aebac1;color:var(--text);padding:10px 14px;border-radius:8px;margin:0 0 18px;font-size:13px}
.ok{color:var(--accent)}
.bad{color:var(--high)}
.bar{height:8px;background:#1b232e;border-radius:4px;overflow:hidden;display:flex;margin:8px 0 4px}
.bar div{height:100%}
.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--dim);font-size:12px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}
footer{margin-top:50px;border-top:1px solid var(--line);padding-top:14px;color:var(--dim);font-size:12px}
code{background:var(--panel2);padding:1px 5px;border-radius:4px;font-size:12px}
"""


def _e(value):
    return html.escape("" if value is None else str(value))


def _table(columns, rows, limit=200, redact=False):
    """The evidence table. With redact, a column of passwords is masked, not dropped.

    Dropping the column would hide that a credential was recovered at all, which is the
    finding; masking keeps the finding and removes the secret.
    """
    secret = {i for i, c in enumerate(columns) if str(c).lower() in ("password", "secret")}
    if not rows:
        return "<p class='why'>No rows.</p>"
    # A table with seven columns of sentences cannot fit a phone. The wrapper makes
    # the table scroll inside its own box so the document itself never scrolls
    # sideways, which is what a reader on a phone actually feels.
    out = ["<div class='tw'><table><thead><tr>"]
    for c in columns:
        out.append("<th>%s</th>" % _e(c))
    out.append("</tr></thead><tbody>")
    for row in rows[:limit]:
        out.append("<tr>")
        for index, cell in enumerate(row):
            if redact and index in secret:
                cell = _mask(cell)
            out.append("<td class='mono'>%s</td>" % _e(cell))
        out.append("</tr>")
    out.append("</tbody></table></div>")
    if len(rows) > limit:
        out.append("<p class='why'>Showing %d of %d rows.</p>" % (limit, len(rows)))
    return "".join(out)


UNIDENTIFIED_LABEL = "unidentified bytes"


def _digest(name, value):
    """A digest rendered with its own length, so a short one cannot pass for a whole one.

    A sha256 is 64 hex characters and an md5 is 32. If a record ever carries fewer, printing them
    quietly would produce a value that looks complete and is wrong when copied, which is worse than
    a visible error, so the length is stated instead.

    A whole digest is printed whole, and it wraps rather than clipping, because a hash that looks
    complete and is four characters short gets copied and used. At phone width a 64-character value
    cannot fit 350px, and wrapping it left four characters alone on the line below, which reads as a
    mistake rather than as a continuation. So below the phone breakpoint the line shows the first
    eight and last four characters with the length stated, and the whole value stays in the title
    attribute and in the JSON - the same rule the url column already follows for a clipped url.
    """
    text = value or ""
    want = {"sha256": 64, "md5": 32}.get(name, 0)
    if len(text) == want and all(c in "0123456789abcdef" for c in text):
        return ("%s <span class='full'>%s</span>"
                "<span class='short' title='%s'>%s&hellip;%s "
                "<span class='why'>%d characters, shortened</span></span>"
                % (name, _e(text), _e(text), _e(text[:8]), _e(text[-4:]), len(text)))
    return "%s <span class='why'>%d of %d characters, not a complete digest</span> %s" % (
        name, len(text), want, _e(text))


def file_table(files):
    """One row per file, in two lines: what a reader scans on top, the hashes underneath.

    Nine columns cannot fit a 1440 viewport when two of them are a 64-character and a 32-character
    hash, and nobody reads a hash down a table - they copy one. So the hashes move to a second line
    at full width, and type, bytes, direction and url share the first. The url takes what is left
    and clips with a real ellipsis, so a clipped value reads as clipped rather than as the value;
    the whole of it stays in the title attribute and in the JSON.
    """
    out = ["<div class='tw'><table class='files'><thead><tr>"
           "<th class='t'>type</th><th class='n'>bytes</th><th class='d'>direction</th>"
           "<th class='u'>url (declared, ~ from the request)</th></tr></thead><tbody>"]
    for f in files:
        mark = "~ " if f.get("url_source") == "inferred" else ""
        url = f.get("url") or ""
        out.append("<tr class='f'>"
                   "<td class='t mono'><span class='lbl'>type</span>%s</td>"
                   "<td class='n mono'><span class='lbl'>bytes</span>%s</td>"
                   "<td class='d mono'><span class='lbl'>direction</span>%s</td>"
                   "<td class='u mono' title='%s'><span class='lbl'>url</span>%s%s</td></tr>"
                   % (_e(f.get("kind") or UNIDENTIFIED_LABEL), f["size"], _e(f["direction"]),
                      _e(mark + url), _e(mark), _e(url)))
        out.append("<tr class='h'><td colspan='4' class='mono'>"
                   "<span class='dg'>%s</span><span class='dg'>%s</span></td></tr>"
                   % (_digest("sha256", f.get("sha256")), _digest("md5", f.get("md5"))))
    out.append("</tbody></table></div>")
    return "".join(out)


def files_summary(files):
    """The two directions, counted apart, with the kinds inside each.

    A body the server sent is a file carved from a response; a body the client sent is a request
    body captured. Merging them lets a capture full of exfiltration POSTs read as a tool that
    carved files it never saw a response for, so they are never added into one number here.
    """
    responses = [f for f in files if f.get("direction") != "upload"]
    bodies = [f for f in files if f.get("direction") == "upload"]

    def by_kind(items):
        counts = {}
        for item in items:
            key = item.get("kind") or UNIDENTIFIED_LABEL
            counts[key] = counts.get(key, 0) + 1
        return ", ".join("%d %s" % (count, kind)
                         for kind, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    parts = ["%d carved from responses" % len(responses)]
    if responses:
        parts[-1] += " (%s)" % by_kind(responses)
    parts.append("%d request %s captured" % (len(bodies), "body" if len(bodies) == 1 else "bodies"))
    if bodies:
        parts[-1] += " (%s)" % by_kind(bodies)
    return "; ".join(parts) + "."


def render_finding(f, redact=False):
    parts = ["<div class='finding %s'>" % SEVERITY_CLASS.get(f.severity, "sev-info")]
    parts.append("<h3><span class='badge'>%s</span>%s <span class='why'>%s</span></h3>"
                 % (_e(f.severity), _e(f.title), _e(f.id)))
    parts.append("<p>%s</p>" % _e(f.summary))
    parts.append("<p class='why'>%s</p>" % _e(f.why))
    ev = f.evidence or {}
    bits = []
    if ev.get("packets"):
        bits.append("packets: %s" % ", ".join(str(p) for p in ev["packets"][:25]))
    if ev.get("sha256"):
        bits.append("sha256: %s" % ev["sha256"])
    if ev.get("count") is not None:
        bits.append("count: %s" % ev["count"])
    if ev.get("cv") is not None:
        bits.append("CV: %s, mean interval: %ss" % (ev.get("cv"), ev.get("mean_interval")))
    if bits:
        parts.append("<div class='evidence'>%s</div>" % _e(" | ".join(bits)))
    # What the capture itself associates with this finding: names from DNS answers, TLS and HTTP
    # for the addresses the finding names. No inference, so no confidence to state. An indicator
    # the title already says is dropped from the line - repeating it under "also seen" tells a
    # reader nothing they have not just read.
    fresh = [i for i in getattr(f, "indicators", None) or [] if i not in f.title]
    if fresh:
        parts.append("<p class='why'>also seen in this traffic: %s</p>" % _e(", ".join(fresh)))
    if f.rows:
        parts.append("<details><summary>evidence table (%d rows)</summary>%s</details>"
                     % (len(f.rows), _table(f.columns, f.rows, redact=redact)))
    parts.append("</div>")
    return "".join(parts)


def render_html(analysis, findings, redact=False):
    stats = analysis.stats
    led = analysis.ledger.to_dict(stats.packet_bytes)
    classes = led["classes"]
    total = stats.packet_bytes or 1
    sev_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    def pct(n):
        return 100.0 * n / total

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = []
    out.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    out.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    out.append("<title>Sakshi report - %s</title>" % _e(stats.path.split("/")[-1]))
    out.append("<style>%s</style></head><body><div class='wrap'>" % CSS)
    out.append("<header><div><h1>sakshi <span>/</span> capture report</h1>"
               "<div class='sub'>%s &middot; %s &middot; generated %s &middot; sakshi %s</div></div>"
               "<div class='sub'>every finding cites its packets &middot; every byte accounted for</div></header>"
               % (_e(stats.path.split("/")[-1]), _e(stats.format), _e(now), _e(__version__)))

    if analysis.creds:
        # A flag that fixes a problem changes the message; it never deletes it. --redact used
        # to suppress this banner and leave the password in the table, so the report looked
        # safe and was not.
        if redact:
            out.append("<div class='banner'>This report masks the cleartext credentials recovered "
                       "from the capture. The capture file itself still holds them, so treat it as "
                       "sensitive.</div>")
        else:
            out.append("<div class='banner'>This report contains cleartext credentials recovered "
                       "from the capture. Treat the file as sensitive, or re-run with "
                       "<code>--redact</code> to mask them.</div>")

    out.append("<div class='grid'>")
    cards = [
        ("packets", "{:,}".format(stats.packets)),
        ("captured bytes", "{:,}".format(stats.packet_bytes)),
        ("duration", _duration(stats)),
        ("flows", "{:,}".format(len(analysis.flows.flows))),
        ("findings", "%d high / %d med / %d low" % (sev_counts["high"], sev_counts["medium"], sev_counts["low"])),
        ("uninspected", "%.1f%%" % pct(led["gap_bytes"])),
        ("encrypted", "%.1f%%" % pct(classes["encrypted"]["bytes"])),
        ("reconciled", "yes" if stats.reconciliation_delta() == 0 else "NO (%d B)" % stats.reconciliation_delta()),
    ]
    for k, v in cards:
        out.append("<div class='card'><div class='k'>%s</div><div class='v'>%s</div></div>" % (_e(k), _e(v)))
    out.append("</div>")

    # coverage
    out.append("<h2>Coverage <span class='count'>where every byte went</span></h2>")
    out.append("<div class='bar'>")
    for cls, color in (("header", "#334155"), ("inspected", "#5eead4"),
                       ("encrypted", "#60a5fa"), ("unread", "#f87171")):
        w = pct(classes.get(cls, {}).get("bytes", 0))
        if w > 0:
            out.append("<div style='width:%.3f%%;background:%s'></div>" % (w, color))
    out.append("</div><div class='legend'>")
    for cls, color in (("header", "#334155"), ("inspected", "#5eead4"),
                       ("encrypted", "#60a5fa"), ("unread", "#f87171")):
        out.append("<span><span class='dot' style='background:%s'></span>%s %.2f%% (%s B)</span>"
                   % (color, cls, pct(classes.get(cls, {}).get("bytes", 0)),
                      "{:,}".format(classes.get(cls, {}).get("bytes", 0))))
    out.append("</div>")
    delta = stats.reconciliation_delta()
    out.append("<p class='why'>File is %s bytes: %s container, %s packet, %s unread block, "
               "%s trailing. Reconciliation difference: <b class='%s'>%d B</b>. "
               "Snaplen cut %s wire bytes out of the file entirely; those are counted separately "
               "and never presented as inspected.</p>"
               % ("{:,}".format(stats.file_size), "{:,}".format(stats.container_bytes),
                  "{:,}".format(stats.packet_bytes), "{:,}".format(stats.unknown_block_bytes),
                  "{:,}".format(stats.trailing_bytes),
                  "ok" if delta == 0 else "bad", delta,
                  "{:,}".format(stats.missing_wire_bytes)))
    if analysis.stream_gap_bytes:
        out.append("<h2>Bytes the capture never held <span class='count'>%s</span></h2>"
                   % "{:,}".format(analysis.stream_gap_bytes))
        out.append("<p class='why'>These bytes were missing from TCP streams: the capture was cut "
                   "short, packets were lost before capture, or segments were reordered out of the "
                   "buffer. They are not counted as captured bytes and not counted as inspected.</p>")
        out.append(_table(["stream", "missing bytes", "first gaps"],
                          [[g["stream"], "{:,}".format(g["missing_bytes"]),
                            "; ".join("at %d +%d" % (pos, ln) for pos, ln in g["gaps"])]
                           for g in analysis.stream_gaps[:30]]))
    out.append("<h2>Unread reasons <span class='count'>gap = a blind spot, opaque = named and low concern</span></h2>")
    out.append(_table(["reason", "group", "bytes", "share", "occurrences", "examples"],
                      [[r["reason"], r["group"], "{:,}".format(r["bytes"]), "%.2f%%" % r["percent"],
                        r["occurrences"], "; ".join(r["examples"][:3])] for r in led["reasons"]], limit=40))
    if analysis.unread_streams:
        out.append("<h2>Streams no parser could read <span class='count'>%d</span></h2>"
                   % len(analysis.unread_streams))
        out.append(_table(["stream", "bytes c->s", "bytes s->c", "gaps (bytes)", "packets"],
                          [[s["key"], s["bytes_client"], s["bytes_server"], s["gap_bytes"],
                            ", ".join(str(p) for p in s["packets"][:6])]
                           for s in analysis.unread_streams[:50]], limit=50))
    if analysis.fragment_failures:
        out.append("<h2>Fragments that never reassembled <span class='count'>%d</span></h2>"
                   % len(analysis.fragment_failures))
        out.append(_table(["datagram", "bytes held", "fragments", "packets"],
                          [[f["key"], f["bytes"], f["fragments"],
                            ", ".join(str(p) for p in f["packets"][:8])]
                           for f in analysis.fragment_failures[:30]]))
    if stats.errors:
        out.append("<h2>Container problems</h2>")
        out.append(_table(["offset", "reason", "bytes lost"],
                          [[e["offset"], e["reason"], e["bytes"]] for e in stats.to_dict()["errors"]]))

    # findings
    out.append("<h2>Findings <span class='count'>ranked, highest first</span></h2>")
    if not findings:
        out.append("<p class='why'>No findings. That is a statement about this capture, not about "
                   "the world: read the coverage section above to see what the parser could not read.</p>")
    for f in findings:
        out.append(render_finding(f, redact=redact))

    # inventory
    out.append("<h2>Top talkers <span class='count'>by bytes</span></h2>")
    flows = sorted(analysis.flows.flows.values(), key=lambda fl: -fl.bytes)[:25]
    out.append(_table(["source", "destination", "proto", "packets", "bytes", "duration (s)"],
                      [["%s:%s" % (f.src, f.sport), "%s:%s" % (f.dst, f.dport), f.proto,
                        f.packets, "{:,}".format(f.bytes), "%.2f" % max(0, f.last_ts - f.first_ts)]
                       for f in flows]))

    if analysis.modbus:
        writes = sum(1 for e in analysis.modbus if e["kind"] == "write")
        out.append("<h2>Modbus/TCP <span class='count'>%d PDUs, %d write%s</span></h2>"
                   % (len(analysis.modbus), writes, "" if writes == 1 else "s"))
        out.append("<p class='note'>Modbus carries no authentication: a write to a register is a "
                   "setpoint change, and the capture cannot say who sent it. Reads are listed with "
                   "the writes so the write is read in the context it happened in.</p>")
        rows = []
        for e in analysis.modbus[:400]:
            rows.append([e["src"], e["dst"], str(e["unit"]), str(e["function"]), e["name"],
                         str(e.get("address") or ""), str(e.get("value") or ""),
                         e["kind"], str(e.get("packet", ""))])
        out.append(_table(["client", "server", "unit", "function", "operation", "address",
                           "value", "kind", "packet"], rows, limit=80))

    if analysis.iec104:
        commands = sum(1 for e in analysis.iec104 if e.get("command") and e.get("cause") == 6)
        out.append("<h2>IEC 60870-5-104 <span class='count'>%d APDUs, %d control command%s</span></h2>"
                   % (len(analysis.iec104), commands, "" if commands == 1 else "s"))
        out.append("<p class='note'>A utility control channel: measurements one way, commands the "
                   "other, with no authentication in the protocol. The common address names the "
                   "station and the object address names the point, so a command can be read as the "
                   "specific breaker or setpoint it moved.</p>")
        rows = []
        for e in analysis.iec104[:400]:
            rows.append([e["src"], e["dst"], e["direction"], e["format"],
                         e.get("type_name") or e.get("u_function") or "",
                         e.get("cause_name") or "", str(e.get("common_address") or ""),
                         str(e.get("ioa") if e.get("ioa") is not None else ""),
                         str(e.get("value") if e.get("value") is not None else ""),
                         str(e.get("packet", ""))])
        out.append(_table(["client", "server", "dir", "format", "type", "cause", "common address",
                           "object address", "value", "packet"], rows, limit=80))

    if analysis.opcua:
        opens = [e for e in analysis.opcua if e.get("security_policy")]
        none_policy = sum(1 for e in opens if e.get("security_policy_none"))
        out.append("<h2>OPC UA <span class='count'>%d messages, %d secure channel%s, %d with "
                   "SecurityPolicy None</span></h2>"
                   % (len(analysis.opcua), len(opens), "" if len(opens) == 1 else "s", none_policy))
        out.append("<p class='note'>A plant's supervisory traffic. The framing and the security "
                   "header are read here; the service payload is not, and the report says which "
                   "policy the session got, because that is the part a capture can state without a "
                   "key.</p>")
        rows = []
        for e in analysis.opcua[:400]:
            rows.append([e["src"], e["dst"], e["type_name"], e["chunk"], str(e["size"]),
                         str(e.get("secure_channel_id") if e.get("secure_channel_id") is not None else ""),
                         e.get("security_policy") or "",
                         str(e.get("request_id") if e.get("request_id") is not None else ""),
                         str(e.get("packet", ""))])
        out.append(_table(["client", "server", "message", "chunk", "bytes", "channel",
                           "security policy", "request", "packet"], rows, limit=80))

    if analysis.kerberos:
        errors = [e for e in analysis.kerberos if e["kind_name"] == "KRB-ERROR"]
        realms = sorted({e.get("realm") for e in analysis.kerberos if e.get("realm")})
        out.append("<h2>Kerberos <span class='count'>%d message%s, %d error%s, realm %s</span></h2>"
                   % (len(analysis.kerberos), "" if len(analysis.kerberos) == 1 else "s",
                      len(errors), "" if len(errors) == 1 else "s",
                      ", ".join(realms) or "unknown"))
        out.append("<p class='note'>Active Directory authentication. The KDC answers in the "
                   "clear, so the request, the principal, the service it asked for, the "
                   "encryption types offered and the error code are all read here.</p>")
        rows = []
        for e in analysis.kerberos[:400]:
            rows.append([e["src"], e["dst"], e["transport"], e["kind_name"],
                         (e.get("client") or {}).get("name") or "",
                         (e.get("server") or {}).get("name") or "",
                         ", ".join(e.get("etype_names") or []), e.get("error_name") or "",
                         str(e.get("packet", ""))])
        out.append(_table(["client", "kdc", "transport", "message", "principal", "service",
                           "encryption types", "error", "packet"], rows, limit=80))

    if analysis.rdp:
        requests = [e for e in analysis.rdp if e["x224"] == "connection request"]
        accounts = sorted({e["account"] for e in requests if e.get("account")})
        out.append("<h2>RDP <span class='count'>%d connection request%s, %d account%s "
                   "offered</span></h2>"
                   % (len(requests), "" if len(requests) == 1 else "s", len(accounts),
                      "" if len(accounts) == 1 else "s"))
        out.append("<p class='note'>Remote desktop. The X.224 exchange is read: the account the "
                   "client offers in its cookie, and the security it asks for. Once TLS or "
                   "CredSSP is negotiated the session is encrypted by design and its bytes are "
                   "counted as encrypted, not as a gap.</p>")
        rows = []
        for e in analysis.rdp[:400]:
            rows.append([e["src"], e["dst"], e["x224"], e.get("account") or "",
                         e.get("negotiation") or "", ", ".join(e["protocols"] or []),
                         str(e.get("packet", ""))])
        out.append(_table(["client", "server", "message", "account offered", "negotiation",
                           "protocols", "packet"], rows, limit=80))

    if analysis.smb:
        protocols = {}
        for e in analysis.smb:
            protocols[e["protocol"]] = protocols.get(e["protocol"], 0) + 1
        users = sorted({"%s\\%s" % (e.get("ntlm_domain") or ".", e["ntlm_user"])
                        for e in analysis.smb if e.get("ntlm_user")})
        shares = sorted({e["share"] for e in analysis.smb if e.get("share")})
        dialects = sorted({d for e in analysis.smb for d in (e.get("dialects") or [])})
        out.append("<h2>SMB <span class='count'>%d messages, %d share%s, %d account%s</span></h2>"
                   % (len(analysis.smb), len(shares), "" if len(shares) == 1 else "s",
                      len(users), "" if len(users) == 1 else "s"))
        out.append("<p class='note'>File sharing, which is where lateral movement and ransomware "
                   "show up first. The session is read to the account that authenticated, the "
                   "share that was opened and the file that was created; the file's contents are "
                   "not reassembled, and the report does not pretend otherwise. Dialects seen: %s."
                   % (", ".join(dialects) or "none") + "</p>")
        rows = []
        for e in analysis.smb[:400]:
            rows.append([e["src"], e["dst"], e["protocol"], e["command_name"],
                         "response" if e["response"] else "request",
                         e.get("share") or "", e.get("path") or "",
                         e.get("ntlm_user") or "", str(e.get("packet", ""))])
        out.append(_table(["client", "server", "protocol", "command", "dir", "share", "file",
                           "user", "packet"], rows, limit=80))

    if analysis.bacnet:
        writes = sum(1 for e in analysis.bacnet if e.get("write"))
        out.append("<h2>BACnet/IP <span class='count'>%d datagrams, %d write%s</span></h2>"
                   % (len(analysis.bacnet), writes, "" if writes == 1 else "s"))
        out.append("<p class='note'>Building automation: HVAC, access control, lighting. A "
                   "WriteProperty moves a setpoint or a relay, and the base standard carries no "
                   "authentication. The service data is tagged, so the object a request names is "
                   "read from its tag rather than from a fixed offset.</p>")
        rows = []
        for e in analysis.bacnet[:400]:
            obj = e.get("object") or {}
            rows.append([e["src"], e["dst"], e.get("bvlc_name") or "",
                         e.get("pdu_type") or "", e.get("service_name") or "",
                         ("%s %s" % (obj.get("type_name"), obj.get("instance"))) if obj else "",
                         str(e.get("packet", ""))])
        out.append(_table(["host", "device", "bvll", "pdu", "service", "object", "packet"],
                          rows, limit=80))

    if analysis.dnp3:
        ops = sum(1 for e in analysis.dnp3 if e.get("control_operation"))
        out.append("<h2>DNP3 <span class='count'>%d frames, %d control operation%s</span></h2>"
                   % (len(analysis.dnp3), ops, "" if ops == 1 else "s"))
        out.append("<p class='note'>A utility master and the outstations in its substations. The "
                   "link layer carries a CRC over the header and over every 16-byte block, and those "
                   "CRCs are checked here: a frame that fails one is left unread and named rather "
                   "than parsed. The function code and object group name what a command did.</p>")
        rows = []
        for e in analysis.dnp3[:400]:
            rows.append([e["src"], e["dst"], e["link_direction"], str(e["source"]),
                         str(e["destination"]), e.get("app_function_name") or "",
                         ", ".join(e.get("object_names") or []), str(e.get("packet", ""))])
        out.append(_table(["host", "peer", "link direction", "source", "destination", "function",
                           "objects", "packet"], rows, limit=80))

    if analysis.s7:
        downloads = sum(1 for e in analysis.s7
                        if e["service"] in ("request download", "download block", "download ended"))
        writes = sum(1 for e in analysis.s7 if e["service"] == "write var")
        out.append("<h2>S7comm <span class='count'>%d PDUs, %d download%s, %d write%s</span></h2>"
                   % (len(analysis.s7), downloads, "" if downloads == 1 else "s",
                      writes, "" if writes == 1 else "s"))
        out.append("<p class='note'>S7 control traffic is clear text: a block download replaces the "
                   "logic the PLC runs, a PLC control stops or starts it, and a Write Var moves a "
                   "value the process reads. The area, the data block and the address are listed so "
                   "a write can be read as the specific object it touched.</p>")
        rows = []
        for e in analysis.s7[:400]:
            detail = ""
            if e.get("items"):
                detail = ", ".join("%s%s @%d x%d" % (i["area"],
                                                     i["db"] if i["area"] in ("DB", "DI") else "",
                                                     i["address"], i["length"]) for i in e["items"])
            elif e.get("pi_service"):
                detail = "%s (%s)" % (e["pi_service"], e.get("pi_meaning") or "no gloss")
            elif e.get("userdata"):
                detail = "%s / %s" % (e["userdata"]["group_name"], e["userdata"]["subfunction_name"])
            elif e.get("param_text"):
                detail = e["param_text"]
            rows.append([e["src"], e["dst"], e["direction"], e["pdu"],
                         e.get("service") or "", detail, str(e.get("packet", ""))])
        out.append(_table(["client", "server", "direction", "PDU", "service", "target or detail",
                           "packet"], rows, limit=80))

    if analysis.dns:
        out.append("<h2>DNS queries <span class='count'>%d messages</span></h2>" % len(analysis.dns))
        rows = []
        for msg in analysis.dns[:400]:
            for q in msg["questions"]:
                rows.append([q["name"], q["type"], msg["src"], msg["dst"],
                             str(msg.get("packet", "")), "response" if msg["is_response"] else "query"])
        out.append(_table(["name", "type", "client", "server", "packet", "kind"], rows, limit=60))

    if analysis.tls:
        out.append("<h2>TLS sessions <span class='count'>%d</span></h2>" % len(analysis.tls))
        rows = []
        for s in analysis.tls[:400]:
            cert = (s.get("certs") or [{}])[0] if s.get("certs") else {}
            rows.append([s.get("sni") or "(no SNI)", "%s:%s" % (s.get("dst", ""), s.get("dport", "")),
                         s.get("version") or "", s.get("ja3") or "",
                         cert.get("subject") or "", str(s.get("appdata_bytes", 0))])
        out.append(_table(["server name", "destination", "version", "ja3", "certificate subject",
                           "app data bytes"], rows, limit=60))

    if analysis.http:
        out.append("<h2>HTTP requests <span class='count'>%d</span></h2>" % len(analysis.http))
        paired = [h for h in analysis.http if h.get("paired")]
        carved = [h for h in analysis.http if h.get("carved")]
        unanswered = len(analysis.http) - len(paired)
        out.append("<p class='why'>%d of %d request(s) are paired with the answer that came back on "
                   "the same connection, in order; %d %s never answered in the capture. A status and "
                   "a body size belong to the request that asked, so a request is never left saying "
                   "nothing about what came back. %d answer(s) carried a body at or above the "
                   "64-byte carve floor and are listed as files; %d carried a smaller body, which is "
                   "reported here as a size and not as a file.</p>"
                   % (len(paired), len(analysis.http), unanswered,
                      "was" if unanswered == 1 else "were", len(carved),
                      len([h for h in paired
                           if (h.get("response_body_bytes") or 0) and not h.get("carved")])))
        out.append(_table(["method", "host", "target", "answer", "type", "asked", "answered", "client"],
                          [[h["method"], h.get("host") or "", h["target"],
                            h.get("status") if h.get("paired") else "no answer",
                            (h.get("content_type") or "")[:40],
                            h["body_length"],
                            h.get("response_body_bytes") if h.get("paired") else "",
                            h["src"]] for h in analysis.http[:400]], limit=60))

    if analysis.files:
        out.append("<h2>Files carved <span class='count'>%d</span></h2>" % len(analysis.files))
        out.append("<p class='why'>%s</p>" % _e(files_summary(analysis.files)))
        # A capture carrying an infostealer produces one body per beacon: 175 rows in a report
        # is a list nobody reads, and the count is the finding. So the summary above accounts for
        # every file, and the table shows the largest ones with the remainder stated as a number.
        shown = sorted(analysis.files, key=lambda f: f["size"], reverse=True)[:40]
        inferred = sum(1 for f in shown if f.get("url_source") == "inferred")
        out.append(file_table(shown))
        if inferred:
            out.append("<p class='why'>%d of the %d rows above carry ~ : the response named no URL "
                       "of its own, so the value is the host and path the client asked for. The two "
                       "are not mixed without the mark.</p>" % (inferred, len(shown)))
        if len(analysis.files) > len(shown):
            rest = analysis.files
            rest = [f for f in rest if f not in shown]
            rest_resp = sum(1 for f in rest if f.get("direction") != "upload")
            rest_body = len(rest) - rest_resp
            out.append("<p class='why'>%d more not listed: %d carved from responses, %d request "
                       "bodies, the smallest %d bytes. Every one of them is counted above and in the "
                       "JSON.</p>"
                       % (len(rest), rest_resp, rest_body,
                          min((f["size"] for f in rest), default=0)))

    out.append("<footer>Sakshi %s &middot; %d packets &middot; parsed in %.2fs &middot; "
               "method: docs/METHOD.md &middot; a finding is a claim with packets behind it; "
               "anything the parser could not read is listed above as unread.</footer>"
               % (_e(__version__), stats.packets, analysis.duration_s))
    out.append("</div></body></html>")
    return "".join(out)


def _duration(stats):
    if stats.first_ts is None or stats.last_ts is None:
        return "0s"
    seconds = max(0.0, stats.last_ts - stats.first_ts)
    if seconds < 90:
        return "%.1fs" % seconds
    if seconds < 5400:
        return "%.1f min" % (seconds / 60)
    return "%.1f h" % (seconds / 3600)


def render_json(analysis, findings, redact=False):
    stats = analysis.stats.to_dict()
    payload = {
        "tool": "sakshi",
        "version": __version__,
        "capture": stats,
        "coverage": analysis.ledger.to_dict(analysis.stats.packet_bytes),
        "findings": [f.as_dict() for f in findings],
        "summary": {
            "packets": analysis.stats.packets,
            "packet_bytes": analysis.stats.packet_bytes,
            "duration_seconds": round(analysis.duration_s, 3),
            "flows": len(analysis.flows.flows),
            "streams": len(analysis.stream_records),
            "dns_messages": len(analysis.dns),
            "tls_sessions": len(analysis.tls),
            "http_requests": len(analysis.http),
            "files": len(analysis.files),
            "credentials": len(analysis.creds),
            "modbus_pdus": len(analysis.modbus),
            "modbus_writes": sum(1 for e in analysis.modbus if e["kind"] == "write"),
            "s7_pdus": len(analysis.s7),
            "s7_downloads": sum(1 for e in analysis.s7
                                if e["service"] in ("request download", "download block",
                                                    "download ended")),
            "s7_writes": sum(1 for e in analysis.s7 if e["service"] == "write var"),
            "iec104_apdus": len(analysis.iec104),
            "iec104_commands": sum(1 for e in analysis.iec104
                                   if e.get("command") and e.get("cause") == 6),
            "dnp3_frames": len(analysis.dnp3),
            "dnp3_control_operations": sum(1 for e in analysis.dnp3 if e.get("control_operation")),
            "dnp3_crc_errors": sum(e.get("crc_errors") or 0 for e in analysis.dnp3),
            "bacnet_datagrams": len(analysis.bacnet),
            "bacnet_writes": sum(1 for e in analysis.bacnet if e.get("write")),
            "opcua_messages": len(analysis.opcua),
            "opcua_secure_channels": sum(1 for e in analysis.opcua if e.get("security_policy")),
            "opcua_none_policy": sum(1 for e in analysis.opcua
                                     if e.get("security_policy_none")),
            "smb_messages": len(analysis.smb),
            "smb_smb1_messages": sum(1 for e in analysis.smb if e["protocol"] == "SMB1"),
            "smb_shares": len({e["share"] for e in analysis.smb if e.get("share")}),
            "smb_accounts": len({e["ntlm_user"] for e in analysis.smb if e.get("ntlm_user")}),
            "smb_ntlmv1": sum(1 for e in analysis.smb if e.get("ntlm_v1")),
            "rdp_connection_requests": sum(1 for e in analysis.rdp
                                           if e["x224"] == "connection request"),
            "rdp_accounts_offered": len({e["account"] for e in analysis.rdp if e.get("account")}),
            "rdp_standard_security": sum(1 for e in analysis.rdp
                                         if "standard RDP security" in (e["protocols"] or [])),
            "kerberos_messages": len(analysis.kerberos),
            "kerberos_realms": len({e["realm"] for e in analysis.kerberos if e.get("realm")}),
            "kerberos_principals": len({(e.get("client") or {}).get("name")
                                        for e in analysis.kerberos
                                        if (e.get("client") or {}).get("name")}),
            "kerberos_errors": sum(1 for e in analysis.kerberos
                                   if e["kind_name"] == "KRB-ERROR"),
            "kerberos_rc4": sum(1 for e in analysis.kerberos if 23 in (e.get("etypes") or [])),
        },
        "notes": analysis.notes,
        "flows": [f.as_dict() for f in sorted(analysis.flows.flows.values(),
                                             key=lambda x: -x.bytes)[:500]],
        "dns": [{"ts": m["ts"], "src": m["src"], "dst": m["dst"],
                 "questions": m["questions"], "answers": m["answers"],
                 "rcode": m["rcode"], "packet": m.get("packet")} for m in analysis.dns[:2000]],
        "tls": [dict([(k, v) for k, v in s.items() if k != "certs"],
                     cert_count=len(s.get("certs") or [])) for s in analysis.tls[:1000]],
        "http": analysis.http[:1000],
        "files": analysis.files[:1000],
        "modbus": analysis.modbus[:2000],
        "s7": analysis.s7[:2000],
        "iec104": analysis.iec104[:2000],
        "dnp3": analysis.dnp3[:2000],
        "bacnet": analysis.bacnet[:2000],
        "opcua": analysis.opcua[:2000],
        "smb": analysis.smb[:2000],
        "rdp": analysis.rdp[:2000],
        "kerberos": analysis.kerberos[:2000],
        "streams": analysis.stream_records[:1000],
    }
    if redact:
        for f in payload["findings"]:
            for row in f["rows"]:
                if len(row) >= 5 and f["id"].startswith("F") and "password" in [c.lower() for c in f["columns"]]:
                    row[4] = _mask(row[4])
        payload["credentials"] = []
    else:
        payload["credentials"] = analysis.creds[:200]
    return json.dumps(payload, indent=2, default=str)


MASK_STARS = 5


def _mask(value):
    """A fixed-width mask: first and last character, five stars between them, always.

    The star count used to equal the password's length, which handed a reader of a shared
    report the length of the credential for free. The first and last character are kept on
    purpose - they let someone recognise which credential this is - and the width says nothing.
    """
    value = "" if value is None else str(value)
    if len(value) <= 2:
        return "*" * (MASK_STARS - 2)
    return value[0] + "*" * MASK_STARS + value[-1]
