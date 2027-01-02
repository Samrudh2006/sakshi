"""Tests run against real captures kept in tests/fixtures.

The fixtures are real traffic: two whole captures and one 1500-packet slice of
a malware capture. Nothing here is synthetic traffic, because the accounting
claims are about real packets.
"""

import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from sakshi import capture, detect, ledger as L, proto, report  # noqa: E402
from sakshi.analyzer import Analysis  # noqa: E402
from sakshi.cli import main as cli_main  # noqa: E402
from sakshi.export import FIELDS, conn_rows, conn_state, conn_tsv  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
MIXED = os.path.join(FIXTURES, "mixed-http-tls-dns.pcap")
HTTP = os.path.join(FIXTURES, "http-injection.pcap")
C2 = os.path.join(FIXTURES, "unknown-c2.pcap")
ALL = [MIXED, HTTP, C2]


def write_pcapng(src, dst):
    """Re-wrap a pcap's packets as pcapng (container change only)."""
    data = open(src, "rb").read()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    out = bytearray()

    def block(btype, body):
        total = 12 + len(body) + ((4 - len(body) % 4) % 4)
        pad = b"\x00" * ((4 - len(body) % 4) % 4)
        return (struct.pack("<II", btype, total) + body + pad + struct.pack("<I", total))

    out += block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(0x00000001, struct.pack("<HHI", linktype, 0, 262144) + struct.pack("<HH", 0, 0))
    pos = 24
    while pos + 16 <= len(data):
        ts, frac, caplen, origlen = struct.unpack(endian + "IIII", data[pos:pos + 16])
        body = data[pos + 16:pos + 16 + caplen]
        pos += 16 + caplen
        out += block(0x00000006, struct.pack("<IIIII", 0, ts, frac, caplen, origlen) + body)
    open(dst, "wb").write(bytes(out))


class TestCapture(unittest.TestCase):
    def test_pcap_reconciles(self):
        for path in ALL:
            stats = capture.CaptureStats(path, os.path.getsize(path))
            count = sum(1 for _ in capture.read_capture(path, stats))
            self.assertEqual(count, stats.packets)
            self.assertEqual(stats.reconciliation_delta(), 0, path)

    def test_pcapng_same_packets(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "rewrapped.pcapng")
            write_pcapng(MIXED, dst)
            pcap_stats = capture.CaptureStats(MIXED, os.path.getsize(MIXED))
            n_pcap = sum(1 for _ in capture.read_capture(MIXED, pcap_stats))
            ng_stats = capture.CaptureStats(dst, os.path.getsize(dst))
            n_ng = sum(1 for _ in capture.read_capture(dst, ng_stats))
            self.assertEqual(n_pcap, n_ng)
            self.assertEqual(ng_stats.format, "pcapng")
            self.assertEqual(ng_stats.reconciliation_delta(), 0)


class TestAccounting(unittest.TestCase):
    def test_every_byte_lands_somewhere(self):
        for path in ALL:
            a = Analysis(path).run()
            led = a.ledger
            self.assertEqual(led.counts[L.PENDING], 0, "%s left bytes parked" % path)
            self.assertEqual(led.classified, a.stats.packet_bytes, path)
            self.assertEqual(a.stats.reconciliation_delta(), 0, path)
            for reason, value in led.reasons.items():
                self.assertGreaterEqual(value, 0, reason)

    def test_unread_has_reasons(self):
        a = Analysis(C2).run()
        self.assertGreater(a.ledger.gap_bytes(), 0)
        reasons = [r for r in a.ledger.to_dict(a.stats.packet_bytes)["reasons"] if r["bytes"]]
        self.assertTrue(reasons)
        for r in reasons:
            self.assertIn(r["group"], ("gap", "opaque", "unclassified"))

    def test_missing_bytes_are_not_inspected(self):
        a = Analysis(HTTP).run()
        self.assertGreater(a.stream_gap_bytes, 0)
        self.assertNotIn(a.stream_gap_bytes, a.ledger.counts.values())


class TestProtocols(unittest.TestCase):
    def test_dns_names_parsed(self):
        a = Analysis(MIXED).run()
        self.assertGreater(len(a.dns), 20)
        names = [q["name"] for m in a.dns for q in m["questions"]]
        self.assertTrue(any("freeprosoftzs" in n for n in names))

    def test_tls_sni_and_ja3(self):
        a = Analysis(MIXED).run()
        self.assertGreater(len(a.tls), 10)
        snis = [s["sni"] for s in a.tls if s.get("sni")]
        self.assertTrue(any("freeprosoftzs" in s for s in snis))
        ja3 = [s["ja3"] for s in a.tls if s.get("ja3")]
        self.assertTrue(ja3 and all(len(j) == 32 for j in ja3))

    def test_http_requests_parsed(self):
        a = Analysis(HTTP).run()
        self.assertGreater(len(a.http), 4)
        hosts = {h.get("host") for h in a.http}
        self.assertIn("id1.cn", hosts)

    def test_identify_executable(self):
        self.assertEqual(proto.identify(b"MZ\x90\x00" + b"\x00" * 40), "PE/Windows executable")
        self.assertEqual(proto.identify(b"\xcf\xfa\xed\xfe" + b"\x00" * 40), "Mach-O 64-bit")
        self.assertIsNone(proto.identify(b"hello world, nothing to see"))

    def test_tls_parser_rejects_non_tls(self):
        self.assertIsNone(proto.analyze_tls(b"GET / HTTP/1.1\r\n\r\n" + b"x" * 100))


class TestDetection(unittest.TestCase):
    def test_dga_scores_random_high_and_words_low(self):
        random_score, _ = detect.dga_score(detect.dga_features("kq3vz9x1p2m"))
        word_score, _ = detect.dga_score(detect.dga_features("cloudflareinsights"))
        self.assertGreater(random_score, 0.6)
        self.assertLess(word_score, 0.65)
        hyphenated, _ = detect.dga_score(detect.dga_features("xpaywalletcdn-prod"))
        self.assertLess(hyphenated, 0.6)

    def test_findings_are_ranked_and_identifiable(self):
        a = Analysis(MIXED).run()
        findings = detect.build_findings(a)
        self.assertTrue(findings)
        self.assertTrue(all(f.id.startswith("F") for f in findings))
        scores = [f.score for f in findings]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_coverage_finding_always_present(self):
        for path in ALL:
            a = Analysis(path).run()
            kinds = [f.kind for f in detect.build_findings(a)]
            self.assertIn("coverage", kinds)


class TestReport(unittest.TestCase):
    def test_html_is_self_contained(self):
        a = Analysis(MIXED).run()
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn("Coverage", html)
        self.assertIn("Unread reasons", html)
        self.assertNotIn("<script src", html)
        self.assertNotIn('<link rel="stylesheet"', html)

    def test_json_round_trips(self):
        import json
        a = Analysis(C2).run()
        payload = json.loads(report.render_json(a, detect.build_findings(a)))
        self.assertEqual(payload["tool"], "sakshi")
        self.assertIn("coverage", payload)
        self.assertTrue(payload["coverage"]["reconciled"])


class TestFileUrl(unittest.TestCase):
    """A carved download says what was asked for, and says whether the response named it.

    On 2026-12-10 the largest row - a 35 MB Mach-O - had an empty URL column, because the download
    record only carried content-location or x-url and that server sent neither. 68 of that capture's
    175 files were in that state. The host and path the client asked for are known from the request,
    so they are used, and marked, because an inferred URL is not the same claim as a declared one.
    """

    def test_a_response_without_a_url_takes_the_requests_and_says_so(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        downloads = [f for f in a.files if f.get("direction") != "upload"]
        self.assertTrue(downloads)
        for f in downloads:
            self.assertEqual(f.get("url_source"), "inferred", f)
            self.assertTrue(f.get("url"), "a download with no URL at all is the defect this fixed")

    def test_the_report_marks_an_inferred_url_and_counts_it(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn("url (declared, ~ from the request)", html)
        self.assertIn("carry ~ : the response named no URL", html)
        self.assertIn("~ ", html)

    def test_an_upload_url_is_the_requests_own_and_is_not_marked(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        uploads = [f for f in a.files if f.get("direction") == "upload"]
        for f in uploads:
            self.assertEqual(f.get("url_source"), "request", f)


class TestFileTableShape(unittest.TestCase):
    """Nine columns could not fit a laptop, so a file is two lines rather than nine columns.

    The hashes moved to their own line at full width - nobody reads a hash down a table, they copy
    one - and type, bytes, direction and url share the first line. The table is fixed-layout at
    100% width, so the url clips with a real ellipsis inside a column that fits, instead of the
    whole table scrolling sideways and cutting every value off mid-host.
    """

    def test_the_file_table_is_four_columns_and_two_lines_per_file(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        self.assertTrue(a.files)
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn("<table class='files'>", html)
        self.assertIn("url (declared, ~ from the request)", html)
        self.assertEqual(html.count("<tr class='f'>"), html.count("<tr class='h'>"),
                         "every file row carries exactly one hash line")

    def test_the_table_fits_its_container_instead_of_scrolling(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn(".tw table.files{width:100%;min-width:0;table-layout:fixed}", html)
        self.assertIn("text-overflow:ellipsis", html)

    def test_a_short_digest_says_so_instead_of_looking_complete(self):
        """A hash that is four characters short is worse than a clipped URL: it gets copied."""
        html = report.file_table([{"kind": "Mach-O 64-bit", "size": 10, "direction": "download",
                                   "sha256": "a" * 60, "md5": "b" * 32, "url": "h/p",
                                   "url_source": "inferred"}])
        self.assertIn("60 of 64 characters, not a complete digest", html)
        # the whole md5 on the same row is rendered whole and carries no warning; since the phone
        # work it is wrapped in a span, so the assertion is about the value, not the adjacency
        self.assertIn("<span class='full'>%s</span>" % ("b" * 32), html)
        self.assertNotIn("32 of 32 characters", html)

    def test_a_whole_digest_carries_no_warning(self):
        html = report.file_table([{"kind": "Mach-O 64-bit", "size": 10, "direction": "download",
                                   "sha256": "a" * 64, "md5": "b" * 32, "url": "h/p",
                                   "url_source": "inferred"}])
        self.assertNotIn("not a complete digest", html)

    def test_a_whole_digest_is_shortened_at_phone_width_and_says_its_length(self):
        """64 characters cannot fit 350px, and wrapping left four of them alone on the next line.

        So below the phone breakpoint the line shows the first eight and last four with the length
        stated, and the whole value stays in the title - the same rule the url column follows for a
        clipped url. All three parts are checked, because any one missing makes the value either
        unreadable or unusable: a short form without its length looks complete, a length without
        the title loses the value, and a title without the short form is the wrap this replaces.
        """
        whole = "27fcf6a7" + "0" * 52 + "7ce7"
        html = report.file_table([{"kind": "Mach-O 64-bit", "size": 10, "direction": "download",
                                   "sha256": whole, "md5": "b" * 32, "url": "h/p",
                                   "url_source": "inferred"}])
        self.assertIn("<span class='full'>%s</span>" % whole, html,
                      "the whole digest must still be in the document")
        self.assertIn("<span class='short' title='%s'>" % whole, html,
                      "the shortened form must carry the whole value in its title")
        self.assertIn("27fcf6a7&hellip;7ce7", html, "the short form is the ends of the value")
        self.assertIn("64 characters, shortened", html, "a short form must state its length")
        page = report.render_html(Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run(),
                                  detect.build_findings(Analysis(
                                      os.path.join(FIXTURES, "http-injection.pcap")).run()))
        self.assertIn(".dg .short{display:none}", page,
                      "the short form must be hidden above the phone breakpoint")
        self.assertIn(".dg .full{display:none}", page,
                      "the whole digest must be hidden below it, where it cannot fit")

    def test_a_plain_table_has_no_wrapping_cells(self):
        html = report._table(["a", "b"], [["1", "2"]])
        self.assertNotIn("mono wrap", html)


class TestFileUrl(unittest.TestCase):
    """A carved download says what was asked for, and says whether the response named it.

    On 2026-12-10 the largest row - a 35 MB Mach-O - had an empty URL column, because the download
    record only carried content-location or x-url and that server sent neither. 68 of that capture's
    175 files were in that state. The host and path the client asked for are known from the request,
    so they are used, and marked, because an inferred URL is not the same claim as a declared one.
    """

    def test_a_response_without_a_url_takes_the_requests_and_says_so(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        downloads = [f for f in a.files if f.get("direction") != "upload"]
        self.assertTrue(downloads)
        for f in downloads:
            self.assertEqual(f.get("url_source"), "inferred", f)
            self.assertTrue(f.get("url"), "a download with no URL at all is the defect this fixed")

    def test_the_report_marks_an_inferred_url_and_counts_it(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn("url (declared, ~ from the request)", html)
        self.assertIn("carry ~ : the response named no URL", html)
        self.assertIn("~ ", html)

    def test_an_upload_url_is_the_requests_own_and_is_not_marked(self):
        a = Analysis(os.path.join(FIXTURES, "http-injection.pcap")).run()
        uploads = [f for f in a.files if f.get("direction") == "upload"]
        for f in uploads:
            self.assertEqual(f.get("url_source"), "request", f)


class TestWideColumns(unittest.TestCase):
    """A column that identifies a row must not be clipped by the scroller.

    The file table is wider than a laptop viewport, and every cell in it was nowrap, so the URL
    column - the one a reader uses to tell one row from another - was cut off mid-host by the
    horizontal scroll. The URL cell wraps now, inside a bounded width, while the other five keep
    their single line.
    """

    def test_the_file_table_clips_the_url_instead_of_wrapping_it(self):
        """The row is two lines and the url clips, because wrapping was tried and was worse.

        A wrapped cell was 60 px wide at 1440 - the hash columns are nowrap and took the rest - so
        every url read "83.14" and the rows grew to 100 px. The fix is a fixed layout with an
        ellipsis: the value clips where it is cut and keeps the whole of itself in the title.
        """
        a = Analysis(os.path.join(FIXTURES, "smb2-file-copy.pcap")).run()
        self.assertTrue(a.files, "this fixture carries carved files")
        html = report.render_html(a, detect.build_findings(a))
        self.assertIn(".tw table.files{width:100%;min-width:0;table-layout:fixed}", html)
        self.assertIn("text-overflow:ellipsis", html)
        self.assertIn("td.u{width:53%}", html)
        self.assertNotIn("mono wrap", html, "the wrapping column is gone, not merely unused")
        self.assertIn("class='u mono' title=", html, "a clipped url keeps its whole value in the title")
        self.assertIn("<tr class='h'>", html, "the hashes sit on a second line, not in the row")

    def test_a_plain_table_has_no_wrapping_cells(self):
        html = report._table(["a", "b"], [["1", "2"]])
        self.assertNotIn("mono wrap", html)


class TestFileSummary(unittest.TestCase):
    """The file count is two counts, and the report must never merge them.

    A capture carrying an infostealer produces one body per beacon, so the table cannot list them
    all. The summary accounts for every file, and these cases pin the arithmetic that makes it
    true: the two directions counted apart, and nothing named None when its kind is unknown.
    """

    FILES = [
        {"kind": "Mach-O 64-bit", "size": 35236672, "direction": "download"},
        {"kind": None, "size": 4697, "direction": "download"},
        {"kind": None, "size": 254, "direction": "upload"},
        {"kind": None, "size": 254, "direction": "upload"},
    ]

    def test_the_two_directions_are_counted_apart(self):
        text = report.files_summary(self.FILES)
        self.assertIn("2 carved from responses (1 Mach-O 64-bit, 1 unidentified bytes)", text)
        self.assertIn("2 request bodies captured (2 unidentified bytes)", text)

    def test_an_unknown_kind_is_named_and_not_None(self):
        text = report.files_summary(self.FILES)
        self.assertNotIn("None", text)
        self.assertIn("unidentified bytes", text)

    def test_one_request_body_reads_as_a_body(self):
        text = report.files_summary([self.FILES[2]])
        self.assertIn("1 request body captured", text)


class TestCli(unittest.TestCase):
    def test_scan_writes_both_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = os.path.join(tmp, "r.html")
            js = os.path.join(tmp, "r.json")
            code = cli_main(["scan", C2, "-o", html, "--json", js, "-q"])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.getsize(html) > 1000)
            self.assertTrue(os.path.getsize(js) > 1000)

    def test_fail_on_high_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = os.path.join(tmp, "r.html")
            code = cli_main(["scan", MIXED, "-o", html, "--fail-on", "high", "-q"])
            self.assertEqual(code, 0)

    def test_a_directory_is_not_told_to_pass_stdin(self):
        """An instruction must fit its case: passing '-' does not help with a directory.

        The named-pipe refusal tells a reader to pass '-' for a stream, and that instruction is
        executed by a test. A directory is refused by the same check, so it inherited the same
        sentence - advice that cannot work for the thing it is attached to.
        """
        import subprocess as _sp
        path = mkcase()
        try:
            refused = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                              capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=30)
        finally:
            os.rmdir(path)
        self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
        self.assertIn("this path is a directory", refused.stderr)
        self.assertNotIn("pass -", refused.stderr,
                         "a directory is not a stream, so the stdin route is not its answer")

    def test_the_size_refusal_gives_no_instruction_it_cannot_keep(self):
        """The 1 GiB refusal states a fact and offers nothing: there is no streaming mode."""
        import struct as _struct
        import subprocess as _sp
        from sakshi import capture as _capture
        path = os.path.join(mkcase(), "huge.pcap")
        with open(path, "wb") as fh:
            fh.write(_struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        os.truncate(path, _capture.MAX_CAPTURE_BYTES + (8 << 20))
        refused = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                          capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=60)
        os.unlink(path)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("GiB", refused.stderr)
        self.assertNotIn("pass -", refused.stderr)

    def test_a_capture_is_read_from_stdin(self):
        """`sakshi scan -` reads the capture on stdin, and gets the same packets as the file."""
        import subprocess as _sp
        with open(os.path.join(FIXTURES, "modbus-write.pcap"), "rb") as fh:
            data = fh.read()
        piped = _sp.run([sys.executable, "-m", "sakshi", "scan", "-", "-o", os.devnull],
                        input=data, capture_output=True, cwd=ROOT, timeout=60)
        self.assertEqual(piped.returncode, 0, piped.stdout.decode() + piped.stderr.decode())
        text = piped.stdout.decode()
        self.assertIn("packets     118", text)
        self.assertIn("sakshi 0.1.0  -", text)

    def test_a_truncated_stream_on_stdin_says_what_it_could_not_read(self):
        """The truncation contract holds for a stream, not only for a file on disk."""
        import subprocess as _sp
        with open(os.path.join(FIXTURES, "modbus-write.pcap"), "rb") as fh:
            data = fh.read()[:200]
        piped = _sp.run([sys.executable, "-m", "sakshi", "scan", "-", "-o", os.devnull],
                        input=data, capture_output=True, cwd=ROOT, timeout=60)
        self.assertEqual(piped.returncode, 0, piped.stdout.decode() + piped.stderr.decode())
        self.assertIn("could not be read", piped.stdout.decode())

    def test_the_named_pipe_refusal_instructs_something_that_works(self):
        """Every instruction in a refusal message is executed by a test, or it is not given.

        The message tells a reader to pass `-` for a stream. This runs that instruction rather
        than trusting it: the same bytes that a pipe would carry, through stdin.
        """
        import subprocess as _sp
        if not hasattr(os, "mkfifo"):
            self.skipTest("named pipes need os.mkfifo, which Windows does not have")
        path = os.path.join(mkcase(), "stream.pcap")
        os.mkfifo(path)
        try:
            refused = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                              capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=30)
        finally:
            os.unlink(path)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("pass - to read a stream on stdin", refused.stderr)
        with open(os.path.join(FIXTURES, "modbus-write.pcap"), "rb") as fh:
            data = fh.read()
        piped = _sp.run([sys.executable, "-m", "sakshi", "scan", "-", "-o", os.devnull],
                        input=data, capture_output=True, cwd=ROOT, timeout=60)
        self.assertEqual(piped.returncode, 0,
                         "the refusal tells a reader to pass '-', so '-' must work")

    @unittest.skipUnless(hasattr(os, "mkfifo"),
                         "named pipes need os.mkfifo, which Windows does not have; the "
                         "refusal itself is still tested where the platform has one")
    def test_a_named_pipe_is_refused_instead_of_hanging(self):
        """open() on a FIFO blocks until a writer appears: a scan of one hung for ever, silently."""
        import subprocess as _sp
        path = os.path.join(mkcase(), "stream.pcap")
        os.mkfifo(path)
        try:
            proc = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                           capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=25)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("named pipe", proc.stderr + proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_a_capture_past_the_memory_ceiling_is_refused_with_its_size(self):
        """4 GiB of sparse zeros was killed by the kernel with no message at all."""
        import struct as _struct
        import subprocess as _sp
        from sakshi import capture as _capture
        path = os.path.join(mkcase(), "huge.pcap")
        with open(path, "wb") as fh:
            fh.write(_struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        os.truncate(path, _capture.MAX_CAPTURE_BYTES + (64 << 20))
        proc = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                       capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT, timeout=60)
        os.unlink(path)
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("reads at most 1.0 GiB", proc.stderr + proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_a_file_with_no_packet_records_says_so(self):
        """A global header and nothing else reconciles perfectly and tells a reader nothing."""
        import struct as _struct
        import subprocess as _sp
        path = os.path.join(mkcase(), "headeronly.pcap")
        with open(path, "wb") as fh:
            fh.write(_struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        out = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                      capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT).stdout
        self.assertIn("holds no packet records", out, out[-300:])

    def test_a_record_longer_than_the_snap_length_is_noted(self):
        """Contradictory metadata: the file says at most 20 bytes a packet, the record claims 100."""
        import struct as _struct
        import subprocess as _sp
        path = os.path.join(mkcase(), "over-snaplen.pcap")
        with open(path, "wb") as fh:
            fh.write(_struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 20, 1))
            fh.write(_struct.pack("<IIII", 1, 0, 100, 100) + b"\x00" * 100)
        out = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                      capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT).stdout
        self.assertIn("snap length is 20", out, out[-300:])

    def test_a_well_formed_capture_carries_neither_note(self):
        """The positive control for both notes above."""
        import subprocess as _sp
        out = _sp.run([sys.executable, "-m", "sakshi", "scan",
                       os.path.join(FIXTURES, "modbus-write.pcap"), "-o", os.devnull],
                      capture_output=True, encoding="utf-8", errors="replace", cwd=ROOT).stdout
        self.assertNotIn("holds no packet records", out)
        self.assertNotIn("snap length is", out)

    def test_a_truncated_capture_says_it_was_truncated(self):
        """A file that ends inside a packet record reconciles - the tail is trailing bytes - so
        "reconciled, every byte" is true and misleading at once. The console has to say the file
        was cut off, or a reader takes a partial capture for a complete one."""
        import subprocess as _sp
        with open(os.path.join(FIXTURES, "modbus-write.pcap"), "rb") as fh:
            data = fh.read()[:200]
        path = os.path.join(mkcase(), "truncated.pcap")
        with open(path, "wb") as fh:
            fh.write(data)
        out = _sp.run([sys.executable, "-m", "sakshi", "scan", path, "-o", os.devnull],
                      capture_output=True, encoding="utf-8", errors="replace", cwd=os.path.dirname(HERE)).stdout
        self.assertIn("truncated packet record", out, out[-400:])
        self.assertIn("could not be read as a record", out, out[-400:])

    def test_a_complete_capture_carries_no_such_note(self):
        """The positive control: the note appears because the file is short, not always."""
        import subprocess as _sp
        out = _sp.run([sys.executable, "-m", "sakshi", "scan",
                       os.path.join(FIXTURES, "modbus-write.pcap"), "-o", os.devnull],
                      capture_output=True, encoding="utf-8", errors="replace", cwd=os.path.dirname(HERE)).stdout
        self.assertNotIn("truncated packet record", out)
        self.assertIn("reconciled  yes", out)

    def test_a_directory_is_an_input_error_not_a_traceback(self):
        """What matters is a clean refusal, not the platform's word for it.

        POSIX says "is a directory" when a directory is opened for reading; Windows says
        "permission denied" for the same input. Both are the reader's reason, and the test
        asserts the refusal - exit 2, the path, the reason, no traceback - and names the two
        words rather than pretending one platform speaks for both.
        """
        import subprocess as _sp
        result = _sp.run([sys.executable, "-m", "sakshi", "scan", HERE, "-o", os.devnull],
                         capture_output=True, encoding="utf-8", errors="replace", cwd=os.path.dirname(HERE))
        said = result.stdout + result.stderr
        self.assertEqual(result.returncode, 2, said)
        self.assertIn("sakshi:", said)
        self.assertIn(HERE, said, "the message must name the path it could not read")
        self.assertTrue("is a directory" in said or "permission denied" in said,
                        "the reason must be the reader's, not a traceback: %r" % said[-200:])
        self.assertNotIn("Traceback", result.stderr)

    def test_missing_file_is_a_clean_error(self):
        code = cli_main(["scan", "/nonexistent/file.pcap", "-q"])
        self.assertEqual(code, 2)


MODBUS = os.path.join(FIXTURES, "modbus-write.pcap")


class CarveTest(unittest.TestCase):
    """A file inside a stream whose head is missing, found by magic and bounded by its trailer.

    The fixture is built from the reassembler's own buffer for a real capture, with the stream
    head cut off: the HTTP parser has no response to parse, and the body still carries a PNG.
    The sha256 below is computed from those same bytes, so the assertion is about the artefact
    the tool holds, not about a hand-stitched packet list.
    """

    CAPTURE = os.path.join(FIXTURES, "http-body-carve.pcap")
    SHA256 = "f3b759edea96954a9e688f116eb4c512d19a7c3e306a7e3605e4796c1ed1ca6a"

    def test_the_file_inside_a_headless_stream_is_carved(self):
        folder = mkcase()
        js = os.path.join(folder, "report.json")
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan", self.CAPTURE,
                                 "-o", os.path.join(folder, "r.html"), "--json", js],
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(js, encoding="utf-8") as fh:
            payload = json.load(fh)
        carved = [f for f in payload.get("files", []) if f.get("method") == "carved from stream"]
        self.assertEqual(len(carved), 1, payload.get("files"))
        self.assertEqual(carved[0]["kind"], "PNG image")
        self.assertEqual(carved[0]["size"], 7468)
        self.assertEqual(carved[0]["sha256"], self.SHA256)
        self.assertEqual(carved[0]["offset"], 107)

    def test_a_framed_transport_is_not_carved(self):
        """An SMB2 stream interleaves its own headers; a magic-to-trailer carve through it lies.

        On this fixture the carve produced a 1,511,606-byte "PDF document" carrying 23 \xfeSMB
        headers inside it, with its own sha256, beside the parser's correct 1,508,939-byte file.
        The stream is framed, so it is not carved at all now.
        """
        folder = mkcase()
        js = os.path.join(folder, "r.json")
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan",
                                 os.path.join(FIXTURES, "smb2-session.pcap"),
                                 "-o", os.path.join(folder, "r.html"), "--json", js],
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(js, encoding="utf-8") as fh:
            payload = json.load(fh)
        carved = [f for f in payload.get("files", []) if f.get("method") == "carved from stream"]
        self.assertEqual(carved, [], "a framed transport must not be carved")
        self.assertNotIn("c5917d6dd484b260",
                         "".join(f.get("sha256", "") for f in payload.get("files", [])),
                         "the corrupt carved PDF must not appear at all")

    def test_a_magic_with_no_trailer_is_not_carved(self):
        """An unterminated body is not a file, and carving to the end of the buffer would lie."""
        from sakshi import proto
        self.assertEqual(proto.carve(b"\x89PNG\r\n\x1a\n" + b"x" * 200), [])

    def test_zip_and_gzip_are_not_carved_mid_stream(self):
        """No reliable trailer: named as not carved rather than carved to the end of the buffer."""
        from sakshi import proto
        self.assertEqual(proto.carve(b"PK\x03\x04" + b"x" * 200), [])
        self.assertEqual(proto.carve(b"\x1f\x8b\x08" + b"x" * 200), [])


class TimeLimitTest(unittest.TestCase):
    """--max-seconds on a capture smaller than 2000 packets.

    The limit was checked only when the packet count reached a multiple of 2000, so a capture
    under 2000 packets ignored the flag completely: 1500 packets were read in full with
    --max-seconds 0.01 and nothing said so. A reader reaches for the flag on small captures as
    often as large ones, so the clock is read on every packet now.
    """

    CAPTURE = os.path.join(FIXTURES, "mixed-http-tls-dns.pcap")

    def _run(self, *extra):
        folder = mkcase()
        html = os.path.join(folder, "report.html")
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan", self.CAPTURE,
                                 "-o", html] + list(extra),
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
        return result, html

    def test_a_small_capture_honours_the_time_limit(self):
        result, _ = self._run("--max-seconds", "0.000001")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("analysis stopped after", result.stdout,
                      "the limit must stop a capture under 2000 packets too")
        self.assertIn("the 1e-06s time limit was reached", result.stdout)
        self.assertNotIn("packets     1500", result.stdout,
                         "the whole capture was read despite the limit")
        self.assertNotIn("holds no packet records", result.stdout,
                         "a stopped read is not an empty file")

    def test_zero_means_no_limit(self):
        result, _ = self._run("--max-seconds", "0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("packets     1500", result.stdout)

    def test_a_negative_limit_is_refused(self):
        result, _ = self._run("--max-seconds", "-5")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("zero or more", result.stderr)


class RedactionTest(unittest.TestCase):
    """--redact on a capture with a cleartext credential, in both directions.

    The flag had never been run. It suppressed the report's warning and left the password in
    the HTML table, so a report that had told its reader to be careful became one that looked
    safe and was not. These tests hold both surfaces and the banner, because the banner's
    disappearance was half the bug.
    """

    CAPTURE = os.path.join(FIXTURES, "http-basic-auth.pcap")
    SECRET = "hunter2"

    def _run(self, *extra):
        folder = mkcase()
        html = os.path.join(folder, "report.html")
        js = os.path.join(folder, "report.json")
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan", self.CAPTURE,
                                 "-o", html, "--json", js] + list(extra),
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(html, encoding="utf-8") as fh:
            page = fh.read()
        with open(js, encoding="utf-8") as fh:
            payload = fh.read()
        return page, payload

    def test_without_redact_the_password_is_present_and_the_reader_is_warned(self):
        page, payload = self._run()
        self.assertIn(self.SECRET, page, "the control: a plain report holds the credential")
        self.assertIn(self.SECRET, payload)
        self.assertIn("re-run with", page)
        self.assertIn("--redact", page)

    def test_with_redact_the_password_is_masked_in_both_surfaces(self):
        page, payload = self._run("--redact")
        self.assertNotIn(self.SECRET, page,
                         "the HTML report must not hold the cleartext credential")
        self.assertNotIn(self.SECRET, payload, "the JSON report must not hold it either")
        self.assertIn("h*****2", page, "the credential stays visible as a masked value")

    def test_the_mask_does_not_disclose_the_password_length(self):
        """A shared report must not narrow the credential: same mask width for any length."""
        from sakshi.report import _mask
        widths = {len(_mask("a" * n + "b")) for n in (3, 8, 20, 64)}
        self.assertEqual(len(widths), 1, "the mask width leaked the length: %s" % sorted(widths))
        self.assertNotEqual(_mask("short"), _mask("a much longer password"))

    def test_with_redact_the_report_still_warns(self):
        page, _ = self._run("--redact")
        self.assertIn("masks the cleartext credentials", page,
                      "a flag that fixes a problem changes the warning; it never deletes it")


class TestModbus(unittest.TestCase):
    """Industrial traffic is read, not parked.

    The capture is real traffic from the automayt/ICS-pcap set (Modbus test data,
    Apache-2.0). Before this parser existed, every byte of it landed in the unread
    column as "no_parser_for_tcp_stream": the coverage report was honest and the
    analyst learned nothing.
    """

    def test_a_write_to_a_controller_is_a_finding(self):
        analysis = Analysis(MODBUS).run()
        findings = detect.build_findings(analysis)
        titles = " ".join(f.title for f in findings)
        self.assertIn("Modbus write to a controller", titles)
        writes = [e for e in analysis.modbus if e["kind"] == "write"]
        self.assertTrue(writes)
        self.assertTrue(all(e["function"] in proto.MODBUS_WRITE_FUNCTIONS for e in writes))

    def test_the_bytes_become_inspected_and_still_reconcile(self):
        analysis = Analysis(MODBUS).run()
        self.assertGreater(analysis.ledger.counts[L.INSPECTED], 0)
        self.assertEqual(analysis.ledger.counts[L.PENDING], 0)
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)

    def test_the_parser_refuses_what_is_not_modbus(self):
        self.assertFalse(proto.looks_like_modbus(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertEqual(proto.parse_modbus(b"\x00\x01\x00\x00\x00\x06\x01\x03")["parsed_bytes"], 0)

    def test_address_is_only_read_for_register_and_coil_functions(self):
        # diagnostics (function 8) carries a sub-function, not an address
        pdu = struct.pack(">HHHBBHH", 1, 0, 6, 1, 8, 0, 0)
        parsed = proto.parse_modbus(pdu)
        self.assertEqual(parsed["transactions"][0]["name"], "diagnostics")
        self.assertNotIn("address", parsed["transactions"][0])



S7 = os.path.join(FIXTURES, "s7comm-download-db1.pcap")


class TestS7comm(unittest.TestCase):
    """S7 control traffic is read, and only what was read is called inspected.

    The capture is real traffic from the automayt/ICS-pcap set (Siemens S7 test
    data, Apache-2.0): a TIA Portal session that downloads a block to a PLC. Before
    this parser existed every byte of it was unread as "no_parser_for_tcp_stream".
    """

    def test_a_block_download_is_a_finding(self):
        analysis = Analysis(S7).run()
        findings = detect.build_findings(analysis)
        titles = " ".join(f.title for f in findings)
        self.assertIn("Program block downloaded to a PLC", titles)
        self.assertIn("PLC control command", titles)
        downloads = [e for e in analysis.s7
                     if e["service"] in ("request download", "download block", "download ended")]
        self.assertEqual(len(downloads), 5)
        self.assertTrue(any(e.get("param_text") for e in downloads))

    def test_the_download_becomes_inspected_and_still_reconciles(self):
        analysis = Analysis(S7).run()
        total = analysis.stats.packet_bytes
        inspected = analysis.ledger.counts[L.INSPECTED]
        self.assertGreater(inspected / total, 0.30)
        self.assertEqual(analysis.ledger.counts[L.PENDING], 0)
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        # Everything left over is ethernet padding: nothing was parked unread.
        self.assertNotIn("no_parser_for_tcp_stream", analysis.ledger.reasons)

    def test_a_read_vars_items_are_decoded(self):
        # Read Var of four bytes at DB1 offset 0: the area, the data block and the
        # address are what make a write readable as a specific object later.
        param = bytes([0x04, 0x01, 0x12, 0x0a, 0x10, 0x02, 0x00, 0x04,
                       0x00, 0x01, 0x84, 0x00, 0x00, 0x00])
        items = proto._s7_items(param)
        self.assertEqual(items[0]["area"], "DB")
        self.assertEqual(items[0]["db"], 1)
        self.assertEqual(items[0]["address"], 0)
        self.assertEqual(items[0]["length"], 4)

    def test_a_report_table_cannot_widen_the_page(self):
        # A seven-column table of sentences does not fit a phone; the document must
        # not be what scrolls. Every table sits in a scroll container.
        with tempfile.TemporaryDirectory() as tmp:
            html = os.path.join(tmp, "r.html")
            self.assertEqual(cli_main(["scan", S7, "-o", html, "-q"]), 0)
            page = open(html, encoding="utf-8").read()
        self.assertIn("<div class='tw'><table>", page)
        self.assertIn(".tw{max-width:100%;overflow-x:auto", page)

    def test_the_parser_refuses_what_is_not_s7(self):
        self.assertFalse(proto.looks_like_s7comm(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertEqual(proto.parse_s7comm(b"\x03\x00\x00\x08")["parsed_bytes"], 0)

    def test_a_truncated_frame_stops_the_walk(self):
        # A TPKT header that claims more bytes than the buffer holds must leave
        # those bytes parked rather than being guessed at.
        frame = b"\x03\x00\x00\x20" + b"\x02\xf0\x80" + b"\x32\x01" + b"\x00" * 4
        parsed = proto.parse_s7comm(frame)
        self.assertEqual(parsed["parsed_bytes"], 0)
        self.assertEqual(parsed["pdus"], [])

    def test_a_frame_that_is_not_s7_is_named_unread(self):
        # ISO-TSAP on port 102 carries other protocols too; their payload must not
        # be counted as inspected just because the framing was read.
        payload = bytes(range(20))
        frame = b"\x03\x00" + struct.pack(">H", 7 + len(payload)) + b"\x02\xf0\x80" + payload
        parsed = proto.parse_s7comm(frame)
        self.assertEqual(parsed["parsed_bytes"], len(frame))
        self.assertEqual(parsed["undecoded_bytes"], len(payload))


class TestIec104(unittest.TestCase):
    """IEC 60870-5-104: the utility control channel, read rather than parked."""

    def test_it_reads_a_command_and_names_its_station_and_point(self):
        # C_SC_NA_1 activation: I-format APDU, ASDU type 45, cause 6, common address 10,
        # object address 1, value 1 (close).
        asdu = bytes([45, 1, 6, 0, 10, 0, 1, 0, 0, 1])
        apdu = bytes([0x68, 4 + len(asdu), 0, 0, 0, 0]) + asdu
        parsed = proto.parse_iec104(apdu)
        self.assertEqual(parsed["parsed_bytes"], len(apdu))
        self.assertEqual(parsed["undecoded_bytes"], 0)
        apdu0 = parsed["apdus"][0]
        self.assertEqual(apdu0["format"], "I")
        self.assertTrue(apdu0["command"])
        self.assertEqual(apdu0["common_address"], 10)
        self.assertEqual(apdu0["ioa"], 1)
        self.assertEqual(apdu0["cause_name"], "activation")

    def test_it_reads_the_u_format_frames(self):
        for byte, name in ((0x07, "STARTDT act"), (0x0B, "STARTDT con"),
                           (0x43, "TESTFR act"), (0x83, "TESTFR con")):
            parsed = proto.parse_iec104(bytes([0x68, 4, byte, 0, 0, 0]))
            self.assertEqual(parsed["apdus"][0]["u_function"], name)

    def test_it_stops_at_a_byte_that_does_not_start_a_frame(self):
        good = bytes([0x68, 4, 0x07, 0, 0, 0])
        parsed = proto.parse_iec104(good + b"\x00\x01\x02")
        self.assertEqual(parsed["parsed_bytes"], len(good))
        self.assertEqual(parsed["undecoded_bytes"], 3)

    def test_it_refuses_what_is_not_iec104(self):
        self.assertFalse(proto.looks_like_iec104(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertEqual(proto.parse_iec104(b"\x00\x01\x02\x03")["parsed_bytes"], 0)

    def test_the_fixture_is_read_reconciled_and_commands_are_found(self):
        analysis = Analysis(os.path.join(FIXTURES, "iec104-interrogation.pcap")).run()
        self.assertGreater(len(analysis.iec104), 100)
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertGreater(classes["inspected"]["bytes"], 2000)
        commands = [e for e in analysis.iec104 if e.get("command") and e.get("cause") == 6]
        self.assertEqual(len(commands), 14)
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any("control command" in t for t in titles), titles)


class TestDnp3(unittest.TestCase):
    """DNP3 (IEEE 1815): the utility master/outstation protocol."""

    # a real master->outstation select, taken from the Wireshark sample capture
    SELECT = bytes.fromhex(
        "05641ac403000400c9b7c1c1030c0128010001000301640000007b5e6400000000005b")

    def test_the_crc_matches_the_published_frame(self):
        self.assertEqual(proto.dnp3_crc(bytes.fromhex("05640bc403000400")), 0x7aef)

    def test_it_reads_a_select_and_names_the_object(self):
        parsed = proto.parse_dnp3(self.SELECT)
        self.assertEqual(parsed["parsed_bytes"], len(self.SELECT))
        self.assertEqual(parsed["undecoded_bytes"], 0)
        self.assertEqual(parsed["crc_errors"], 0)
        frame = parsed["frames"][0]
        self.assertEqual(frame["direction"], "master")
        self.assertEqual(frame["destination"], 3)
        self.assertEqual(frame["source"], 4)
        self.assertEqual(frame["app_function_name"], "select")
        self.assertEqual(frame["objects"][0]["group_name"], "control relay output block")
        self.assertTrue(frame["control_operation"])

    def test_a_bad_crc_leaves_the_frame_unread(self):
        broken = bytearray(self.SELECT)
        broken[8] ^= 0xFF          # header CRC no longer checks out
        parsed = proto.parse_dnp3(bytes(broken))
        self.assertEqual(parsed["frames"], [])
        self.assertEqual(parsed["crc_errors"], 1)
        self.assertEqual(parsed["parsed_bytes"], 0)

    def test_it_refuses_what_is_not_dnp3(self):
        self.assertFalse(proto.looks_like_dnp3(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
        self.assertEqual(proto.parse_dnp3(b"\x05\x64\x00\x00")["parsed_bytes"], 0)

    def test_the_select_operate_fixture_reads_both_frames_in_order(self):
        analysis = Analysis(os.path.join(FIXTURES, "dnp3-select-operate.pcap")).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        functions = [e["app_function_name"] for e in analysis.dnp3]
        self.assertEqual(functions, ["select", "operate"])
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any("SELECT THEN OPERATE" in t for t in titles), titles)


class TestIndustrialReportSections(unittest.TestCase):
    """Every industrial protocol that is parsed has to appear in the report.

    A section that stops rendering looks exactly like a capture with nothing in
    it, and this repository has already shipped that bug once (the flows column
    in the measurements). Each protocol is checked for its heading, its table and
    its JSON list, on the real fixture it was measured on.
    """

    CASES = (
        ("modbus-write.pcap", "Modbus/TCP", "modbus"),
        ("s7comm-download-db1.pcap", "S7comm", "s7"),
        ("iec104-interrogation.pcap", "IEC 60870-5-104", "iec104"),
        ("dnp3-select-operate.pcap", "DNP3", "dnp3"),
    )

    def test_each_protocol_renders_its_section_and_its_json(self):
        import json
        for fixture, heading, key in self.CASES:
            with self.subTest(protocol=heading):
                analysis = Analysis(os.path.join(FIXTURES, fixture)).run()
                findings = detect.build_findings(analysis)
                html = report.render_html(analysis, findings)
                self.assertIn(heading, html, "%s section is missing from the report" % heading)
                self.assertIn("class='tw'", html,
                              "the tables must stay inside a scroll box on a phone")
                payload = json.loads(report.render_json(analysis, findings))
                self.assertTrue(payload.get(key), "%s list is empty in the JSON report" % key)
                self.assertGreater(payload["summary"]["%s_apdus" % key]
                                   if key == "iec104" else len(payload[key]), 0)

    def test_the_industrial_sections_carry_their_own_evidence(self):
        analysis = Analysis(os.path.join(FIXTURES, "dnp3-select-operate.pcap")).run()
        findings = detect.build_findings(analysis)
        command = [f for f in findings if "control operation" in f.title]
        self.assertEqual(len(command), 1)
        cited = command[0].evidence.get("packets")
        self.assertTrue(cited, "the DNP3 finding cites no packets")
        self.assertEqual(len(cited), len(set(cited)),
                         "a finding cites the same packet twice: %r" % (cited,))
        self.assertEqual(command[0].severity, "high")


class TestBacnet(unittest.TestCase):
    """BACnet/IP: building automation, tagged service data, UDP 47808."""

    # who-is broadcast, taken from the real capture: BVLC 0x0b, NPDU version 1,
    # control 0x20 with a global-broadcast destination and a hop count, then APDU.
    WHO_IS = bytes.fromhex("810b000c0120ffff00ff1008")

    def test_it_reads_a_who_is_broadcast(self):
        parsed = proto.parse_bacnet_ip(self.WHO_IS)
        frame = parsed["frame"]
        self.assertIsNotNone(frame)
        self.assertEqual(parsed["undecoded_bytes"], 0)
        self.assertEqual(frame["bvlc_name"], "Original-Broadcast-NPDU")
        self.assertEqual(frame["pdu_type"], "unconfirmed-request")
        self.assertEqual(frame["service_name"], "who-is")
        self.assertEqual(frame["hop_count"], 0xff)

    def test_it_reads_the_device_out_of_an_i_am(self):
        # an i-am with the device object in application tag 12, as this capture sends it
        raw = bytes.fromhex("810b001401001000c4020009612201e091032118")
        frame = proto.parse_bacnet_ip(raw)["frame"]
        self.assertIsNotNone(frame)
        self.assertEqual(frame["service_name"], "i-am")
        self.assertEqual(frame["object"]["type_name"], "device")
        self.assertEqual(frame["object"]["instance"], 2401)

    def test_a_confirmed_request_names_its_object(self):
        raw = bytes.fromhex("810a0016012465910172ff0003010c0c02015062194b")
        frame = proto.parse_bacnet_ip(raw)["frame"]
        self.assertIsNotNone(frame)
        self.assertEqual(frame["pdu_type"], "confirmed-request")
        self.assertEqual(frame["service_name"], "read property")
        self.assertEqual(frame["object"]["type_name"], "device")
        self.assertEqual(frame["hop_count"], 0xff)

    def test_a_datagram_that_is_not_bacnet_is_refused(self):
        self.assertFalse(proto.looks_like_bacnet_ip(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertIsNone(proto.parse_bacnet_ip(b"\x81\x0a\x00\x10\x01\x00")["frame"])

    def test_the_fixture_is_read_and_reconciled(self):
        analysis = Analysis(os.path.join(FIXTURES, "bacnet-array-elements.pcap")).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        self.assertGreater(len(analysis.bacnet), 30)
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertGreater(classes["inspected"]["bytes"], 900)
        services = {e.get("service_name") for e in analysis.bacnet}
        self.assertIn("who-is", services)
        self.assertIn("i-am", services)
        self.assertIn("read property", services)


class TestOpcUa(unittest.TestCase):
    """OPC UA: framing and the security policy, over TCP 4840."""

    # the hello from the real capture: header, protocol version, buffer sizes,
    # max message, max chunk count, and the endpoint url
    HEL = bytes.fromhex(
        "48454c464f000000" "00000000ffff0000ffff0000a00f000000000000" "2f000000"
        "6f70632e7463703a2f2f766d2d78702d73746576656e3a31323030312f55412f537461636b54657374536572766572")

    def test_it_reads_a_hello(self):
        parsed = proto.parse_opcua(self.HEL)
        self.assertEqual(parsed["undecoded_bytes"], 0)
        msg = parsed["messages"][0]
        self.assertEqual(msg["type_name"], "hello")
        self.assertEqual(msg["chunk"], "final")
        self.assertEqual(msg["receive_buffer"], 65535)
        self.assertEqual(msg["max_message"], 4000)
        # zero means the sender accepts chunks of any count
        self.assertEqual(msg["max_chunk_count"], 0)
        self.assertIn("StackTestServer", msg["endpoint"])

    def test_it_reads_the_security_policy_of_an_open_channel(self):
        # the first open secure channel in the real capture
        raw = bytes.fromhex(
            "4f504e4684000000" "00000000" "2f000000"
            "687474703a2f2f6f7063666f756e646174696f6e2e6f72672f55412f5365637572697479506f6c696379234e6f6e65"
            "ffffffff" "ffffffff" "01000000" "01000000" "0100" "be010000" "00003c7d0c5c2bca"
            "0101000000ff030000ffffffff0000000000000000000000000000000100000000000000808d5b00")
        msg = proto.parse_opcua(raw)["messages"][0]
        self.assertEqual(msg["type_name"], "open secure channel")
        self.assertEqual(msg["size"], 132)
        self.assertEqual(msg["security_policy"],
                         "http://opcfoundation.org/UA/SecurityPolicy#None")
        self.assertTrue(msg["security_policy_none"])
        self.assertEqual(msg["sender_certificate_bytes"], 0)
        self.assertEqual(msg["request_id"], 1)

    def test_it_refuses_what_is_not_opcua(self):
        self.assertFalse(proto.looks_like_opcua(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertEqual(proto.parse_opcua(b"XXXXXXXX")["parsed_bytes"], 0)

    def test_the_fixture_is_read_reconciled_and_raises_the_none_policy_finding(self):
        analysis = Analysis(os.path.join(FIXTURES, "opcua-securitypolicy-none.pcap")).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        self.assertGreater(len(analysis.opcua), 10)
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertGreater(classes["inspected"]["bytes"], 30000)
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any("SecurityPolicy None" in t for t in titles), titles)


if __name__ == "__main__":
    unittest.main(verbosity=2)

class TestConnExport(unittest.TestCase):
    """The conn log must say only what the capture said, and say it the same way twice."""

    FIXTURE = os.path.join(FIXTURES, "modbus-write.pcap")

    def _analysis(self):
        return Analysis(self.FIXTURE).run()

    def test_the_header_is_zeek_conn_log_columns(self):
        text = conn_tsv(self._analysis())
        lines = text.splitlines()
        self.assertEqual(lines[0], "#separator \\x09")
        self.assertEqual(lines[1], "#fields\t" + "\t".join(FIELDS))
        self.assertEqual(len(FIELDS), 21)

    def test_one_row_per_flow_and_every_row_has_every_column(self):
        analysis = self._analysis()
        rows = conn_tsv(analysis).splitlines()[2:]
        self.assertEqual(len(rows), len(analysis.flows))
        for row in rows:
            self.assertEqual(len(row.split("\t")), len(FIELDS))

    def test_the_uid_is_the_same_on_every_run_and_unique_per_flow(self):
        first = [r["uid"] for r in conn_rows(self._analysis())]
        second = [r["uid"] for r in conn_rows(self._analysis())]
        self.assertEqual(first, second)
        self.assertEqual(len(set(first)), len(first))
        for uid in first:
            self.assertTrue(uid.startswith("C"))
            self.assertEqual(len(uid), 18)

    def test_it_writes_unknown_where_it_did_not_measure(self):
        # The scanner counts bytes per flow, not per direction, so a directional
        # column is unknown rather than zero.
        row = conn_rows(self._analysis())[0]
        self.assertEqual(row["orig_bytes"], "-")
        self.assertEqual(row["resp_bytes"], "-")
        self.assertEqual(row["service"], "-")
        self.assertNotEqual(row["orig_pkts"], "-")

    def test_the_connection_state_comes_from_the_flags(self):
        class Flags(object):
            syn = synack = fin = rst = False

        def flags(**kw):
            f = Flags()
            for k, v in kw.items():
                setattr(f, k, v)
            return f

        self.assertEqual(conn_state(flags(syn=True, synack=True, fin=True)), "SF")
        self.assertEqual(conn_state(flags(syn=True, synack=True)), "S1")
        self.assertEqual(conn_state(flags(syn=True)), "S0")
        self.assertEqual(conn_state(flags(syn=True, rst=True)), "RSTO")
        self.assertEqual(conn_state(flags(rst=True)), "RSTR")
        self.assertEqual(conn_state(flags(fin=True)), "F1")
        self.assertEqual(conn_state(flags()), "OTH")
        analysis = self._analysis()
        states = {conn_state(f) for f in analysis.flows.flows.values()}
        self.assertTrue(states.issubset({"S0", "S1", "SF", "RSTO", "RSTR", "F1", "OTH"}))


class TestSmb(unittest.TestCase):
    """SMB, read from real sessions: Zeek's own test traces, captured traffic."""

    SESSION = os.path.join(FIXTURES, "smb2-session.pcap")
    NTLM = os.path.join(FIXTURES, "smb2-ntlm-auth.pcap")

    def test_it_reads_the_negotiated_dialects(self):
        analysis = Analysis(self.NTLM).run()
        dialects = {d for e in analysis.smb for d in (e.get("dialects") or [])}
        self.assertIn("3.1.1", dialects)
        self.assertIn("2.0.2", dialects)

    def test_it_reads_the_share_and_the_file(self):
        analysis = Analysis(self.SESSION).run()
        shares = {e["share"] for e in analysis.smb if e.get("share")}
        files = {e["path"] for e in analysis.smb if e.get("path")}
        self.assertIn("\\\\10.0.0.12\\smb2", shares)
        self.assertTrue(any("WP_SMBPlugin" in f for f in files), files)

    def test_it_reads_the_account_that_authenticated(self):
        analysis = Analysis(self.SESSION).run()
        users = [e for e in analysis.smb if e.get("ntlm_user")]
        self.assertTrue(users)
        self.assertEqual(users[0]["ntlm_user"], "Administrator")
        self.assertEqual(users[0]["ntlm_domain"], "CONTOSO")
        self.assertEqual(users[0]["ntlm_workstation"], "SERVER01")
        # a 266-byte NT response is NTLMv2, not NTLMv1
        self.assertFalse(users[0]["ntlm_v1"])

    def test_it_names_smb1_where_the_session_used_it(self):
        analysis = Analysis(self.SESSION).run()
        self.assertEqual(sum(1 for e in analysis.smb if e["protocol"] == "SMB1"), 1)
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any(t.startswith("SMB1 in use") for t in titles), titles)

    def test_the_session_is_read_and_reconciled(self):
        analysis = Analysis(self.SESSION).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertGreater(classes["inspected"]["percent"], 90.0)
        self.assertEqual(classes["unread"]["percent"], 0.0)

    def test_a_failed_or_anonymous_setup_is_not_silent(self):
        analysis = Analysis(self.NTLM).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        self.assertTrue(any(e.get("ntlm_user") for e in analysis.smb))


class TestRdp(unittest.TestCase):
    """RDP, read from real connections: Zeek's test traces, captured traffic."""

    DOWNGRADE = os.path.join(FIXTURES, "rdp-downgrade.pcap")
    TLS = os.path.join(FIXTURES, "rdp-to-tls.pcap")

    def test_it_reads_the_account_offered_in_the_cookie(self):
        analysis = Analysis(self.DOWNGRADE).run()
        accounts = {e["account"] for e in analysis.rdp if e.get("account")}
        self.assertEqual(accounts, {"FTBCO\\A70"})

    def test_it_names_standard_rdp_security(self):
        analysis = Analysis(self.DOWNGRADE).run()
        self.assertTrue(any("standard RDP security" in (e["protocols"] or [])
                            for e in analysis.rdp))
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any(t.startswith("RDP without TLS") for t in titles), titles)

    def test_it_reads_the_downgrade_order(self):
        analysis = Analysis(self.DOWNGRADE).run()
        protocols = [e["protocols"] for e in analysis.rdp
                     if e["x224"] == "connection request"]
        # first ask for TLS, then come back with standard security
        self.assertIn(["TLS"], protocols)
        self.assertIn(["standard RDP security"], protocols)
        self.assertTrue(any(e.get("negotiation") == "connection failure" for e in analysis.rdp))

    def test_the_session_after_a_standard_security_handshake_is_unread_with_a_reason(self):
        """The other half of the README limit: RDP is read up to the security handshake.

        When TLS is not negotiated there is no encryption to hide behind, so the session has to
        land somewhere honest. It must not be inspected - nothing in it was decoded - and it must
        not be silently dropped either, so the bytes carry the reason they were not read and no
        record is made from them. The positive control is the handshake beside it: the parser did
        read the connection exchange, so "unread" here is a decision about the session, not a
        parser that failed at the first frame.
        """
        analysis = Analysis(self.DOWNGRADE).run()
        rdp = analysis.ledger.by_proto.get("rdp", {})
        self.assertGreater(rdp.get("unread", 0), 0,
                           "the session after a standard-security handshake must not be inspected")
        self.assertEqual(rdp.get("encrypted", 0), 0,
                         "standard RDP security is not encrypted, so nothing here is encrypted")
        self.assertIn("rdp_not_framed", analysis.ledger.reasons,
                      "the unread session must carry the reason it was not read")
        # nothing after the handshake became a record: every entry is a connection message
        handshake = {"connection request", "connection confirm", "disconnect request"}
        recorded = {e["x224"] for e in analysis.rdp}
        self.assertTrue(recorded, "positive control: the connection exchange was read")
        self.assertLessEqual(recorded, handshake,
                             "only the handshake may be recorded, found %s" % (recorded - handshake))

    def test_a_tls_session_is_counted_as_encrypted_not_unread(self):
        analysis = Analysis(self.TLS).run()
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertGreater(classes["encrypted"]["percent"], 50.0)
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertFalse(any(t.startswith("RDP without TLS") for t in titles), titles)


class TestSmbCarving(unittest.TestCase):
    """The README used to say SMB file contents were not carved. They are now.

    A create names the file, its response carries the id, and the read and write messages
    carry that id and the bytes. The test is written against the traffic, not against the
    implementation: a body that the capture really contains must come out hashed, and the
    name the client asked for must be on it.
    """

    SESSION = os.path.join(FIXTURES, "smb2-session.pcap")
    COPY = os.path.join(FIXTURES, "smb2-file-copy.pcap")
    AUTH = os.path.join(FIXTURES, "smb2-ntlm-auth.pcap")

    def carved(self, fixture):
        analysis = Analysis(fixture).run()
        return analysis, [f for f in analysis.files if str(f.get("method", "")).startswith("SMB2")]

    def test_a_write_is_carved_hashed_and_identified(self):
        analysis, files = self.carved(self.SESSION)
        self.assertTrue(files, "the writes in this capture carry file data")
        biggest = max(files, key=lambda f: f["size"])
        self.assertGreaterEqual(biggest["size"], 4096)
        self.assertEqual(biggest["kind"], "PDF document",
                         "the body starts with the PDF magic bytes, so it is identified")
        self.assertEqual(len(biggest["sha256"]), 64)
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)

    def test_the_carved_body_carries_the_name_the_client_asked_for(self):
        _analysis, files = self.carved(self.SESSION)
        named = [f["url"] for f in files if f["url"] and not f["url"].startswith("0000")]
        self.assertIn("WP_SMBPlugin.pdf", named)

    def test_reads_are_carved_too(self):
        analysis, files = self.carved(self.COPY)
        self.assertTrue(files, "the reads in this capture carry file data")
        self.assertTrue(all(f["direction"] == "download" for f in files))
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)

    def test_the_writes_of_one_file_are_joined_into_one_file(self):
        """A 1.5 MB file is twenty-four 64 KB writes, not twenty-four files.

        The count is the test: before reassembly this capture produced twenty-six carved bodies,
        and the honest reading of it is three - the PDF, the srvsvc write, and one read.
        """
        analysis, files = self.carved(self.SESSION)
        pdf = [f for f in files if f.get("kind") == "PDF document"]
        self.assertEqual(len(pdf), 1, "the chunks of one file must be one entry: %r"
                         % [(f["size"], f.get("chunks")) for f in files])
        self.assertEqual(pdf[0]["chunks"], 24)
        self.assertEqual(pdf[0]["gap_bytes"], 0, "this capture carries every chunk")
        self.assertGreater(pdf[0]["size"], 1500000)
        self.assertEqual(len(files), 3, [f.get("url") for f in files])

    def test_a_read_is_placeable_now_that_it_is_paired_with_its_request(self):
        """This replaces the test that said a read had no offset.

        That was true of the response alone, and false once each response is paired with the
        request that asked for it: the request carries the offset, so a read body is placeable
        and joins the same way a write does. What this capture cannot show is a download split
        across several reads - every read here is a whole small file - so the join itself is
        proved on the unit above and this asserts the pairing reached the entry.
        """
        _analysis, files = self.carved(self.COPY)
        reads = [f for f in files if f["direction"] == "download"]
        self.assertTrue(reads)
        for entry in reads:
            self.assertEqual(entry.get("chunks"), 1, entry)
            self.assertEqual(entry["gap_bytes"], 0, entry)

    def test_a_read_download_carries_the_name_from_the_create(self):
        """A read response has no name and no offset; its request has the offset, the create
        has the name. Pairing them is what turns a hex file id into the file the client asked
        for, which is the difference between a useful entry and an identifier."""
        _analysis, files = self.carved(self.COPY)
        named = [f["url"] for f in files if f["direction"] == "download"]
        self.assertTrue(any(u and u.endswith(".txt") for u in named),
                        "a downloaded file must carry its name, not only its id: %r" % named[:3])

    def test_a_file_written_and_read_back_is_two_transfers(self):
        """Joining them would invent a file nobody sent: the direction is part of the key."""
        _analysis, files = self.carved(self.SESSION)
        srvsvc = [f for f in files if f["url"] == "srvsvc"]
        self.assertEqual(len(srvsvc), 2, srvsvc)
        self.assertEqual({f["direction"] for f in srvsvc}, {"upload", "download"})
        self.assertEqual({f["size"] for f in srvsvc}, {116, 92})

    def test_the_read_request_carries_the_offset_the_response_lacks(self):
        """The parser, on a buffer built here: this is the field the whole read join rests on."""
        import struct as _struct
        from sakshi import proto as _proto
        header = (b"\xfeSMB" + b"\x00" * 8 + _struct.pack("<H", 8) + _struct.pack("<H", 0)
                  + _struct.pack("<I", 0) + b"\x00" * 4 + b"\x00" * 8 + b"\x00" * 8
                  + b"\x00" * 8)
        header = header[:64].ljust(64, b"\x00")
        body = (_struct.pack("<H", 49) + b"\x00" * 2 + _struct.pack("<I", 4096)
                + _struct.pack("<Q", 8192) + bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
                + b"\x00" * 4)
        message = _proto._smb2_message(header + body, 0)
        self.assertEqual(message["command_name"], "read")
        self.assertEqual(message["file_offset"], 8192,
                         "the offset inside the file comes from the request")
        self.assertEqual(message["file_id"], "0102030405060708090a0b0c0d0e0f10")

    def test_a_hole_between_two_writes_is_counted_not_closed(self):
        """The unit under the reassembly, with the case the capture does not contain.

        Concatenating what arrived would move every later byte to the wrong place, so the join
        sorts by offset and reports the missing bytes as missing.
        """
        from sakshi.analyzer import reassemble
        joined, gaps = reassemble([(10, b"xyz"), (0, b"abc")])
        self.assertEqual(joined, b"abcxyz", "order is by offset, not by arrival")
        self.assertEqual(gaps, 7, "seven bytes between offset 3 and offset 10 are missing")
        joined, gaps = reassemble([(0, b"abc"), (3, b"def")])
        self.assertEqual((joined, gaps), (b"abcdef", 0))

    def test_a_capture_with_no_file_data_carves_nothing(self):
        # Positive control lives above: the same code carves 26 bodies from the other
        # capture. This one is a session that authenticates and transfers nothing.
        _analysis, files = self.carved(self.AUTH)
        self.assertEqual(files, [], "nothing was transferred, so nothing may be carved")


class TestKerberos(unittest.TestCase):
    """Kerberos, read from real exchanges: Zeek's test traces, captured traffic."""

    KINIT = os.path.join(FIXTURES, "kerberos-kinit.pcap")
    TGS = os.path.join(FIXTURES, "kerberos-tgs.pcap")
    ERROR = os.path.join(FIXTURES, "kerberos-preauth-error.pcap")

    def test_it_reads_the_principal_the_realm_and_the_service(self):
        analysis = Analysis(self.KINIT).run()
        requests = [e for e in analysis.kerberos if e["kind_name"] == "AS-REQ"]
        self.assertTrue(requests)
        self.assertEqual(requests[0]["client"]["name"], "valid_client_principal")
        self.assertEqual(requests[0]["realm"], "VLADG.NET")
        self.assertEqual(requests[0]["server"]["name"], "krbtgt/VLADG.NET")
        self.assertIn("aes256-cts", requests[0]["etype_names"])

    def test_it_reads_the_encryption_types_a_client_offers(self):
        analysis = Analysis(self.TGS).run()
        self.assertEqual(analysis.kerberos[0]["kind_name"], "TGS-REQ")
        self.assertIn(23, analysis.kerberos[0]["etypes"])   # rc4-hmac
        self.assertEqual(analysis.kerberos[0]["realm"], "VLADG.NET")

    def test_it_names_a_kdc_error(self):
        analysis = Analysis(self.ERROR).run()
        self.assertEqual(analysis.kerberos[0]["kind_name"], "KRB-ERROR")
        self.assertEqual(analysis.kerberos[0]["error_code"], 25)
        self.assertEqual(analysis.kerberos[0]["error_name"], "pre-authentication required")

    def test_it_flags_preauth_failure_and_unknown_principals(self):
        analysis = Analysis(self.KINIT).run()
        codes = {e.get("error_code") for e in analysis.kerberos if e["kind_name"] == "KRB-ERROR"}
        self.assertTrue(codes & {23, 24}, codes)
        self.assertIn(6, codes)
        titles = [f.title for f in detect.build_findings(analysis)]
        self.assertTrue(any(t.startswith("Kerberos pre-authentication failed") for t in titles), titles)
        self.assertTrue(any(t.startswith("Kerberos principal unknown") for t in titles), titles)

    def test_the_exchange_is_read_and_reconciled(self):
        analysis = Analysis(self.KINIT).run()
        self.assertEqual(analysis.stats.reconciliation_delta(), 0)
        classes = analysis.ledger.to_dict(analysis.stats.packet_bytes)["classes"]
        self.assertEqual(classes["unread"]["percent"], 0.0)
        self.assertGreater(classes["inspected"]["percent"], 80.0)


class ShapeTest(unittest.TestCase):
    """A direction no parser reads gets its byte-level shape, and nothing claimed beyond it.

    The fixture is the reassembler's own buffers from a public C2 capture, one direction each,
    so the numbers asserted here are measured on the bytes the tool holds. Every figure carries
    its evidence: the window the entropy was computed over is the whole buffer, and the repeated
    block is stated with its count and offsets.
    """

    CAPTURE = os.path.join(FIXTURES, "unparsed-c2-shape.pcap")

    def _shape(self):
        folder = mkcase()
        js = os.path.join(folder, "r.json")
        result = subprocess.run([sys.executable, "-m", "sakshi", "scan", self.CAPTURE,
                                 "-o", os.path.join(folder, "r.html"), "--json", js],
                                cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with open(js, encoding="utf-8") as fh:
            payload = json.load(fh)
        streams = [s for s in payload.get("streams", []) if s.get("shape")]
        self.assertEqual(len(streams), 1, "exactly one stream has no parser")
        return streams[0]["shape"]

    def test_the_shape_says_plainly_that_nothing_was_parsed(self):
        self.assertEqual(self._shape()["no_parser"], "no parser; byte-level shape only")

    def test_the_shape_reports_measured_numbers_with_their_evidence(self):
        shape = self._shape()
        client, server = shape["client"], shape["server"]
        self.assertEqual(client["bytes"], 2373)
        self.assertEqual(client["entropy_bits_per_byte"], 7.68)
        self.assertEqual(client["block_repeats"], 7)
        self.assertEqual(client["block_first_offsets"][:3], [531, 617, 1063])
        self.assertEqual(server["bytes"], 646)
        self.assertEqual(server["entropy_bits_per_byte"], 4.86)
        self.assertEqual(server["block_repeats"], 24)
        self.assertEqual(server["block_first_offsets"][:3], [19, 38, 57])

    def test_the_shape_names_the_sides_nothing_read(self):
        """A stream nobody framed is silent on both sides, and the shape says so."""
        self.assertEqual(self._shape()["silent_sides"], ["client", "server"])

    def test_a_direction_no_parser_read_is_shaped_when_the_other_side_parsed(self):
        """The request line parsed; the body the other direction carried was read by nothing.

        A capture that starts mid-download reads as a parsed stream, and the side holding the
        file is exactly as blind as a stream nobody could frame. This fixture is the capture
        whose server direction carries 30,720 bytes of a JPEG whose head was never captured:
        before this rule the largest unread block in the file had no evidence at all, because
        its sibling direction's request line counted as "a parser read this stream".
        """
        from sakshi.analyzer import Analysis
        analysis = Analysis(os.path.join(FIXTURES, "http-injection.pcap"))
        analysis.run()
        shaped = [r for r in analysis.stream_records if r.get("shape")]
        self.assertEqual(len(shaped), 1, "only the stream with a silent direction is shaped")
        shape = shaped[0]["shape"]
        self.assertEqual(shape["silent_sides"], ["server"])
        self.assertIsNone(shape["client"])
        self.assertEqual(shape["server"]["bytes"], 30720)
        self.assertEqual(shape["server"]["entropy_bits_per_byte"], 6.88)
        self.assertEqual(shape["server"]["block_repeats"], 107)
        self.assertEqual(shape["server"]["block_first_offsets"][:2], [1443, 1444])
        self.assertEqual(shape["server"]["block_stride"], 1)

    def test_a_uniform_buffer_reports_zero_entropy_without_a_negative_zero(self):
        """A sign on a number with no direction is a wart an analyst has to read past."""
        from sakshi import proto
        shape = proto.shape(b"\x41" * 32)
        self.assertEqual(shape["entropy_bits_per_byte"], 0.0)
        self.assertNotIn("-0.0", json.dumps(shape))

    def test_the_frame_grammar_is_named_and_counts_its_messages(self):
        """A stream no parser reads is not necessarily structureless.

        Both directions of this stream write each message's length in ASCII decimal, end it with
        a NUL, and then carry that many bytes. Nothing here decodes a message: the framing says
        where messages start and end, and every payload stays as unread as it was.
        """
        shape = self._shape()
        client, server = shape["client"]["framing"], shape["server"]["framing"]
        self.assertEqual(client["grammar"], "ascii-decimal-nul")
        self.assertEqual(client["messages"], 49)
        self.assertEqual(client["framed_bytes"], 2373)
        self.assertEqual(client["header_widths"], [{"width": 3, "messages": 47},
                                                 {"width": 4, "messages": 2}])
        self.assertEqual(client["payload_length_gcd"], 16)
        self.assertEqual(server["grammar"], "ascii-decimal-nul")
        self.assertEqual(server["messages"], 34)
        self.assertEqual(server["framed_bytes"], 646)
        self.assertEqual(server["header_widths"], [{"width": 3, "messages": 34}])
        self.assertEqual(server["payload_length_gcd"], 16)

    def test_a_grammar_that_leaves_a_byte_over_has_not_framed_the_stream(self):
        from sakshi import proto
        self.assertIsNone(proto.framing(b"12\x00hello"), "declares 12, carries 5")
        self.assertIsNone(proto.framing(b"5\x00hellox"), "one byte left over")
        self.assertIsNone(proto.framing(b"0\x00" * 5), "empty messages are not frames")
        self.assertIsNone(proto.framing(b"16\x00" + b"A" * 16), "one message is not a pattern")
        # The grammar names a NUL terminator, so a stream that separates with any other byte is
        # not framed by it: a looser test would report a terminator the bytes do not contain.
        self.assertIsNone(proto.framing(b"16|" + b"A" * 16 + b"16|" + b"B" * 16), "not a NUL")

    def test_random_bytes_are_not_framed(self):
        """The test has to be able to say no: 400 random directions frame under no grammar."""
        import random
        from sakshi import proto
        rng = random.Random(7)
        for size in (646, 2373):
            for _ in range(200):
                blob = bytes(rng.getrandbits(8) for _ in range(size))
                self.assertIsNone(proto.framing(blob), "framed %d random bytes" % size)

    def test_a_parsed_stream_carries_no_shape(self):
        """A stream a parser read is not described as unparsed."""
        from sakshi.analyzer import Analysis
        analysis = Analysis(os.path.join(FIXTURES, "http-basic-auth.pcap"))
        analysis.run()
        self.assertFalse(any(r.get("shape") for r in analysis.stream_records))
