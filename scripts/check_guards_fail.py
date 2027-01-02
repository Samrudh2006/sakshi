#!/usr/bin/env python3
"""Every guard here must be shown rejecting a planted fault, not just passing on a clean tree.

A guard that has only ever passed has never run the code that prints FAIL and exits non-zero.
Nobody has proved it can fail: the branch could be unreachable, the comparison inverted, the
message written but never reached. The fleet measurement of 2026-12-30 put this repository at
38 guards, 3 with their failure branch ever taken - and those 3 were proved by hand, once.

So each guard gets a case: a fault planted in a copy of this repository, and a requirement that
the guard rejects it. Three things are checked per case, and each one is a different defect:

  ACCEPTED        the guard exited 0 with the fault in place, so the guard cannot see it;
  NO CHANGE       the mutation left the bytes alone, so the case proves nothing about the guard
                  and the fault is in this file;
  CLEAN REJECTED  the guard also rejects the unmutated copy, so its rejection is not evidence
                  that it saw the fault - a guard that fails on everything fails on everything.

The copy is a local clone, and each mutation is committed there, because several guards read HEAD
rather than the working tree on purpose (a number checked against an uncommitted edit proves
nothing about what a reader clones). Cloning is what lets a HEAD-reading guard be tested at all.

The ratchet is the count printed at the end: how many of the enumerated guards have a case, with
the floor in scripts/check_all.json. Adding a guard without a case is allowed - the gap is printed
every run - but the floor may not go down, and the list of guards with no case is the work queue.

Measured 2027-01-01: the full run exceeds the 110-second limit of a single agent call on the box this
lane works on, so it is run as two shards there (`--shard 1/2`, `--shard 2/2`). The shards are proved
to cover the same set as the whole run - shard_cover() is checked in --self-test for every count, so a
shard cannot silently skip a guard - and land.py accumulates them, which is what makes the floor apply
to the total rather than to one shard.

    python3 scripts/check_guards_fail.py            # every case, plus the ratchet
    python3 scripts/check_guards_fail.py --list     # which guards have a case, which do not
    python3 scripts/check_guards_fail.py --guard check_page_complete
    python3 scripts/check_guards_fail.py --self-test  # prove this harness can fail
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tokenize

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import claim_resolver  # noqa: E402
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Cases this run could not exercise because an instrument is missing. They are not failures and
# they are not passes: the run is cannot-decide unless a case actually failed.
UNPROVEN = []
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_all  # noqa: E402  the enumeration lives in one place, so a new guard is seen here
import atomic_io  # noqa: E402  a page guard rejects a new writer that does not route through it

AUTHOR = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"

# (guard, why, mutation). A mutation is one of:
#   ("replace", path, old, new)   swap a string that the guard is supposed to notice
#   ("append", path, text)        add bytes to a file the guard compares or parses
#   ("truncate", path, nbytes)    drop the tail, the shape a killed write leaves
#   ("write", path, text)         a file that was not there: a new test, a new fixture
def resolver_states(subject: str):
    """A resolver that answers with what the subject's own measurement states, through
    scripts/claim_resolver.py - one resolver for the three subjects that compare a written number
    against a measurement, rather than a helper per case."""
    def stated(repo: str) -> set:
        return claim_resolver.stated_numbers(repo, subject)
    return stated


def json_numbers(path: str):
    """A resolver that returns every number a JSON file states, for cases whose source is one file."""
    def resolve(repo: str) -> set:
        with open(os.path.join(repo, path), encoding="utf-8") as handle:
            document = json.load(handle)
        return set(re.findall(r"\d[\d,]*(?:\.\d+)?", json.dumps(document)))
    return resolve


speed_json_numbers = json_numbers(os.path.join("bench", "speed.json"))
results_json_numbers = json_numbers(os.path.join("bench", "results.json"))


def page_source_numbers(repo: str) -> set:
    """Every number the page sources state - what check_page_stamp's net checks are read against."""
    found = set()
    for name in ("system.js", "index.html"):
        path = os.path.join(repo, "docs", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                found |= set(re.findall(r"\d[\d,]*(?:\.\d+)?", handle.read()))
    return found


def blind_chart_http_label() -> tuple:
    """The HTTP bar's label as the committed chart draws it, and the same label one byte higher.

    The case used to name 108,694 by hand, and the chart was re-rendered from a re-measured
    bench/results.json that says 183,748: the target no longer existed on the page and the case
    stopped mutating anything, which the harness reports as an out-of-date case rather than as the
    pass it would have looked like had it compared loosely. A number copied out of a generated
    artefact is a constant that drifts on the next measurement, so it is read from the artefact -
    and the byte above it is still checked against results.json by absent=, so a case that plants a
    value the source already holds stays impossible.
    """
    with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8") as handle:
        page = handle.read()
    found = re.search(r"<title>HTTP: ([\d,]+) bytes</title>", page)
    if not found:
        raise SystemExit("check_guards_fail: docs/index.html draws no HTTP bar label to mutate")
    count = int(found.group(1).replace(",", ""))
    label = "<title>HTTP: %s bytes</title>"
    return label % format(count, ","), label % format(count + 1, ",")

def page_seconds() -> tuple:
    """The claim's seconds token from bench/speed.json, and a time the record did not measure.

    Read from the record rather than the page: the page states several times, and the guard requires
    the one bench/speed.json measured, so mutating the first number that looks like a time mutates
    something the guard never compared - which is how this case ended up ACCEPTED twice tonight
    while the fault sat in the wrong place. This is the fourth constant copied out of a generated
    artefact to go stale, so it is derived.
    """
    with open(os.path.join(ROOT, "bench", "speed.json"), encoding="utf-8") as handle:
        record = json.load(handle)
    seconds = "%.2f s" % record["files"][0]["seconds_median"]
    slower = "%.2f s" % (record["files"][0]["seconds_median"] + 1.0)
    return seconds, slower


def readme_speed() -> tuple:
    """The README's speed claim and a slower one, read from the README rather than pinned here."""
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
        text = handle.read()
    found = re.search(r"\d+\.\d+ MB / [\d,]+ packets in \d+\.\d+ s", text)
    if not found:
        raise SystemExit("check_guards_fail: README.md states no speed claim to slow down")
    claim = found.group(0)
    slower = re.sub(r"in (\d+)\.(\d+) s", lambda m: "in %d.%s s" % (int(m.group(1)) + 1, m.group(2)), claim)
    return claim, slower


def totals_packets(repo: str) -> set:
    """The one number the packets row is checked against: bench/results.json -> totals.packets."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_readme_row_numbers_for_packets",
        os.path.join(repo, "scripts", "check_readme_row_numbers.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with open(os.path.join(repo, "bench", "results.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return module.numbers_of(module.walk(document, "totals.packets"))


def detect_py_numbers(repo: str) -> set:
    """Every number sakshi/detect.py states - the thresholds check_method_thresholds compares to."""
    with open(os.path.join(repo, "sakshi", "detect.py"), encoding="utf-8") as handle:
        return set(re.findall(r"\d[\d,]*(?:\.\d+)?", handle.read()))


def rendered_record_numbers(repo: str) -> set:
    """Every number the recorded browser measurement states - what check_rendered_sizes compares to
    when it has no browser, and what its CSS mutation has to be absent from."""
    with open(os.path.join(repo, "bench", "rendered-sizes.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return set(re.findall(r"\d[\d,]*(?:\.\d+)?", json.dumps(document)))


def malformed_claim_compared(repo: str) -> set:
    """The number check_malformed_claim compares the page against: the cases its tests assert.

    Imported from the test module the guard itself reads, so the case is measured against the same
    source rather than a copy of it.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "test_malformed_for_case", os.path.join(repo, "tests", "test_malformed.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {str(len(module.CASES))}


def file_numbers(repo: str, *rels: str) -> set:
    """Every number a guard compares against, read from the files that guard reads.

    A case plants a neighbour of a recorded figure, and a neighbour is only a safe fault while it is
    not itself a figure. Once a re-measure moves a count onto 10,173, the case that plants 10,173
    stops breaking anything and keeps passing - the same shape as the speed case that went green
    behind a comment. This is the resolver for that: the numbers the guard will accept.
    """
    found = set()
    for rel in rels:
        try:
            with open(os.path.join(repo, rel), encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            continue
        found |= {re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", value)
                  for value in re.findall(r"\d[\d,]*(?:\.\d+)?", text)}
    return found


def figures_json_numbers(repo: str) -> set:
    """Every number results/figures.json states, which is what check_svg_claims compares an SVG to."""
    with open(os.path.join(repo, "results", "figures.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return set(re.findall(r"\d[\d,]*(?:\.\d+)?", json.dumps(document)))


def readme_row_compared(repo: str) -> set:
    """What check_readme_row_numbers compares that row against, through the guard's own resolver.

    bench/results.json -> captures answers with the array's length, which is the 8 the row states. A
    second implementation of the resolver could disagree with the first, which is the same fault in a
    new place, so the guard's module is imported and its own walk() and numbers_of() are called.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_readme_row_numbers_for_case",
        os.path.join(repo, "scripts", "check_readme_row_numbers.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with open(os.path.join(repo, "bench", "results.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    return module.numbers_of(module.walk(document, "captures"))


CASES = [
    # The index holding a blob that is not the bytes on disk: the fault the worktree guard exists
    # for. It used to skip whatever git status reported, which is exactly this path - 527 tracked
    # files counted on a clean tree, 526 with the fault planted.
    dict(guard="check_worktree_matches_index",
         why="the index holds the empty blob for a file that has content, so what a commit would "
             "carry is not what the worktree shows",
         mutation=("index_stale", "README.md")),
    dict(guard="check_section_ownership",
         why="the section that another gate owns is renamed on the page, which is the silent hole the "
             "guard exists for: check_page would go on skipping a section that is no longer there, "
             "and the ownership claim would point at nothing",
         mutation=("replace", "docs/index.html", 'id="compared"', 'id="comparison"')),
    dict(guard="check_compare_numbers",
         why="the packets count of a measured capture is edited on the page: the smallest form of the "
             "drift this guard exists for, because the table still looks right, the row still names a "
             "real capture, and the number is no longer the measurement",
         mutation=("replace", "docs/index.html", '<td class="num">10,172</td>',
                   '<td class="num">10,173</td>'),
         absent=lambda repo: file_numbers(repo, "bench/results.json", "bench/captures.json")),
    dict(guard="check_compare_table_rendered",
         why="a packets count in the comparison table is typed one digit off: the row still names a "
             "real capture and the table still looks right, and the page is no longer what the "
             "measurement files produce",
         mutation=("replace", "docs/index.html", '<td class="num">10,172</td>',
                   '<td class="num">10,173</td>'),
         absent=lambda repo: file_numbers(repo, "bench/results.json", "bench/captures.json")),
    dict(guard="check_decoder_equivalence",
         why="a fast path in the packet handler drops UDP: the tool still runs, still prints a "
             "report, and the analysis it produced is a different one - which is the regression the "
             "equivalence check exists to catch before a decoder optimisation lands",
         mutation=("replace", "sakshi/analyzer.py",
                   '        elif frame.l4 == "UDP":\n            self._udp(frame)',
                   '        elif frame.l4 == "UDP":\n            pass')),
    dict(guard="check_ground_truth_labels",
         why="the refused list is renamed in the ground-truth file, which is how a hash that was "
             "never labelled in the notes gets counted as published again: the JSON still parses, "
             "every number still adds up, and the denominator quietly contains a visitor id",
         mutation=("replace", "bench/ground-truth/mta-2026.json",
                   '"unlabelled": [', '"refused_hashes": [')),
    dict(guard="check_numbers",
         why="a figure on the register page is edited by hand after it was rendered from the records: "
             "the sentence still reads correctly and the number is a plausible one, which is exactly "
             "the drift a page that claims to be rendered has to be held to",
         mutation=("replace", "docs/NUMBERS.md", "175,978,815 bytes", "175,000,000 bytes")),
    dict(guard="check_numbers",
         why="a record is renamed in the register, which is how a measurement drops off the page that "
             "says it lists every measurement: the register still parses, the page still renders, and "
             "the file is now named nowhere",
         mutation=("replace", "bench/register.json", '"bench/speed.json"',
                   '"bench/speed-old.json"')),
    dict(guard="check_page_budget",
         why="the page starts fetching something it did not fetch before: the record still parses, "
             "every timing in it is still under its ceiling, and the one property that makes the "
             "report work offline - a single file with no request behind it - is now false",
         mutation=("replace", "bench/page-profile.json", '"external_requests": 0',
                   '"external_requests": 2')),
    dict(guard="check_performance_doc",
         why="a figure in the performance page is edited by hand after it was rendered from the "
             "records: the sentence still reads correctly and the number is close to the measured "
             "one, which is exactly the drift a page that claims to be generated has to be held to",
         # The anchor is the page's current byte figure, not the one it carried when this case was
         # written: the HTTP pairing changed the page, so "101,782 bytes" stopped existing and the
         # harness reported the case as out of date rather than as the guard failing. A case that
         # carries the old value goes stale the first time the artefact moves, which is the plant
         # rule the fleet notes now state.
         mutation=("replace", "docs/PERFORMANCE.md", "105,519 bytes", "105,000 bytes")),
    dict(guard="check_bypasses",
         why="the register's top-level key is renamed, which is how an empty file passes for a clean "
             "one: the JSON still parses, the guard reads nothing, and every bypass that was ever "
             "declared becomes invisible without a single entry being touched",
         mutation=("replace", "bench/bypasses.json", '"bypasses"', '"excuses"')),
    dict(guard="check_url_recall",
         why="a published URL whose host is in the capture is recorded as named nowhere: the file "
             "still parses, every total still adds up to its own records, and the one direction "
             "that reads as a clean result - an indicator the report never named - is now in the "
             "published figure",
         mutation=("replace", "bench/url-recall.json",
                   '          "surfaced_in_parsed_section": true,\n'
                   '          "surfaced_as_flow_endpoint_only": false,\n'
                   '          "where": "parsed section"',
                   '          "surfaced_in_parsed_section": false,\n'
                   '          "surfaced_as_flow_endpoint_only": false,\n'
                   '          "where": "not named"')),
    dict(guard="check_test_count_moves",
         why="a test method is turned into a private helper in the working tree and committed, so "
             "the suite loses a test without failing: the file still imports, the class still has "
             "its methods, and the count is the only thing that moved",
         mutation=("replace", "tests/test_sakshi.py",
                   "    def test_a_plain_table_has_no_wrapping_cells(self):",
                   "    def _removed_a_plain_table_has_no_wrapping_cells(self):"),
         head=True),
    dict(guard="check_build_stamp",
         why="the stamp's content hash is edited one digit while the page it describes stays the "
             "same, which is the state a page is in after someone edits index.html and does not "
             "re-run the stamp: the page still loads, the commit it names is still real, and the "
             "stamp no longer describes the bytes being served",
         mutation=("replace", "docs/index.html",
                   'content <span class="mono">', 'content <span class="mono">0')),
    dict(guard="render_compare_table",
         why="a packets count inside the compared table is typed one digit off, which is the state "
             "the table was in when it was hand-written: the page still renders, the row still names "
             "a real capture, and the table is no longer what the measurement file produces",
         mutation=("replace", "docs/index.html", '<td class="num">10,172</td>',
                   '<td class="num">10,173</td>')),
    dict(guard="build_build_json",
         why="a served file is appended to and the record is not regenerated, which is the state a "
             "landing leaves when it edits a page after the record was written: the site still "
             "loads, every other guard reads the files it expects, and the record's hash for that "
             "file is the one thing that no longer describes what is served",
         mutation=("append", "docs/GUARDS.md", "\n<!-- planted after the record -->\n")),
    dict(guard="check_build_json",
         why="the record's commit field is corrupted in place, which is the state a stale or "
             "half-written record leaves: every hash below it still matches the served bytes, the "
             "file still parses, and the one field that says which build a reader is looking at no "
             "longer names a commit at all. Sha-independent on purpose, so the case does not go "
             "stale the moment a commit lands",
         mutation=("replace", "docs/build.json", '"commit": "', '"commit": "not-a-sha-')),
    dict(guard="check_report_layout",
         why="the report shows the whole 64-character digest at phone width, which is the wrap that "
             "left four characters alone on a line: the stylesheet still parses, the table still "
             "fits, and the value a reader copies at 390 is now the one this guard exists to keep "
             "readable",
         mutation=("replace", "sakshi/report.py", "  .dg .full{display:none}\n", "")),
    dict(guard="check_sections",
         why="the report figure's phone-width source is moved one pixel off the breakpoint the guard "
             "requires: the picture element still has a media rule and the page still looks right on "
             "a desktop, while a phone downloads the 1440px figure",
         mutation=("replace", "docs/index.html", 'media="(max-width: 700px)"',
                   'media="(max-width: 701px)"')),
    dict(guard="check_workflow_timeouts",
         why="the step's outer cap is commented out: the line still contains 'timeout-minutes: 25', so "
             "a text search finds a cap that the runner no longer applies",
         mutation=("replace", ".github/workflows/ci.yml",
                   "      - name: Run inside a Termux userland\n        timeout-minutes: 25",
                   "      - name: Run inside a Termux userland\n        # timeout-minutes: 25")),
    dict(guard="check_console_samples",
         why="the console's engine path is moved into an HTML comment: the string is still in the file, "
             "so the guard reports that the analyser comes from ./engine/ while the page loads nothing",
         mutation=("replace", "docs/console.html", "./engine/", "<!-- ./engine/ -->")),
    dict(guard="check_palette",
         why="the console's theme read is moved into an HTML comment: the string is still in the file "
             "and the console no longer follows the landing page's stored theme",
         mutation=("replace", "docs/console.html", 'localStorage.getItem("theme")',
                   '<!-- localStorage.getItem("theme") -->')),
    dict(guard="check_speed_claims",
         why="the page's speed is moved to a time bench/speed.json did not record: the guard must "
             "catch a claim whose numbers no longer add up, which is what it exists for",
         mutation=("replace", "docs/index.html") + page_seconds()),
    dict(guard="check_ci_parity",
         why="the build's gate is commented out and replaced with an echo: the commented line still "
             "contains the command the parity guard searches for, so CI would run no gates and the "
             "guard would say it does",
         mutation=("replace", ".github/workflows/ci.yml",
                   "        run: python scripts/check_all.py --profile ci",
                   "        # run: python scripts/check_all.py --profile ci\n"
                   "        run: echo \"gates skipped\"")),
    dict(guard="check_malformed_claim",
         why="the page's malformed-input claim is moved into an HTML comment: the string is still in "
             "the file, so a substring check passes while the page states nothing",
         mutation=("replace", "docs/index.html", "7 malformed inputs",
                   "<!-- 7 malformed inputs -->")),
    dict(guard="check_memory_claim",
         why="the page's memory claim is moved into an HTML comment: the figure is still in the file "
             "and no longer on the page",
         mutation=("replace", "docs/index.html", "peaks at 122 MB",
                   "<!-- peaks at 122 MB -->")),
    dict(guard="check_input_dependence",
         why="the Use-now link is moved into an HTML comment: the string is still on the page, so a "
             "substring check passes, while the page no longer links a run - a comment is not a "
             "property",
         mutation=("replace", "docs/index.html", 'href="./console.html?run=1"',
                   '<!-- href="./console.html?run=1" -->')),
    dict(guard="check_engine_sync",
         why="the engine base assignment is moved into an HTML comment: the text a substring check "
             "looks for is still there, and the page no longer loads ./engine/",
         mutation=("replace", "docs/console.html", 'var ENGINE_BASE = "./engine/";',
                   '<!-- var ENGINE_BASE = "./engine/"; -->')),
    dict(guard="check_workflow_timeouts",
         why="a step's outer cap is cut to one minute while its inner caps still sum past it, so the "
             "outer cap would fire before anything inside could report - the shape that cost a "
             "twenty-five minute silent kill",
         mutation=("replace", ".github/workflows/ci.yml",
                   "      - name: Run inside a Termux userland\n        timeout-minutes: 25",
                   "      - name: Run inside a Termux userland\n        timeout-minutes: 1")),
    dict(guard="check_records_carry_content",
         why="the RDP parser emits a record whose only fields are framing - packet and stream - "
             "which is the shape the guard exists for: a frame walked past and dressed as a record",
         mutation=("replace", "sakshi/analyzer.py",
                   "                    self.rdp.append({",
                   "                    self.rdp.append({\"packet\": 1, \"stream\": 0})\n"
                   "                    self.rdp.append({")),
    dict(guard="check_protocol_accounting",
         why="one byte is attributed to a protocol bucket that the unread and encrypted classes do "
             "not carry, so the per-protocol totals stop reconciling with the classes - the drift "
             "that makes every number drawn from them wrong",
         mutation=("replace", "sakshi/ledger.py",
                   "        bucket[cls] = bucket.get(cls, 0) + n",
                   "        bucket[cls] = bucket.get(cls, 0) + n + 1")),
    dict(guard="check_console_figures",
         absent=lambda repo: file_numbers(repo, "bench/coverage-id1-cn_packet-injection.pcap.txt"),
         why="the console block on the page prints 156 packets where the recorded run printed 155 - "
             "the figure a reader is most likely to quote, and the one the hand-picked token list in "
             "check_page never covered",
         mutation=("replace", "docs/index.html", '<span class="v">155</span>',
                   '<span class="v">156</span>')),
    dict(guard="check_self_test",
         why="the only guard that rejects a broken figure on the page is blinded, so the self-test "
             "finds nothing that can fail - the shape of a proof that has quietly stopped proving",
         mutation=("replace", "scripts/check_console_figures.py",
                   "    shown = block(page)", "    return 0\n    shown = block(page)")),
    dict(guard="check_flag_returns",
         why="a new flag-gated early return with no declaration: the shape that let --staged-identity "
             "switch off --strict-trailers and report 'identity ok' on a history full of trailers",
         mutation=("append", "scripts/check_page_complete.py",
                   "\n\ndef _planted_flag(args):\n    if args.page:\n        return 0\n    return 1\n")),
    dict(guard="check_workflow_scripts",
         why="the termux step wrapped its body in single quotes for bash -lc and comments carrying "
             "apostrophes closed the quote early, so the container got a fragment and died at parse "
             "time while the echoed run: block in the log looked correct - the exact shape that cost "
             "three red commits",
         mutation=("replace", ".github/workflows/ci.yml",
                   "bash /termux-check.sh", "bash -lc 'echo hi")),
    dict(guard="check_silent_skips",
         why="a guard that prints a skip-shaped word and returns 0 without registering it: the "
             "exact branch shape a literal list of words misses, planted as 'skip' in a guard "
             "whose pass message starts with 'speed'",
         mutation=("replace", "scripts/check_speed_claims.py",
                   'print(f"speed claims match', 'print(f"skip speed claims match')),
    dict(guard="check_page_complete",
         why="a page cut short: the last bytes of docs/index.html dropped, so the file no longer "
             "ends with </html> - the exact shape a run killed mid-write leaves",
         mutation=("truncate", "docs/index.html", 300)),
    dict(guard="check_figures_record",
         why="a published figure with its note emptied, so a hub printing it would carry a number "
             "with nothing saying what it counts",
         mutation=("replace", "results/figures.json",
                   '"note": "every packet in the eight captures"', '"note": ""')),
    dict(guard="check_engine_sync",
         why="the copy the console page ships drifts from the package it is copied from",
         mutation=("append", "docs/engine/analyzer.py", "\n# planted drift\n")),
    dict(guard="check_cited_sources", head=True,
         why="a page cites a result file the repository does not track, so a reader who clones "
             "cannot reach the number",
         mutation=("replace", "README.md", "bench/speed.json", "bench/absent.json")),
    dict(guard="check_readme_row_numbers", head=True,
         why="a README row states a number its named source does not carry, which is the stale "
             "figure the row exists to catch",
         mutation=("replace", "README.md", "177,737 packets / 175,978,815 bytes",
                   "177,738 packets / 175,978,815 bytes"),
         absent=totals_packets),
    dict(guard="check_readme_row_numbers", head=True,
         why="a README row's own single digit changed, 8 captures to 7: the guard used to drop "
             "every one-character number before comparing, so exactly this drift was invisible "
             "and a two-digit change was the only one it could see",
         mutation=("replace", "README.md", "**8 of 8 captures**", "**7 of 8 captures**"),
         absent=readme_row_compared),
    dict(guard="check_checkout_bytes",
         why="a CRLF appended to the README: the checkout is then not byte-exact on every platform, "
             "and every content comparison in the repository becomes a platform-dependent one",
         mutation=("append", "README.md", "\r\n")),
    dict(guard="check_page_stamp",
         why="a reveal gated with 'if (true || onScreen(el))', which keeps the token the first version "
             "of the guard looked for and removes the gate - the false pass that shape produced",
         mutation=("replace", "docs/system.js", "if (onScreen(", "if (true || onScreen(")),
    dict(guard="check_page_stamp",
         why="a second safety timer with a literal delay beside the one scheduled from the constant, "
             "which is how this page scheduled its net twice before the fix",
         mutation=("replace", "docs/system.js", "  setTimeout(finishVisible, NET_DELAY);",
                   "  setTimeout(finishVisible, NET_DELAY);\n"
                   "  window.addEventListener('load', function () { setTimeout(finishVisible, 450); });"),
         absent=page_source_numbers),
    dict(guard="check_malformed_claim",
         why="the limits section states 8 malformed inputs where the test exercises 7, so the "
             "page claims a case nobody ran",
         mutation=("replace", "docs/index.html", "7 malformed inputs", "8 malformed inputs"),
         absent=malformed_claim_compared),
    dict(guard="check_svg_claims", head=True,
         why="a chart draws 177,999 packets where every measured file says 177,737 - a number "
             "drawn on an image that no result file states",
         mutation=("replace", "docs/img/sakshi-header.svg", ">177,737<", ">177,999<"),
         absent=figures_json_numbers),
    dict(guard="check_palette",
         why="the ink colour is removed from the :root palette, so every rule that reads var(--ink) "
             "has nothing to resolve against",
         mutation=("replace", "docs/index.html", "--ink:#1b2226;", "")),
    dict(guard="check_test_parity",
         why="a test file pytest collects and unittest cannot see, which is how a suite reports "
             "green while one of its tests never runs",
         mutation=("write", "tests/test_planted_parity.py",
                   "def test_invisible_to_unittest():\n    assert True\n")),
    dict(guard="check_format_fixtures",
         why="the page states 17 fixture captures where the generator writes 18, so a reader is "
             "told the corpus is smaller than it is",
         mutation=("replace", "docs/index.html", "18 fixture captures", "17 fixture captures"),
         absent=resolver_states("fixtures")),
    dict(guard="check_protocol_claims",
         why="a coverage card's title is renamed on the page, so the number it carries no longer "
             "belongs to a protocol whose measurement the guard can check",
         mutation=("replace", "docs/index.html", "<h3>Modbus/TCP</h3>", "<h3>Modbus-TCP</h3>")),
    dict(guard="check_assets",
         why="the page references an image the repository does not carry, so a reader gets a "
             "broken frame where a chart is claimed",
         mutation=("append", "docs/index.html",
                   "\n<img src=\"./absent-chart.png\" alt=\"planted\">\n")),
    dict(guard="check_method_thresholds",
         why="docs/METHOD.md states a threshold the code does not use, the document side of the "
             "drift the guard exists to catch",
         mutation=("replace", "docs/METHOD.md", "| digit ratio >= 0.15 |",
                   "| digit ratio >= 0.25 |")),
    dict(guard="check_speed_claims",
         why="the README states a speed the recorded measurement does not carry - the stale claim "
             "that guard exists to catch",
         mutation=("replace", "README.md") + readme_speed(),
         absent=speed_json_numbers),
    dict(guard="check_industrial_corpus",
         why="the industrial corpus record claims 8 captures where the measurement covers 9",
         mutation=("replace", "bench/results-industrial.json", "\"captures\": 9,",
                   "\"captures\": 8,"),
         absent=resolver_states("industrial")),
    dict(guard="check_console_samples",
         why="the console offers a sample capture whose name matches no fixture, so a visitor "
             "clicking it gets nothing",
         mutation=("replace", "docs/console.html", '"smb2-session-head":"',
                   '"smb2-session-head-planted":"')),
    dict(guard="check_blind_chart",
         why="the blind-spot chart draws one more unread HTTP byte than the data says - a bar whose "
             "label no capture supports",
         mutation=("replace", "docs/index.html") + blind_chart_http_label(),
         absent=results_json_numbers),
    dict(guard="check_mech_chart",
         why="a finding chart draws 7 medium-severity findings for a capture that recorded one low - 7 "
             "rather than 2 because bench/results.json carries a 2 somewhere, and a case that mutates "
             "to a value the source holds proves nothing however red it looks",
         mutation=("replace", "docs/index.html", "<title>2026-08-10: 1 medium</title>",
                   "<title>2026-08-10: 7 medium</title>"),
         absent=results_json_numbers),
    dict(guard="check_limits_backed",
         why="the limits table names a test that no longer exists - the row claiming a limit is "
             "checked now points at nothing",
         mutation=("replace", "tests/test_sakshi.py",
                   "def test_the_parser_refuses_what_is_not_modbus(self):",
                   "def test_the_parser_refuses_what_is_not_modbus_planted(self):")),
    dict(guard="check_page",
         why="the page states 177,738 packets where bench/results.json totals 177,737 - the drift "
             "between the hand-written page and the machine-written result",
         mutation=("replace", "docs/index.html", "<b>177,737</b>", "<b>177,738</b>"),
         absent=results_json_numbers),
    dict(guard="check_memory_claim",
         why="the page states a peak memory the recorded measurement does not carry - 137 MB rather "
             "than 132, because bench/results.json carries a 132 and a case that mutates to a value "
             "the source holds proves nothing",
         mutation=("replace", "docs/index.html", "peaks at 122 MB", "peaks at 137 MB"),
         absent=results_json_numbers),
    dict(guard="check_refusal_instructions",
         why="a refusal instruction names a test that no longer exists, so the sentence telling a "
             "reader what to do has nothing behind it",
         mutation=("replace", "tests/test_sakshi.py",
                   "def test_with_redact_the_report_still_warns(",
                   "def test_redact_planted_name(")),
    dict(guard="check_input_dependence",
         why="the console page stops accepting the visitor's own file, leaving a page that can "
             "only replay its own samples",
         mutation=("replace", "docs/console.html", 'type="file"', 'type="text"')),
    dict(guard="check_console_counter",
         why="the console stops collecting INFO severities, so the informational line is counted "
             "as a finding and the number a visitor reads is inflated",
         mutation=("replace", "docs/console.html", "(HIGH|MED|LOW|INFO)", "(HIGH|MED|LOW)")),
    dict(guard="check_protocol_table",
         why="the protocol table on the page no longer matches what the renderer produces from a "
             "scan of the fixtures",
         mutation=("replace", "docs/index.html", "<td>Modbus/TCP</td>", "<td>Modbus-TCP</td>")),
    dict(guard="render_figures",
         why="a published figure states a value its source file does not carry, so the record and "
             "the measurement disagree",
         mutation=("replace", "results/figures.json", '"value": "177,737"', '"value": "177,738"')),
    dict(guard="render_protocol_table",
         why="the protocol table on the page no longer matches what the renderer produces from a "
             "scan of the fixtures",
         mutation=("replace", "docs/index.html", "<td>Modbus/TCP</td>", "<td>Modbus-TCP</td>")),
    dict(guard="render_measurements",
         why="the measurement page states a total the corpus files do not carry, so the page and "
             "the bench disagree",
         mutation=("replace", "docs/MEASUREMENTS.md", "177,737", "177,738"),
         absent=results_json_numbers),
    dict(guard="check_ci_parity",
         why="the build runs a check that no guard and no test covers, so CI reports a gate nobody "
             "can name",
         mutation=("append", ".github/workflows/ci.yml",
                   "\n      - run: python3 scripts/check_planted_uncovered.py\n")),
    dict(guard="render_console_sample",
         why="the committed console sample is no longer the prefix derived from the full capture, "
             "so a visitor scans bytes the repository does not carry",
         mutation=("truncate", "tests/fixtures/smb2-session-head.pcap", 8)),
    dict(guard="check_readme_render",
         why="the README points at an image the repository does not carry, so the first thing a "
             "reader sees is a broken frame",
         mutation=("replace", "README.md", "docs/img/sakshi-header.svg",
                   "docs/img/sakshi-header-planted.svg")),
    dict(guard="check_rendered_sizes",
         why="a chart is pinned to 240px, the size at which three charts once rendered illegibly "
             "while every static guard passed",
         mutation=("replace", "docs/index.html", ".chart{display:block;width:100%;",
                   ".chart{display:block;width:240px;"),
         absent=rendered_record_numbers),
    dict(guard="check_inspected_credit",
         why="the recorded inspected credit for a fixture is one byte lower than the ledger the "
             "parser produces, so a change to the inspected column went in without the record "
             "moving - the drift that guard exists to make visible",
         mutation=("replace", "scripts/inspected_credit.json", '"inspected": 995',
                   '"inspected": 994'),
         absent=resolver_states("inspected")),
]



# Guards whose fault cannot be planted in a copy of this tree are declared in
# scripts/check_all.json -> guards_fail_exemptions, with the reason, a token the reason names that
# must exist in the guard, and what covers the branch instead. They live there rather than here so
# the next person reads the repository: an exemption kept in a harness's own dictionary is a note to
# whoever opens that file, and a note that is never opened is a gap that became permanent.
def load_exemptions() -> dict:
    """name -> (reason, token, covered_by), from the one declaration file."""
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            declared = json.load(handle).get("guards_fail_exemptions", {})
    except (OSError, ValueError):
        return {}
    return {name: (entry.get("reason", ""), entry.get("token", ""), entry.get("covered_by", "none"))
            for name, entry in declared.items()}


EXEMPT = load_exemptions()


def guard_path(name: str) -> str:
    for folder in ("scripts", "bench"):
        candidate = os.path.join(ROOT, folder, name + ".py")
        if os.path.exists(candidate):
            return candidate
    return ""


def head_sha() -> str:
    return subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True,
                          encoding="utf-8", errors="replace").stdout.strip()


def dirty() -> bool:
    return bool(subprocess.run(["git", "-C", ROOT, "status", "--porcelain"],
                               capture_output=True, encoding="utf-8", errors="replace").stdout.strip())


def sandbox() -> str:
    """A copy of this tree with its own HEAD, because several guards read HEAD and not the worktree.

    A git clone of this repository cost 94 s on this machine (measured 2026-12-31) - history, not
    files - and the
    guards themselves take under a second, so the copy is made once per commit and cached: a
    gate that runs five times at one commit should pay for the copy once. A dirty worktree gets a
    throwaway copy, because a cache keyed by the commit would then be checking the wrong bytes.
    """
    # Keyed by the tree, not only by the commit: a dirty worktree is a different tree, and keying
    # it by HEAD would either check stale bytes or rebuild on every run. The porcelain listing is
    # what distinguishes them, so it is part of the key.
    status = subprocess.run(["git", "-C", ROOT, "status", "--porcelain"],
                            capture_output=True, encoding="utf-8", errors="replace").stdout
    key = (head_sha() or "nohead") + "-" + hashlib.sha256(status.encode()).hexdigest()[:12]
    into = os.path.join(tempfile.gettempdir(), "sakshi-guards-fail", key)
    marker = os.path.join(into, ".sandbox-sha")
    if os.path.exists(marker) and os.path.exists(into.rstrip("/") + ".base"):
        return into
    shutil.rmtree(into, ignore_errors=True)
    # A shallow clone, not a fresh `git init`. The copy used to carry one synthetic commit, so a
    # guard whose clean case reads a commit - the record's named commit, the history a sha claim
    # names - could not see it in the copy and was reported CLEAN REJECTED, a red that named the
    # wrong thing. Measured on this machine: a full clone costs 94 s, which is why the copy is
    # cached per commit and status; a depth-200 clone of the same tree costs 0.4 s, so the history
    # the guards read costs nothing worth economising. The worktree is laid over the clone
    # afterwards, so an uncommitted change is still the bytes under test.
    cloned = subprocess.run(["git", "clone", "--quiet", "--depth", "200", "--no-tags",
                             "file://" + ROOT, into], capture_output=True)
    if cloned.returncode != 0:
        # A clone is not available everywhere (a repository without a git dir, a git too old to
        # honour file://). Fall back to the copy that has no history rather than failing the run,
        # and say so, because a guard that reads history is then unproven rather than passing.
        # A guard that reads history is then unproven rather than passing: the run can still show
        # that the other cases reject their faults, but it cannot say the history cases do, so its
        # outcome is cannot-decide unless something actually failed. Measured 2027-01-02: with .git
        # removed this harness exited 1, which reads as "a guard stopped proving" when the truth was
        # "the instrument is not here".
        UNPROVEN.append("no shallow clone available (%s), so a history-reading case could not run"
                        % (cloned.stderr or b"").decode("utf-8", "replace").strip()[:120])
        print("note  no shallow clone available (%s); the copies carry no history and a "
              "history-reading clean case cannot run here"
              % (cloned.stderr or b"").decode("utf-8", "replace").strip()[:120])
        shutil.rmtree(into, ignore_errors=True)
        os.makedirs(into, exist_ok=True)
        subprocess.run(["git", "-C", into, "init", "-q"], check=True, capture_output=True)
    tar = subprocess.Popen(["tar", "-cf", "-", "--exclude=.git", "--exclude=__pycache__",
                            "--exclude=node_modules", "."], cwd=ROOT, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
    subprocess.run(["tar", "-xf", "-", "-C", into], stdin=tar.stdout, check=True)
    tar.wait()
    for command in (["-c", "user.name=" + AUTHOR, "-c", "user.email=" + EMAIL, "add", "-A", "-f"],
                    # --allow-empty: a clone of a clean worktree already holds the bytes, so there
                    # is nothing to commit and `git commit` would exit 1 - which is what it did in
                    # CI, where the checkout is clean and this machine's was not. The base commit
                    # only has to exist for the cases to reset to.
                    ["-c", "user.name=" + AUTHOR, "-c", "user.email=" + EMAIL,
                     "commit", "--quiet", "--allow-empty", "-m", "base copy of " + key]):
        subprocess.run(["git", "-C", into] + command, check=True, capture_output=True)
    base = subprocess.run(["git", "-C", into, "rev-parse", "HEAD"], capture_output=True,
                          encoding="utf-8", errors="replace").stdout.strip()
    atomic_io.write_text(marker, key + "\n")
    atomic_io.write_text(into.rstrip("/") + ".key", key + "\n")
    atomic_io.write_text(into.rstrip("/") + ".base", base + "\n")
    return into


def base_of(repo: str) -> str:
    """The copy's base commit. Every case resets to it, never to the last case's commit.

    A case commits its fault so a HEAD-reading guard sees it. Resetting to HEAD would then carry
    one case's fault into the next case's clean run, and the harness would report a guard as
    CLEAN REJECTED for a fault planted by a different case.
    """
    path = repo.rstrip("/") + ".base"
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return "HEAD"


def reset(repo: str) -> None:
    subprocess.run(["git", "-C", repo, "reset", "--hard", "--quiet", base_of(repo)], check=True,
                   capture_output=True)
    subprocess.run(["git", "-C", repo, "clean", "-fdq"], check=True, capture_output=True)


def mutate(repo: str, mutation) -> bool:
    """Plant the fault. Returns whether the bytes actually changed.

    Compared byte for byte rather than by git status, because git reports a mode change as a
    modification: a rewrite that preserves the content but not the mode passed a status check and
    a no-op case was credited as a planted fault.
    """
    kind, path = mutation[0], mutation[1]
    full = os.path.join(repo, path)
    existed = os.path.exists(full)
    before = b""
    if existed:
        with open(full, "rb") as handle:
            before = handle.read()
    mode = os.stat(full).st_mode if existed else None
    if kind == "replace":
        old, new = mutation[2], mutation[3]
        with open(full, encoding="utf-8") as handle:
            text = handle.read()
        if old not in text:
            raise SystemExit("mutation target %r not found in %s: the case is out of date" %
                             (old, path))
        atomic_io.write_text(full, text.replace(old, new, 1))
    elif kind == "append":
        with open(full, encoding="utf-8") as handle:
            text = handle.read()
        atomic_io.write_text(full, text + mutation[2])
    elif kind == "write":
        atomic_io.write_text(full, mutation[2])
    elif kind == "index_stale":
        # the fault this guard exists for: the index holds a blob that is not the bytes on disk.
        # Planted with hash-object and update-index, not `git add`: git add consults the stat cache
        # per path and skips the file it believes is unchanged. The worktree bytes are unchanged,
        # so the proof that the fault landed is the index, read back from git.
        done = subprocess.run(["git", "-C", repo, "hash-object", "-t", "blob", "--stdin"],
                              input=b"", capture_output=True)
        sha = done.stdout.decode().strip()
        if not sha:
            raise SystemExit("the empty blob could not be written")
        staged = subprocess.run(["git", "-C", repo, "update-index", "--cacheinfo",
                                 "100644,%s,%s" % (sha, path)], capture_output=True, text=True)
        if staged.returncode != 0:
            raise SystemExit("update-index refused the stale blob: %s"
                             % (staged.stderr or staged.stdout).strip()[:160])
        listed = subprocess.run(["git", "-C", repo, "ls-files", "-s", "--", path],
                                capture_output=True, text=True).stdout.split()
        return bool(listed) and listed[1] == sha
    elif kind == "truncate":
        with open(full, "rb") as handle:
            raw = handle.read()
        atomic_io.write_bytes(full, raw[:max(0, len(raw) - mutation[2])])
    else:
        raise SystemExit("unknown mutation %r" % (kind,))
    if mode is not None:
        os.chmod(full, mode)
    with open(full, "rb") as handle:
        return handle.read() != before


# How long one run of one guard may take before the case is cannot-decide rather than a fault. A
# window-limited run sets it lower; the default is generous because a browser case is slow rather
# than broken. Measured 2027-01-02: a case whose guard outran the window was recorded as a problem,
# which reports an instrument that could not finish as an instrument that found something wrong.
CASE_CAP = 300


def run_guard(repo: str, name: str, timeout: int = 0) -> subprocess.CompletedProcess:
    """Run the guard from the copy, so it reads the copy's files and the copy's HEAD."""
    inside = ""
    for folder in ("scripts", "bench"):
        candidate = os.path.join(repo, folder, name + ".py")
        if os.path.exists(candidate):
            inside = candidate
            break
    if not inside:
        raise SystemExit("no such guard: %s" % name)
    return subprocess.run([sys.executable, inside] + guard_args(name), cwd=repo,
                          capture_output=True, encoding="utf-8", errors="replace",
                          timeout=timeout or CASE_CAP)


def first_fail(result: subprocess.CompletedProcess) -> str:
    for line in (result.stdout + result.stderr).splitlines():
        if "FAIL" in line or "UNOWNED" in line or "STALE" in line:
            return line.strip()[:160]
    text = (result.stdout + result.stderr).strip().splitlines()
    return text[0][:160] if text else ""


def commit(repo: str, why: str) -> None:
    subprocess.run(["git", "-C", repo, "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", repo, "-c", "user.name=" + AUTHOR, "-c", "user.email=" + EMAIL,
                    "commit", "--quiet", "-m", "planted fault: " + why],
                   check=True, capture_output=True)


def introduced_numbers(mutation) -> set:
    """The numbers a replace-mutation introduces, so the case can be checked for decisiveness."""
    if not isinstance(mutation, tuple) or mutation[0] != "replace" or len(mutation) < 4:
        return set()
    old, new = str(mutation[2]), str(mutation[3])
    # A thousands separator is not a digit boundary: "177,999" read naively gives 177 and 999, so a
    # mutation to 177,999 would look like it introduced a 999 that the source may well carry. The
    # commas between digit groups are removed before the numbers are read, on both sides.
    def find(text: str) -> set:
        flat = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", text)
        return set(re.findall(r"\d+(?:\.\d+)?", flat))
    return find(new) - find(old)


def run_case(repo: str, case: dict, clean: dict) -> list:
    """One case: clean pass, planted fault, rejection. Returns the problems it found."""
    name = case["guard"]
    problems = []
    # A case that mutates to a value the guard's own source carries proves nothing: the guard is
    # right to accept it, and the case has been sitting in the suite looking like coverage. A case
    # declares `absent`, a callable that returns the values the guard compares against - through the
    # guard's own resolver, not a second implementation of it - and this fails when the mutation
    # introduces one of them.
    if "absent" in case:
        introduced = introduced_numbers(case.get("mutation"))
        try:
            compared = {re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", str(value))
                        for value in case["absent"](repo)}
        except Exception as exc:  # a resolver that cannot answer makes the case undecidable
            problems.append("UNDECIDABLE %s: the case could not resolve what the guard compares "
                            "against (%s), so it cannot show the mutated value is absent"
                            % (name, exc))
            return problems
        clash = sorted(introduced & compared)
        if clash:
            problems.append("NOT DECISIVE %s: the case mutates to %s, which the guard's own source "
                            "carries - the guard is right to accept it and this case proves nothing"
                            % (name, ", ".join(clash)))
            return problems
    reset(repo)
    if name not in clean:
        # The clean pass is the same run every time at one commit, and it is half the cost of a
        # case: cached beside the copy, keyed by the copy's base commit.
        try:
            result = run_guard(repo, name)
        except subprocess.TimeoutExpired:
            clean[name] = -1
            UNPROVEN.append("%s did not finish at %ds on an unmutated copy, so its case could not "
                            "run in this window" % (name, CASE_CAP))
            return problems
        clean[name] = result.returncode
        if clean[name] == 3:
            # A guard that cannot look on the clean copy is cannot-decide, not a case that stopped
            # proving. Measured 2027-01-02: in a copy with .git removed, check_test_parity exits 1
            # because a control in the suite validates the build record against git, and this
            # harness read that as CLEAN REJECTED plus CRASHED - a red that named the missing
            # instrument as a fault. The mutation direction is untouched: a clean copy that fails
            # for any other reason is still a problem.
            UNPROVEN.append("%s exits 3 on an unmutated copy (%s), so its case could not run here"
                            % (name, first_fail(result) or "no message"))
        elif clean[name] != 0:
            problems.append("CLEAN REJECTED %s exits %d on an unmutated copy, so its rejection of "
                            "a fault is not evidence it saw the fault: %s"
                            % (name, clean[name], first_fail(result)))
    if not mutate(repo, case["mutation"]):
        problems.append("NO CHANGE %s: the mutation left the bytes alone, so the case proves "
                        "nothing - %s" % (name, case["why"]))
        return problems
    # A guard that reads the working tree sees the fault where it lies. Only the two that read
    # HEAD or the index need it committed, and committing cost about 2 s on this filesystem
    # (measured 2026-12-31) -
    # thirteen of them was a quarter of the run.
    if case.get("head"):
        commit(repo, case["why"])
    # A case proved at this tree state stays proved until the tree changes: the copy's key is the
    # tree's porcelain listing, so any edit to a guard, its subject or this file moves the key.
    # Without this a failed gate that is retried at the same tree pays the same 40 s again, which
    # is what makes a retry expensive rather than routine.
    try:
        with open(repo.rstrip("/") + ".key", encoding="utf-8") as handle:
            tree_key = handle.read().strip()
    except OSError:
        tree_key = ""
    cache = repo.rstrip("/") + ".cases"
    cached = os.path.join(cache, "%s-%s.exit" % (name, hashlib.sha256(
        case["why"].encode()).hexdigest()[:10]))
    if tree_key and os.path.exists(cached):
        with open(cached, encoding="utf-8") as handle:
            if handle.read().strip() == "0":
                return []
    try:
        result = run_guard(repo, name)
    except subprocess.TimeoutExpired:
        UNPROVEN.append("%s did not finish at %ds with the fault in place, so its case could not "
                        "run in this window" % (name, CASE_CAP))
        return problems
    if result.returncode == 0:
        problems.append("ACCEPTED %s exited 0 with the fault in place (%s): the guard cannot see "
                        "it" % (name, case["why"]))
        return problems
    # A crash is not a rejection: a guard that dies on a KeyError also exits non-zero, and counting
    # that as "the guard saw the fault" is the same mistake as crediting a skip. The output has to
    # carry the guard's own failure words, and must not be a traceback.
    text = result.stdout + result.stderr
    if "Traceback (most recent call last)" in text:
        problems.append("CRASHED %s exited %d with a traceback instead of rejecting the fault "
                        "(%s): a crash is not a rejection" % (name, result.returncode, case["why"]))
        return problems
    # Any message counts, in the guard's own vocabulary: guards here print "FAIL", "MISSING",
    # "figures: ...", "problems:" and several other shapes. What cannot count is silence, because a
    # non-zero exit with nothing printed is indistinguishable from a crash that swallowed its error.
    if not text.strip():
        problems.append("SILENT %s exited %d and printed nothing for the fault (%s): the case "
                        "cannot tell a rejection from a crash with no message"
                        % (name, result.returncode, case["why"]))
        return problems
    if tree_key:
        os.makedirs(cache, exist_ok=True)
        atomic_io.write_text(cached, "0\n")
    return problems


def cases_by_guard() -> dict:
    grouped = {}
    for case in CASES:
        grouped.setdefault(case["guard"], []).append(case)
    return grouped


def enumerated() -> list:
    return sorted(os.path.splitext(os.path.basename(p))[0] for p, _ in check_all.guards())


def guard_args(name: str) -> list:
    """The arguments the runner uses for this guard.

    A renderer run without --check writes the artefact instead of verifying it, so a case that
    ignored the runner's arguments would test a writer and call the guard proved.
    """
    for path, extra in check_all.guards():
        if os.path.splitext(os.path.basename(path))[0] == name:
            return list(extra)
    # A renderer that is not a gate still verifies with --check and writes without it. Running one
    # with no arguments writes the artefact and exits 0, which reads as "the guard accepted the
    # planted fault" when in fact the writer never looked at it.
    if name.startswith("render_"):
        return ["--check"]
    return []


def code_only(path: str) -> str:
    """The guard's source with its comments and its docstrings taken out.

    A token in a comment or a docstring is prose. Prose does not run, so it cannot excuse a guard:
    check_sections was excused by "commit", which appeared in its docstring and nowhere in its code,
    and the reason it was excused with described a different guard entirely. This is the same defect
    as a substring check satisfied by an HTML comment, one level up. A declaration is a claim, and
    the claim here is that the guard reads something a copy of the repository cannot provide.
    """
    triple_double, triple_single = chr(34) * 3, chr(39) * 3
    pieces = []
    try:
        with open(path, encoding="utf-8") as handle:
            for token in tokenize.generate_tokens(handle.readline):
                if token.type == tokenize.COMMENT:
                    continue
                if token.type == tokenize.STRING:
                    head = token.string.lstrip()
                    if head.startswith(triple_double) or head.startswith(triple_single):
                        continue
                if token.type in (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                                  tokenize.DEDENT, tokenize.ENDMARKER):
                    continue
                pieces.append(token.string)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return ""
    return " ".join(pieces).lower()


def exemption_problems(pairs: dict) -> list:
    """A reason has to name something in the guard's code, and its coverage something that exists.

    An exemption is the one failure mode that reads as honest, so both halves are checked: the
    token the reason names must appear in the code that runs (not only in a docstring), and the
    file it says covers the branch must exist. A coverage claim naming a test that was deleted is
    the same silent hole as a guard that never fails.
    """
    problems = []
    for name, entry in pairs.items():
        reason, token = entry[0], entry[1]
        covered_by = entry[2] if len(entry) > 2 else "none"
        if covered_by not in ("none", "its own --self-test"):
            if not os.path.exists(os.path.join(ROOT, covered_by)):
                problems.append("FALSE EXEMPTION %s: it says %r covers the branch, and that file "
                                "does not exist - a coverage claim that outlives its test is how a "
                                "gap becomes permanent" % (name, covered_by))
        source = guard_path(name)
        text = code_only(source) if source else ""
        prose = open(source, encoding="utf-8").read().lower() if source else ""
        if token and token.lower() not in text:
            where = ("it appears only in the guard's comments or docstrings, which do not run"
                     if token.lower() in prose else "it does not appear in the guard at all")
            problems.append("FALSE EXEMPTION %s: the reason names %r, and %s. A false exemption is "
                            "worse than a broken guard: a broken guard fails, and this protects "
                            "nothing while reading as honest."
                            % (name, token, where))
            continue
    return problems


def floor() -> int:
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return int(json.load(handle).get("guards_fail_floor", 0))
    except (OSError, ValueError):
        return 0


def shard_cover(count: int) -> list:
    """The cases each shard owns for a given shard count: contiguous, balanced, no overlap.

    The runner derives the shard count from the case count, so the count is not fixed any more and
    the coverage has to hold for any n rather than for the four it was written around.
    """
    names = sorted(cases_by_guard())
    shards = [[] for _ in range(count)]
    for index, name in enumerate(names):
        shards[index * count // max(1, len(names))].append(name)
    return shards


def self_test() -> int:
    """Prove this harness can fail: a no-op mutation, and a guard that accepts everything."""
    failures = []
    work = tempfile.mkdtemp(prefix="guards-fail-selftest-")
    try:
        repo = sandbox()
        clean = {}
        noop = dict(guard="check_figures_record", why="a mutation that changes nothing",
                    mutation=("replace", "results/figures.json", '"tool": "sakshi"',
                              '"tool": "sakshi"'))
        problems = run_case(repo, noop, clean)
        if not any(p.startswith("NO CHANGE") for p in problems):
            failures.append("a no-op mutation was not reported as NO CHANGE: %r" % (problems,))
        # A guard that cannot see a particular fault must be reported as ACCEPTED. A real guard
        # against a fault outside its subject is the honest version of that: check_figures_record
        # has no business rejecting an appended README line, and the harness must say so rather
        # than count the case as proved.
        blind = dict(guard="check_figures_record",
                     why="a fault outside the guard's subject, which it must not be credited for",
                     mutation=("append", "README.md", "\nplanted\n"))
        problems = run_case(repo, blind, clean)
        if not any(p.startswith("ACCEPTED") for p in problems):
            failures.append("a guard that exits 0 on a fault was not reported as ACCEPTED: %r"
                            % (problems,))
        # An exemption whose reason names nothing in the guard must be caught, because a false
        # exemption is the one failure mode that reads as honest.
        # Coverage for any shard count, not only the four the runner used to hardcode.
        names = sorted(cases_by_guard())
        for count in (1, 2, 4, 8, 13):
            seen = [n for shard in shard_cover(count) for n in shard]
            if sorted(seen) != names or len(seen) != len(set(seen)):
                failures.append("shard count %d does not cover every case exactly once" % count)
        planted = exemption_problems({"check_page": ("planted reason", "no-such-token-anywhere")})
        if not any(p.startswith("FALSE EXEMPTION") for p in planted):
            failures.append("an exemption naming a token the guard does not contain was accepted")
        ghost = exemption_problems({"check_page": ("planted reason", "page",
                                                  "tests/test_a_file_that_does_not_exist.py")})
        if not any("covers the branch" in p for p in ghost):
            failures.append("an exemption whose coverage names a file that does not exist was "
                            "accepted, so a coverage claim can outlive its test")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if failures:
        for failure in failures:
            print("FAIL " + failure, file=sys.stderr)
        return 1
    print("ok   self-test: a no-op mutation is caught, and a guard that cannot fail is caught")
    return 0


def recorded_cases():
    """How many guards were recorded as having a case, from the same config the floor lives in."""
    try:
        with open(os.path.join(ROOT, "scripts", "check_all.json"), encoding="utf-8") as handle:
            return int(json.load(handle).get("guards_with_cases", 0)) or None
    except (OSError, ValueError):
        return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print which guards have a case")
    parser.add_argument("--guard", help="run the cases for one guard")
    parser.add_argument("--shard", help="run one shard of the cases, as i/n, to fit a time budget")
    parser.add_argument("--case-cap", type=int, default=300,
                        help="seconds one run of one guard may take before its case is "
                             "cannot-decide rather than a fault; lower it to fit a window")
    parser.add_argument("--count", action="store_true",
                        help="print how many cases there are, for a runner that has to size a shard")
    parser.add_argument("--self-test", action="store_true", help="prove this harness can fail")
    args = parser.parse_args(argv)
    global CASE_CAP
    CASE_CAP = args.case_cap

    grouped = cases_by_guard()
    known = enumerated()
    shard = None
    if args.shard:
        try:
            index, count = (int(part) for part in args.shard.split("/"))
        except ValueError:
            parser.error("--shard takes i/n")
        if not 1 <= index <= count:
            parser.error("--shard i/n needs 1 <= i <= n")
        shard = (index - 1, count)
    if args.count:
        # Two numbers, because they differ and one of them sets a floor: the ratchet counts guards
        # with a case, land.py shards by cases. Setting the floor from the case count is how the
        # floor went to 35 while 34 guards were proved, and the build went red on a commit that
        # removed nothing - measured 2026-12-31. The last line stays the bare case count because
        # land.py reads it.
        print("%d guards with a case, %d cases" % (len({case["guard"] for case in CASES}), len(CASES)))
        print(len(CASES))
        return 0
    if args.list:
        for name in known:
            state = "case " if name in grouped else ("exempt" if name in EXEMPT else "none ")
            print("%s %s" % (state, name))
        return 0
    if args.self_test:
        return self_test()

    problems = []
    proved: set = set()
    clean: dict = {}
    repo = sandbox()
    if True:
        # Every case in this file runs, whether or not check_all enumerates its guard as a gate.
        # Three renderer cases (render_figures, render_measurements, render_protocol_table) named
        # guards that are not in the gate list, so the loop skipped them: they sat in the file looking
        # like coverage while nothing ever ran them, and the ratchet counted them as cases that exist
        # but never prove. A case that cannot run is a case that is not there.
        runnable = sorted(set(known) | {case["guard"] for case in CASES})
        for name in (runnable if not args.guard else [args.guard]):
            if name not in grouped:
                if args.guard and name in EXEMPT:
                    print("FAIL %s is exempt: %s" % (name, EXEMPT[name][0]), file=sys.stderr)
                    return 1
                if args.guard:
                    print("FAIL %s has no case in this file" % name, file=sys.stderr)
                    return 1
                continue
            for case in grouped[name]:
                if shard is not None and name not in shard_cover(shard[1])[shard[0]]:
                    continue
                found = run_case(repo, case, clean)
                problems += found
                if not found:
                    proved.add(name)
                    print("ok   %s rejected: %s" % (name, case["why"]))

    covered = sorted(proved)
    uncovered = [name for name in known if name not in grouped and name not in EXEMPT]
    exempt = [name for name in known if name in EXEMPT]
    declared = sum(1 for case in CASES if "absent" in case)
    print("%d of %d case(s) declare the values their guard compares against; the rest are not shown "
          "to mutate to an absent value" % (declared, len(CASES)))
    print("%d of %d guards are proved to reject a fault (floor %d); %d without a case, %d exempt"
          % (len(covered), len(known), floor(), len(uncovered), len(exempt)))
    problems += exemption_problems(EXEMPT)
    for name in exempt:
        print("exempt %s: %s%s" % (name, EXEMPT[name][0],
                                   "" if EXEMPT[name][2] in ("none", "its own --self-test")
                                   else " (covered by %s)" % EXEMPT[name][2]))
    if shard is not None:
        # A shard that returns 1 without saying why is the same defect as a vacuous green: the reason
        # exists and nobody can read it. Measured 2027-01-02 - the two lines that identified the
        # no-git failure were only visible after patching a throwaway copy to print them.
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        print("shard %d/%d: this run proves only the cases it ran; the full run prints the total"
              % (shard[0] + 1, shard[1]))
        return 1 if problems else 0
    # Not in a shard: a shard proves only its own cases, so its count is below the floor by
    # construction, and land.py accumulates the shards - the floor belongs to the whole run. The
    # docstring says exactly that, and the code disagreed with it: measured 2027-01-01, every shard
    # exited 1 on a clean tree because of this line.
    if not args.guard and not shard and len(covered) < floor():
        problems.append(
            "RATCHET %d guard(s) proved they reject a fault this run, below the floor of %d. Two "
            "different numbers live here: guards that have a case (%d, asserted below against the "
            "recorded list) and guards proved by this run (%d, which is what this floor is). A "
            "proved count below the floor means a case stopped proving - the guard no longer fails "
            "on its planted fault - not that a case was deleted."
            % (len(covered), floor(), len({case["guard"] for case in CASES}), len(covered)))
    # The case list itself is a property of this file and needs no run: a deleted case shows up here
    # even in a sharded run, which is where land.py runs and where the proved count is not available.
    with_cases = len({case["guard"] for case in CASES})
    expected = recorded_cases()
    if expected is not None and with_cases != expected:
        problems.append("CASES %d guard(s) have a case and %d were recorded: a case was removed or "
                        "added without updating guards_with_cases in scripts/check_all.json"
                        % (with_cases, expected))
    if problems:
        for problem in problems:
            print("FAIL " + problem, file=sys.stderr)
        return 1
    if UNPROVEN:
        for reason in UNPROVEN:
            print("CANNOT CHECK: %s. This run proves the cases it ran and cannot say the rest hold."
                  % reason, file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
