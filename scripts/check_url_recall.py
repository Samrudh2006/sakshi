#!/usr/bin/env python3
"""Every published URL whose host is in the capture is named by the report, and the counts add up.

bench/url-recall.json is what the page prints for URLs, and the figure it carries is the one
place a URL is measured at all: the domain and IP counts cover 38 published indicators, and the
notes publish 49 full URLs that none of those counts covers. A URL is two observables - a host,
which travels in the clear even when the path does not, and a path, which is inside TLS unless
the request was cleartext or the whole URL sits in a body - so the file records which one the
capture showed and which kind of naming the report did.

Three things this refuses, because each one makes the printed figure describe something else:

  * a URL in bench/ground-truth/mta-2026.json that is missing from the file, or recorded twice:
    the denominator would no longer be the published set;
  * a record whose flags disagree with its `where` value, or a total that is not the sum of its
    own records: the figure would be a number beside the data rather than derived from it;
  * a URL whose host is in the capture and which the report does not name at all: the claim the
    page makes is that every observable host is named somewhere, and this is the direction that
    fails silently - a miss looks exactly like an indicator that was never in the capture.

Exit 0 when the file obeys the rule, 1 when it does not, 3 when there is nothing to check.

    python3 scripts/check_url_recall.py
    python3 scripts/check_url_recall.py --json
    python3 scripts/check_url_recall.py --self-test   # prove the check rejects a planted miss
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECALL = os.path.join(ROOT, "bench", "url-recall.json")
TRUTH = os.path.join(ROOT, "bench", "ground-truth", "mta-2026.json")

WHERE = {"parsed section", "flow endpoint only", "not named"}
COUNTED = ("urls", "host_in_capture", "full_url_in_capture", "surfaced_in_parsed_section",
           "surfaced_as_flow_endpoint_only", "not_named", "not_in_capture")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def check(recall, truth):
    """Return (problems, totals) for one url-recall file against one ground-truth file."""
    problems = []
    published = []
    for exercise in sorted(truth):
        published += truth[exercise].get("urls", [])

    records = []
    for capture in recall.get("captures", []):
        name = capture.get("capture", "?")
        seen = set()
        for record in capture.get("urls", []):
            records.append(record)
            url = record.get("url")
            if url in seen:
                problems.append("%s: %r is recorded twice, so one URL is counted twice" % (name, url))
            seen.add(url)
            where = record.get("where")
            if where not in WHERE:
                problems.append("%s: %r has where=%r, which is not one of %s"
                                % (name, url, where, sorted(WHERE)))
                continue
            parsed = record.get("surfaced_in_parsed_section")
            flow = record.get("surfaced_as_flow_endpoint_only")
            if not isinstance(parsed, bool) or not isinstance(flow, bool):
                problems.append("%s: %r does not carry both flags as true/false" % (name, url))
                continue
            if parsed and where != "parsed section":
                problems.append("%s: %r is marked parsed but where=%r" % (name, url, where))
            if flow and where != "flow endpoint only":
                problems.append("%s: %r is marked flow-only but where=%r" % (name, url, where))
            if parsed and flow:
                problems.append("%s: %r is counted as both parsed and flow-only" % (name, url))
            if not parsed and not flow and where != "not named":
                problems.append("%s: %r is named nowhere but where=%r" % (name, url, where))
            if where == "not named" and (parsed or flow):
                problems.append("%s: %r says not named while a flag says it was" % (name, url))
            # The claim the page makes: an observable host is named. A URL the capture cannot
            # show at all is not a miss, and that is the only exemption.
            if record.get("host_in_capture") and where == "not named":
                problems.append("%s: %r is in the capture and the report never names %r - the "
                                "one direction that reads as a clean result"
                                % (name, url, record.get("host")))

    missing = [u for u in published if u not in {r.get("url") for r in records}]
    extra = [r.get("url") for r in records if r.get("url") not in set(published)]
    for url in missing:
        problems.append("published URL %r is not in url-recall.json, so the denominator is "
                        "smaller than the published set" % (url,))
    for url in extra:
        problems.append("%r is scored but is not a published URL" % (url,))

    totals = {}
    for key in COUNTED:
        totals[key] = sum(c.get("counts", {}).get(key, 0)
                          for c in recall.get("captures", []))
        if recall.get("totals", {}).get(key) != totals[key]:
            problems.append("totals.%s is %r and the records sum to %d"
                            % (key, recall.get("totals", {}).get(key), totals[key]))
    return problems, totals


def main():
    ap = argparse.ArgumentParser(description="Check the published-URL recall file")
    ap.add_argument("--json", action="store_true", help="print the totals as JSON")
    ap.add_argument("--self-test", action="store_true",
                    help="plant a miss in a copy of the file and require this check to reject it")
    args = ap.parse_args()

    if not os.path.exists(RECALL):
        print("url-recall: no bench/url-recall.json. Generate it with\n"
              "  python3 bench/measure.py --urls-out bench/url-recall.json\n"
              "after fetching the captures; the figures in docs/MEASUREMENTS.md come from that "
              "file, not from anything typed here.")
        return 3
    recall, truth = load(RECALL), load(TRUTH)

    if args.self_test:
        doctored = json.loads(json.dumps(recall))
        target = None
        for capture in doctored.get("captures", []):
            for record in capture.get("urls", []):
                if record.get("host_in_capture") and record.get("where") == "parsed section":
                    target = record
                    break
            if target:
                break
        if target is None:
            print("url-recall self-test: no parsed, in-capture record to break, so the self-test "
                  "cannot run")
            return 3
        target["where"] = "not named"
        target["surfaced_in_parsed_section"] = False
        planted, _totals = check(doctored, truth)
        if not any("never names" in p for p in planted):
            print("url-recall self-test: FAIL - a URL recorded as in the capture and named nowhere "
                  "was accepted, so this check cannot see the fault it exists for")
            return 1
        clean, _totals = check(recall, truth)
        if clean:
            print("url-recall self-test: FAIL - the unmutated file is rejected, so a rejection is "
                  "not evidence the fault was seen:")
            for problem in clean:
                print("  " + problem)
            return 1
        print("url-recall self-test: OK - a planted miss is rejected and the real file passes")
        return 0

    problems, totals = check(recall, truth)
    if args.json:
        print(json.dumps({"totals": totals, "problems": problems}, indent=2))
    if problems:
        print("url-recall: %d problem(s)" % len(problems))
        for problem in problems:
            print("  " + problem)
        return 1
    print("url-recall: OK - %d published URLs, %d hosts in the capture, %d named by a parsed "
          "section, %d listed only as a flow endpoint, %d named nowhere"
          % (totals["urls"], totals["host_in_capture"], totals["surfaced_in_parsed_section"],
             totals["surfaced_as_flow_endpoint_only"], totals["not_named"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
