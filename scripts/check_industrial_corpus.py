#!/usr/bin/env python3
"""Re-measure the industrial (OT) corpus and compare it with the committed numbers.

bench/results-industrial.json is what this project claims about the Modbus and
S7comm captures. Both files ship with the repository, so the claim is
reproducible by anyone with no download, no account and no key:

    python bench/measure.py --captures captures --label industrial \
        --out bench/results-industrial.json

This guard runs exactly that into a temporary directory and fails when a number
moved. Without it the file is a claim with no test behind it, which is the thing
this repository is least willing to publish.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
COMMITTED = os.path.join(ROOT, "bench", "results-industrial.json")
FIXTURES = ["tests/fixtures/modbus-write.pcap", "tests/fixtures/s7comm-download-db1.pcap",
            "tests/fixtures/iec104-interrogation.pcap",
            "tests/fixtures/dnp3-read.pcap", "tests/fixtures/dnp3-select-operate.pcap",
            "tests/fixtures/dnp3-write.pcap",
            "tests/fixtures/bacnet-array-elements.pcap",
            "tests/fixtures/bacnet-ip-mstp-mix.pcap",
            "tests/fixtures/opcua-securitypolicy-none.pcap",
            "tests/fixtures/smb2-session.pcap", "tests/fixtures/smb2-file-copy.pcap",
            "tests/fixtures/smb2-ntlm-auth.pcap",
            "tests/fixtures/smb2-smbghost-probe.pcap",
            "tests/fixtures/rdp-downgrade.pcap", "tests/fixtures/rdp-to-tls.pcap",
            "tests/fixtures/rdp-standard-security.pcap",
            "tests/fixtures/rdp-no-cookie.pcap",
            "tests/fixtures/kerberos-kinit.pcap", "tests/fixtures/kerberos-tgs.pcap",
            "tests/fixtures/kerberos-preauth-error.pcap"]
KEYS = ("capture", "label", "packets", "bytes", "file_bytes", "format", "reconciled_delta",
        "gap_bytes", "gap_percent", "encrypted_percent", "stream_gap_bytes", "flows")
TOTAL_KEYS = ("captures", "packets", "bytes", "reconciled_all")


def fresh_measurement() -> dict:
    """Re-measure the industrial captures and return the result.

    The one thing that states these numbers, so anything that needs to know what they are asks this
    rather than re-deriving them: a second implementation is a second answer waiting to drift.
    """
    with tempfile.TemporaryDirectory() as tmp:
        for rel in FIXTURES:
            src = os.path.join(ROOT, rel)
            if not os.path.exists(src):
                raise RuntimeError("%s is missing" % rel)
            shutil.copyfile(src, os.path.join(tmp, os.path.basename(rel)))
        out = os.path.join(tmp, "results.json")
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "bench", "measure.py"),
             "--captures", tmp, "--label", "industrial", "--out", out],
            cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError("bench/measure.py failed:\n"
                               + (proc.stdout + proc.stderr).strip()[-1200:])
        return json.load(open(out, encoding="utf-8"))


def main() -> int:
    if not os.path.exists(COMMITTED):
        print("check_industrial_corpus: %s is missing, so the industrial numbers are not measured"
              % os.path.relpath(COMMITTED, ROOT), file=sys.stderr)
        return 1
    committed = json.load(open(COMMITTED, encoding="utf-8"))
    try:
        fresh = fresh_measurement()
    except RuntimeError as exc:
        print("check_industrial_corpus: %s" % exc, file=sys.stderr)
        return 1

    problems = []
    old = {c["capture"]: c for c in committed["captures"]}
    new = {c["capture"]: c for c in fresh["captures"]}
    if set(old) != set(new):
        problems.append("captures differ: committed %s, measured %s" % (sorted(old), sorted(new)))
    for name in sorted(set(old) & set(new)):
        for key in KEYS:
            if old[name].get(key) != new[name].get(key):
                problems.append("%s %s: committed %r, measured %r"
                                % (name, key, old[name].get(key), new[name].get(key)))
        fa = [(f["id"], f["severity"]) for f in old[name].get("findings", [])]
        fb = [(f["id"], f["severity"]) for f in new[name].get("findings", [])]
        if fa != fb:
            problems.append("%s findings: committed %s, measured %s" % (name, fa, fb))
    for key in TOTAL_KEYS:
        if committed["totals"].get(key) != fresh["totals"].get(key):
            problems.append("totals %s: committed %r, measured %r"
                            % (key, committed["totals"].get(key), fresh["totals"].get(key)))
    if problems:
        print("check_industrial_corpus: the industrial corpus no longer matches "
              "bench/results-industrial.json", file=sys.stderr)
        for line in problems[:12]:
            print("  " + line, file=sys.stderr)
        print("  re-measure: python bench/measure.py --captures captures --label industrial "
              "--out bench/results-industrial.json", file=sys.stderr)
        return 1

    t = fresh["totals"]
    print("industrial corpus reproduces: %d captures, %d packets, %d bytes, reconciled %s"
          % (t["captures"], t["packets"], t["bytes"], t["reconciled_all"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
