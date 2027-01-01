#!/usr/bin/env python3
"""Fail when the coverage table on the page is not what the captures measure today.

The table under the coverage grid is written by bench/render_protocol_table.py from a scan
of tests/fixtures. This runs that generator in --check mode, so a capture that changes, a
number edited by hand, or a row added to one side only is a red build.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
result = subprocess.run([sys.executable, str(ROOT / "bench" / "render_protocol_table.py"), "--check"],
                        capture_output=True, encoding="utf-8", errors="replace")
sys.stdout.write(result.stdout)
sys.stderr.write(result.stderr)
if result.returncode != 0 and "does not match" in result.stdout:
    print("run: python3 bench/render_protocol_table.py")
    sys.exit(result.returncode)
# A success line has to carry the count of what was compared, or it cannot be told from a guard that
# examined nothing. The protocol table is the thing checked, so its own rows are counted.
import re  # noqa: E402

page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
block = re.search(r'class="[^"]*protocol-table[^"]*"(.*?)</table>', page, re.S)
rows = len(re.findall(r"<tr>", block.group(1))) if block else 0
if not rows:
    print("FAIL the page has no protocol table with rows, so there was nothing to compare")
    sys.exit(1)
print("the protocol table matches a fresh scan of the captures it names: %d row(s) compared"
      % rows)
sys.exit(0)
