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
