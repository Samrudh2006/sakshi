#!/usr/bin/env python3
"""The site must carry a build record, and it must describe the files it serves.

This is the gate's route to scripts/build_build_json.py --check: check_all enumerates scripts/check_*.py,
so naming the check here is what puts it in front of every landing. The record answers "which build is
this" for a reader who has one unauthenticated request, and a stale record is a page that names the
wrong build while looking certain.

    python3 scripts/check_build_json.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENERATOR = os.path.join(ROOT, "scripts", "build_build_json.py")


def main() -> int:
    if not os.path.exists(GENERATOR):
        print("CANNOT CHECK: scripts/build_build_json.py is missing, so the build record was not "
              "compared with the site")
        return 3
    result = subprocess.run([sys.executable, GENERATOR, "--check"], capture_output=True,
                            encoding="utf-8", errors="replace")
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
