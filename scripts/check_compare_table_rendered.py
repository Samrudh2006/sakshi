#!/usr/bin/env python3
"""The comparison tables on the page must be the generator's output, not someone's typing.

bench/render_compare_table.py writes both tables from bench/compare-results.json and
bench/results.json. scripts/check_compare_numbers.py then checks the page against those files cell by
cell - which catches an edit, but only after the edit exists. This is the other half: the page must
equal what the generator produces, so a hand edit is a red build rather than a caught mistake.

    python3 scripts/check_compare_table_rendered.py
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENERATOR = os.path.join(ROOT, "bench", "render_compare_table.py")


def main() -> int:
    if not os.path.exists(GENERATOR):
        print("CANNOT CHECK: bench/render_compare_table.py is missing, so the tables have no "
              "generator to compare the page with")
        return 3
    result = subprocess.run([sys.executable, GENERATOR, "--check"], capture_output=True,
                            encoding="utf-8", errors="replace")
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
