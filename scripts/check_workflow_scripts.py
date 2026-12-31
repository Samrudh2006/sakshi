#!/usr/bin/env python3
"""Every workflow `run:` body must be a shell script bash can parse.

The fault this exists for, in this repository on 2026-12-31: the termux step wrapped its whole body in
single quotes for `bash -lc '...'`, and comments added to it carried apostrophes, so the outer quote
closed early. The runner echoed the `run:` block into the log, where it looked present and correct, and
the container received a fragment and died at parse time with "syntax error: unexpected end of file".
Three commits went red on a step that never executed, and the reason was invisible to anyone reading
the log, because the log shows the script and not what ran.

So: take each step's `run:` body exactly as YAML would hand it to the shell, and run `bash -n` on it.
A body that does not parse cannot do anything, and that is cheaper to find here than in a runner.

    python3 scripts/check_workflow_scripts.py
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "ci.yml")


def run_bodies(text: str) -> list:
    """(step name, body) for every `run:` block, dedented the way YAML delivers it."""
    bodies, name, collecting, body = [], "", False, []
    for line in text.splitlines():
        match = re.match(r"\s*-\s+name:\s*(.+)$", line)
        if match:
            if collecting and body:
                bodies.append((name, "\n".join(body)))
            name, collecting, body = match.group(1).strip(), False, []
            continue
        if not collecting and re.match(r"\s*run:\s*[|>]\s*$", line):
            collecting = True
            continue
        if collecting:
            if line.strip() == "":
                body.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= 8:  # a sibling key of `run:`
                bodies.append((name, "\n".join(body)))
                collecting, body = False, []
                continue
            body.append(line)
    if collecting and body:
        bodies.append((name, "\n".join(body)))
    dedented = []
    for step, chunk in bodies:
        lines = chunk.split("\n")
        while lines and not lines[-1].strip():
            lines.pop()
        widths = [len(line) - len(line.lstrip()) for line in lines if line.strip()]
        cut = min(widths) if widths else 0
        dedented.append((step, "\n".join(line[cut:] if line.strip() else "" for line in lines)))
    return dedented


def main() -> int:
    if not os.path.exists(WORKFLOW):
        print("CANNOT CHECK: %s does not exist, so no step's script can be parsed"
              % os.path.relpath(WORKFLOW, ROOT))
        return 3
    bodies = run_bodies(open(WORKFLOW, encoding="utf-8").read())
    if not bodies:
        print("CANNOT CHECK: found no run: block in %s, so nothing was parsed"
              % os.path.relpath(WORKFLOW, ROOT))
        return 3
    failures = 0
    quoted = 0
    for step, body in bodies:
        result = subprocess.run(["bash", "-n"], input=body, capture_output=True, encoding="utf-8", errors="replace")
        if result.returncode != 0:
            failures += 1
            print("FAIL the run: body of step %r does not parse, so the step can only fail at "
                  "startup: %s" % (step, (result.stderr or "").strip().splitlines()[-1:]))
        # A single-quoted container script is only as good as where the quote closes: the outer shell
        # ends it at the first inner apostrophe, so what the container runs is the fragment before
        # that. Parsing the fragment is what catches it - parsing the whole body does not, because the
        # body is still valid shell with a quote in the middle of it.
        for match in re.finditer(r"-l?c\s+'", body):
            quoted += 1
            start = match.end()
            close = body.rfind("'")
            intended = body[start:close] if close > start else body[start:]
            if "'" in intended:
                where = intended.split("'")[0].splitlines()[-1:] or [""]
                failures += 1
                print("FAIL step %r passes a single-quoted script to a container, and the script "
                      "itself holds a single quote (first after %r), so the outer shell ends the "
                      "argument there and the container runs a fragment of what is written here"
                      % (step, where[0].strip()[:60]))
    if failures:
        return 1
    print("%d run: bod%s parse as shell (%d single-quoted container script(s) checked for an early "
          "closing quote): %s"
          % (len(bodies), "y" if len(bodies) == 1 else "ies", quoted,
             ", ".join(s for s, _ in bodies)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
