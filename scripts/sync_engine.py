#!/usr/bin/env python3
"""Ship the engine next to the page, so the page and the code cannot drift apart.

docs/console.html used to load its package from raw.githubusercontent at run time.
That makes the page and the code it executes two deploys with a CDN cache between
them: a visitor can run an older engine under a newer headline, and nothing in the
repository notices, because a local run always reads the working tree.

This copies the package into docs/engine/ byte for byte. The page fetches ./engine/,
so it serves exactly what this commit contains. check_engine_sync.py fails when the
copy and the package disagree.

    python3 scripts/sync_engine.py          # copy sakshi/*.py into docs/engine/
    python3 scripts/sync_engine.py --check  # verify only (same as the guard)
"""

from __future__ import annotations

import os
import shutil
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomic_io  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "sakshi")
SHIPPED = os.path.join(ROOT, "docs", "engine")


def modules() -> list:
    return sorted(n for n in os.listdir(PKG) if n.endswith(".py"))


def main(argv: list) -> int:
    check = "--check" in argv
    os.makedirs(SHIPPED, exist_ok=True)
    written, stale, same = [], [], 0
    for name in modules():
        src = os.path.join(PKG, name)
        dst = os.path.join(SHIPPED, name)
        wanted = open(src, "rb").read()
        have = open(dst, "rb").read() if os.path.exists(dst) else None
        if have == wanted:
            same += 1
            continue
        if check:
            stale.append(name)
            continue
        atomic_io.write_bytes(dst, wanted)
        written.append(name)
    extra = sorted(n for n in os.listdir(SHIPPED)
                   if n.endswith(".py") and n not in modules())
    if check:
        if stale:
            print("FAIL docs/engine/ differs from sakshi/: %s (run scripts/sync_engine.py)"
                  % ", ".join(stale))
            return 1
        if extra:
            print("FAIL docs/engine/ ships modules the package does not have: %s"
                  % ", ".join(extra))
            return 1
        print("docs/engine/ matches sakshi/ byte for byte (%d modules)" % same)
        return 0
    print("copied %d module(s)%s; %d already identical"
          % (len(written), (" (" + ", ".join(written) + ")") if written else "", same))
    if extra:
        print("warning: docs/engine/ also holds %s, which the package does not"
              % ", ".join(extra))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
