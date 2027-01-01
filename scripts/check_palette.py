#!/usr/bin/env python3
"""The page, the console and the report have to be one palette, and a light one.

His rule for this project is cyan and charcoal, light by default, with the accent
where something happened rather than as decoration. Three surfaces carry the
colours - docs/index.html, docs/console.html and the report CSS in
sakshi/report.py - and a palette that drifts between them is how a project ends
up looking like two projects.

This reads the ground, ink and accent out of all three and fails when they
disagree, when the ground is dark by default, or when the console stops reading
the theme the landing page stores.
"""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SURFACES = {
    "docs/index.html": ("--paper", "--ink", "--accent"),
    "docs/console.html": ("--paper", "--ink", "--accent"),
    "sakshi/report.py": ("--bg", "--text", "--accent"),
}
# The three surfaces name their ground and ink differently; these are the pairs
# that must hold the same value.
SAME = {"ground": ("--paper", "--bg"), "ink": ("--ink", "--text"), "accent": ("--accent",)}


def root_block(text: str) -> str:
    match = re.search(r":root\s*\{(.*?)\}", text, re.S)
    return match.group(1) if match else ""


def tokens(block: str) -> dict:
    found = {}
    for name, value in re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;}\n]+)", block):
        found.setdefault(name, value.strip())
    return found


def luminance(hex_value: str) -> float:
    hex_value = hex_value.strip().lstrip("#")
    if len(hex_value) != 6:
        return 0.5
    r, g, b = (int(hex_value[i:i + 2], 16) / 255.0 for i in (0, 2, 4))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def theme_overrides(html: str) -> list:
    """Colours set on the light surface that need a dark-theme counterpart.

    A literal colour in a rule the dark theme does not override keeps its light value
    on the dark ground. The green that marks a reconciled capture was 7.1:1 on white
    and 2.7:1 on the dark panel for exactly that reason, and no palette check saw it
    because the palette itself was fine - the exception was not.

    This is the static half: it cannot measure contrast, only that a literal colour
    used on the page has a dark-theme rule. The rendered ratio is measured by the
    headless audit, and both are needed.
    """
    problems = []
    dark = set(re.findall(r'html\[data-theme="dark"\][^{]*\.([a-z0-9_-]+)', html))
    for m in re.finditer(r'([^{}]*)\{([^}]*color:\s*#[0-9a-fA-F]{3,6}[^}]*)\}', html):
        selector, body = m.group(1).strip(), m.group(2)
        if selector.startswith("html[data-theme=") or ":root" in selector:
            continue
        for cls in re.findall(r'\.([a-zA-Z][a-zA-Z0-9_-]*)', selector):
            if cls in dark:
                continue
            if re.search(r'(^|;)\s*color:\s*#[0-9a-fA-F]{3,6}', body):
                problems.append(cls)
    return sorted(set(problems))


def main() -> int:
    values = {}
    problems = []
    for path, wanted in SURFACES.items():
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        block = root_block(text)
        if not block:
            problems.append("%s declares no :root palette" % path)
            continue
        found = tokens(block)
        values[path] = found
        for name in wanted:
            if name not in found:
                problems.append("%s has no %s in its :root palette" % (path, name))
        if found.get("--paper") and luminance(found["--paper"]) < 0.5:
            problems.append("%s is dark by default (ground %s); the light palette is the "
                            "default and the dark one is behind the toggle"
                            % (path, found["--paper"]))
    if len(values) == len(SURFACES):
        for what, names in SAME.items():
            seen = {}
            for path, found in values.items():
                for name in names:
                    if name in found:
                        seen.setdefault(found[name], []).append("%s %s" % (path, name))
            if len(seen) > 1:
                problems.append("the %s colour differs between surfaces: %s"
                                % (what, "; ".join("%s in %s" % (colour, ", ".join(where))
                                                   for colour, where in seen.items())))
    console = page_text.read(os.path.join(ROOT, "docs", "console.html"))
    if 'localStorage.getItem("theme")' not in console:
        problems.append("docs/console.html no longer reads the theme the landing page stores")
    page = page_text.read(os.path.join(ROOT, "docs", "index.html"))
    if re.search(r'<html[^>]*data-theme="dark"', page):
        problems.append("docs/index.html ships with the dark theme on: the light palette is "
                        "the default")
    for cls in theme_overrides(open(os.path.join(ROOT, "docs", "index.html"),
                                    encoding="utf-8").read()):
        problems.append("docs/index.html: .%s sets a literal colour with no dark-theme "
                        "override" % cls)
    if problems:
        for line in problems:
            print("FAIL " + line, file=sys.stderr)
        return 1
    accent = values["docs/index.html"].get("--accent")
    print("one palette on all three surfaces: ground %s, ink %s, accent %s"
          % (values["docs/index.html"].get("--paper"), values["docs/index.html"].get("--ink"),
             accent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
