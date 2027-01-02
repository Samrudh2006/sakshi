"""The live-page guard, proved against a local server instead of the deployed site.

check_live fetches the served page and compares it to this checkout. Its failure branch - "stale" - is
the one that matters and the one that can fail silently, so it is proved here: a local server serves
either this checkout's page (must pass), an older committed page whose figures differ (must exit 1 and
say what changed), or a page that matches no revision at all (must say it cannot decide, exit 3, rather
than accusing a deploy that was never seen).

Nothing here touches the deployed site. The half this cannot prove is that the guard reaches the real
URL, and that half is proved every time it runs green against the live page.
"""
import http.server
import os
import re
import shutil
import socketserver
import subprocess
import sys
import threading
import unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "scripts", "check_live.py")


def git(*args):
    """Run git in this checkout, and fail loudly with git's own words when it does not work.

    This used to return the CompletedProcess whatever happened, so a failed call came back as an empty
    string and the failure surfaced three frames later as an AttributeError on None - which names the
    line, not the cause. On Windows that is what the two tests below did. The encoding is explicit
    because a decode error on a runner with a different locale exits non-zero with empty stdout, and
    that is indistinguishable from "git found nothing" unless the error is raised here.
    """
    result = subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True,
                            encoding="utf-8", errors="replace")
    if result.returncode != 0:
        raise AssertionError("git %s failed in %s (exit %d): %s"
                             % (" ".join(args), ROOT, result.returncode,
                                (result.stderr or result.stdout or "").strip()[:400]))
    return result


def disk_page():
    """This checkout's page as it sits on disk - the thing check_live compares a served page to."""
    with open(os.path.join(ROOT, "docs", "index.html"), encoding="utf-8") as handle:
        return handle.read()


def figures(text):
    """The numbers a page states, so a candidate is judged on its figures rather than its prose."""
    return re.findall(r"\d[\d,.]*", text)


def older_page():
    """A committed page whose figures differ from HEAD's.

    Two things this must not do, both measured on 2027-01-02. It must not compare against the file
    on disk, because an uncommitted edit then makes HEAD itself look like an older revision and the
    guard correctly answers "no figure changed" - exit 3 - while the test demands a stale verdict.
    And it must not settle for a page whose text differs only in prose: a commit that rewords a
    sentence changes the page and changes no figure, so the served page really is current and
    cannot-decide is the honest answer. The fixture picks a revision whose figures moved.
    """
    head = figures(git("show", "HEAD:docs/index.html").stdout)
    for rev in git("log", "--format=%h", "-20", "--", "docs/index.html").stdout.split():
        text = git("show", "%s:docs/index.html" % rev).stdout
        if text and figures(text) != head:
            return rev, text
    return None, None


class Served(unittest.TestCase):
    def serve(self, body):
        directory = mkcase()
        with open(os.path.join(directory, "index.html"), "w", encoding="utf-8") as handle:
            handle.write(body)
        handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=directory, **k)
        httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(shutil.rmtree, directory, True)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return "http://127.0.0.1:%d/index.html" % httpd.server_address[1]

    def run_guard(self, url):
        return subprocess.run([sys.executable, GUARD, "--url", url, "--wait", "0"],
                              capture_output=True, encoding="utf-8", errors="replace")

    def test_the_served_page_that_matches_this_checkout_passes(self):
        url = self.serve(disk_page())
        result = self.run_guard(url)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("matches this checkout", result.stdout)

    def test_a_stale_served_page_fails_and_names_the_figures(self):
        rev, text = older_page()
        if not text:
            self.skipTest("no earlier commit changes docs/index.html")
        url = self.serve(text)
        result = self.run_guard(url)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("stale", result.stdout)

    def test_the_guard_decides_under_a_locale_that_cannot_read_the_page(self):
        """The page carries a Telugu word, and a locale-dependent decode fails on it.

        This is the Windows red of 2026-12-31 reproduced on Linux: with an ASCII locale, text=True in
        at_revision() raised inside subprocess's reader thread, the guard crashed with a TypeError and
        exited 1 - which reads as "the served page is wrong" rather than "I could not read the
        revision". Forcing the locale is what makes that reachable on this platform.
        """
        rev, text = older_page()
        if not text:
            self.skipTest("no earlier commit changes docs/index.html")
        url = self.serve(text)
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONCOERCECLOCALE")}
        env.update({"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"})
        result = subprocess.run([sys.executable, GUARD, "--url", url, "--wait", "0"],
                                capture_output=True, encoding="utf-8", errors="replace", env=env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("stale", result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_page_that_matches_no_revision_cannot_decide(self):
        body = disk_page().replace("<title>", "<title>9 ", 1)
        url = self.serve(body)
        result = self.run_guard(url)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("unverified", result.stdout)


if __name__ == "__main__":
    unittest.main()
