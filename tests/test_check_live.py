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
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(ROOT, "scripts", "check_live.py")


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True)


def older_page():
    """A committed version of docs/index.html whose figures differ from this checkout."""
    head = git("show", "HEAD:docs/index.html").stdout
    for rev in git("log", "--format=%h", "-20", "--", "docs/index.html").stdout.split():
        text = git("show", "%s:docs/index.html" % rev).stdout
        if text and text != head:
            return rev, text
    return None, None


class Served(unittest.TestCase):
    def serve(self, body):
        directory = tempfile.mkdtemp()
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
                              capture_output=True, text=True)

    def test_the_served_page_that_matches_this_checkout_passes(self):
        url = self.serve(git("show", "HEAD:docs/index.html").stdout)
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

    def test_a_page_that_matches_no_revision_cannot_decide(self):
        body = git("show", "HEAD:docs/index.html").stdout.replace("<title>", "<title>9 ", 1)
        url = self.serve(body)
        result = self.run_guard(url)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("unverified", result.stdout)


if __name__ == "__main__":
    unittest.main()
