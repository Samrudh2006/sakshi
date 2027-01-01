#!/usr/bin/env python3
"""The build record's note must name the commit its field names, and a record must carry one.

docs/GUARDS.md states the rule and says the check enforces it: "the note has to carry the same sha
the record does", because otherwise "the prose and the data are free to disagree while every hash
still matches". The branch exists in scripts/build_build_json.py and nothing exercised it: every run
of the check met a record whose note was right, which is a guard that has only ever passed.

So these tests hand the check a record it must refuse, one fault at a time, and require the refusal
in the words the branch prints. A refusal that stops working - the comparison inverted, the branch
unreachable, the message lost - fails here rather than passing silently.

    python3 -m pytest tests/test_build_record_note.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GENERATOR = os.path.join(ROOT, "scripts", "build_build_json.py")


def load_generator():
    spec = importlib.util.spec_from_file_location("build_build_json_under_test", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class BuildRecordNote(unittest.TestCase):
    """Three records: the real one passes, and the two ways a note can lie are refused."""

    @classmethod
    def setUpClass(cls):
        cls.module = load_generator()
        with open(os.path.join(ROOT, "docs", "build.json"), encoding="utf-8") as handle:
            cls.real = json.load(handle)

    def run_check(self, document):
        """Point the check at a temporary record and return (exit code, what it printed)."""
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        try:
            json.dump(document, handle)
            handle.close()
            out = io.StringIO()
            with mock.patch.object(self.module, "OUT", handle.name):
                with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
                    code = self.module.check()
            return code, out.getvalue()
        finally:
            os.unlink(handle.name)

    def test_the_committed_record_passes(self):
        """The control. Without it a check that refuses everything would pass the two below."""
        code, output = self.run_check(self.real)
        self.assertEqual(code, 0, output)

    def test_a_note_naming_a_different_commit_is_refused(self):
        document = json.loads(json.dumps(self.real))
        other = "0" * 40
        document["note"] = "Each hash below is the byte-for-byte hash of the file this site serves " \
                           "for commit %s, written by the build script." % other
        code, output = self.run_check(document)
        self.assertEqual(code, 1, "a note naming a different commit must be refused, got %d: %s"
                         % (code, output))
        self.assertIn("the note does not name commit", output)
        self.assertIn(self.real["commit"][:7], output)

    def test_a_record_with_no_note_is_refused(self):
        document = json.loads(json.dumps(self.real))
        document["note"] = "   "
        code, output = self.run_check(document)
        self.assertEqual(code, 1, "a record with no note must be refused, got %d: %s" % (code, output))
        self.assertIn("the record carries no note", output)

    def test_a_commit_field_that_is_not_a_sha_is_refused(self):
        document = json.loads(json.dumps(self.real))
        document["commit"] = "not-a-sha"
        code, output = self.run_check(document)
        self.assertEqual(code, 1, "a commit field that is not a sha must be refused, got %d: %s"
                         % (code, output))
        self.assertIn("is not a full 40-hex sha", output)


if __name__ == "__main__":
    unittest.main()
