"""A land that does not fit in one call must resume, and must not resume against another tree.

The gate outgrew a single shell call on 30 December: check_palette.py takes 25 seconds and
check_worktree_matches_index.py 34, and land.py was killed mid-run twice, once after it had
committed but before it pushed. So it saves a cursor and continues on the next invocation.

What these tests hold, and what would make each of them false:

  * a record for this tree and this message is reused;
  * a record for another tree is not, because a pass that describes a tree that is no longer on
    disk is worse than no record at all - that is the failure a cache introduces;
  * a record for another message is not, because the commit that lands must be the commit whose
    gates passed;
  * a corrupt record is ignored rather than crashing the one command that can land anything;
  * the lock keeps two lands apart, and a lock left by a killed run is taken over rather than
    blocking every later attempt.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import land  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class ProgressRecordTests(unittest.TestCase):
    def setUp(self):
        self.dir = mkcase()
        self.progress = os.path.join(self.dir, "progress.json")
        self.lock = os.path.join(self.dir, "land.lock")
        self.real_progress, self.real_lock = land.PROGRESS, land.LOCK
        land.PROGRESS, land.LOCK = self.progress, self.lock

    def tearDown(self):
        land.PROGRESS, land.LOCK = self.real_progress, self.real_lock

    def test_a_record_for_this_tree_and_message_is_reused(self):
        land.save_progress("tree-a", "the message", ["g1", "g2"])
        record = land.load_progress("tree-a", "the message")
        self.assertIsNotNone(record)
        self.assertEqual(record["done"], ["g1", "g2"])

    def test_a_record_for_another_tree_is_not_reused(self):
        land.save_progress("tree-a", "the message", ["g1"])
        self.assertIsNone(land.load_progress("tree-b", "the message"),
                          "a pass recorded against another tree must not be served")

    def test_a_record_for_another_message_is_not_reused(self):
        land.save_progress("tree-a", "the message", ["g1"])
        self.assertIsNone(land.load_progress("tree-a", "another message"),
                          "the commit must be the commit whose gates passed")

    def test_a_corrupt_record_is_ignored(self):
        with open(self.progress, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertIsNone(land.load_progress("tree-a", "the message"))
        with open(self.progress, "w", encoding="utf-8") as fh:
            json.dump({"tree": "tree-a", "message": land.message_key("the message"),
                       "done": "not a list"}, fh)
        self.assertIsNone(land.load_progress("tree-a", "the message"))

    def test_clearing_the_record_leaves_nothing_behind(self):
        land.save_progress("tree-a", "the message", ["g1"])
        land.clear_progress()
        self.assertFalse(os.path.exists(self.progress))

    def test_one_land_at_a_time(self):
        self.assertTrue(land.take_lock())
        self.assertFalse(land.take_lock(), "a second land must not run over the first")
        land.drop_lock()
        self.assertTrue(land.take_lock(), "the lock must be usable again once it is dropped")

    def test_a_fresh_lock_blocks_where_there_is_no_pid_probe(self):
        """Where the liveness question cannot be answered, a fresh lock must still be held.

        Without this the lock never blocks there: every existing lock reads as stale, and two
        lands run at once. The branch is exercised here by pretending to be Windows, so it is
        covered on every runner rather than only on the one that fails.
        """
        with mock.patch.object(land.os, "name", "nt"):
            self.assertTrue(land.take_lock())
            self.assertFalse(land.take_lock(),
                             "a fresh lock must block where the liveness question cannot be answered")
            land.drop_lock()

    def test_age_is_the_only_takeover_where_there_is_no_pid_probe(self):
        """Assuming held must not become assuming held forever.

        On a platform with no pid probe, a fresh lock is held and an aged one is reclaimed by the
        age limit alone - so a land killed mid-run costs at most LOCK_STALE_SECONDS, not every
        later land.
        """
        with mock.patch.object(land.os, "name", "nt"):
            with open(self.lock, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
            self.assertFalse(land.take_lock(), "a fresh lock is held where nothing can probe it")
            old = time.time() - land.LOCK_STALE_SECONDS - 60
            os.utime(self.lock, (old, old))
            self.assertTrue(land.take_lock(),
                            "the age limit must be the takeover path where nothing can probe")
            land.drop_lock()

    @unittest.skipUnless(os.name == "posix", "the pid probe is POSIX-only by design")
    def test_a_lock_left_by_a_killed_run_is_taken_over(self):
        self.assertTrue(land.take_lock())
        land.drop_lock()
        with open(self.lock, "w", encoding="utf-8") as fh:
            fh.write("99999")
        old = time.time() - land.LOCK_STALE_SECONDS - 60
        os.utime(self.lock, (old, old))
        self.assertTrue(land.take_lock(), "a stale lock must not block every later land")

    @unittest.skipUnless(os.name == "posix", "the pid probe is POSIX-only by design")
    def test_a_lock_held_by_a_living_process_blocks(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
        self.assertFalse(land.take_lock(), "a lock held by a process that is running must block")
        land.drop_lock()

    @unittest.skipUnless(os.name == "posix", "the pid probe is POSIX-only by design")
    def test_a_lock_whose_process_is_gone_does_not_block(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            fh.write("99999")
        self.assertTrue(land.take_lock(),
                        "a killed land must not block the next one for half an hour")


class TreeKeyTests(unittest.TestCase):
    """The key describes what the gates would read, and it moves when a file does.

    Run against a throwaway repository: the point is the property, not this repository's size.
    The key is HEAD plus the changed paths plus the content of those paths, not a hash of every
    file - the first version hashed the whole tree and took longer than the gates it protected.
    The property that matters is the third test - a record keyed to a tree that no longer exists
    must not be reusable, and the only way to know that is to change a file and watch the key
    move.
    """

    def setUp(self):
        self.dir = mkcase()
        self.real_root = land.ROOT
        land.ROOT = self.dir
        for args in (["init", "-q"], ["config", "user.email", "a@b.c"],
                     ["config", "user.name", "a"]):
            subprocess.run(["git"] + args, cwd=self.dir, check=True, capture_output=True)
        self.write("one.txt", "hello\n")
        subprocess.run(["git", "add", "-A"], cwd=self.dir, check=True, capture_output=True)

    def tearDown(self):
        land.ROOT = self.real_root
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_the_key_is_a_digest(self):
        key = land.tree_key()
        self.assertEqual(len(key), 64, "the key is a sha256 digest: %r" % key)
        int(key, 16)

    def test_the_same_tree_gives_the_same_key(self):
        self.assertEqual(land.tree_key(), land.tree_key())

    def test_changing_a_file_moves_the_key(self):
        before = land.tree_key()
        self.write("one.txt", "hello\nand one more line\n")
        after = land.tree_key()
        self.assertNotEqual(before, after, "a changed file must move the tree key")

    def test_a_record_for_the_old_tree_does_not_load_after_the_change(self):
        before = land.tree_key()
        land.PROGRESS = os.path.join(self.dir, "progress.json")
        land.save_progress(before, "the message", ["g1"])
        self.write("one.txt", "hello\nand one more line\n")
        self.assertIsNone(land.load_progress(land.tree_key(), "the message"),
                          "the pass was recorded against a tree that is no longer on disk")


if __name__ == "__main__":
    unittest.main()


class PushAfterCommitTests(unittest.TestCase):
    """A commit that landed without --push must still be pushable by a later run.

    The failure this holds: land.py cleared its record at the end of a run that committed
    without --push, so the next `--push` found a clean tree, answered "nothing to land", and
    left the commit on this machine. It happened twice on 30 December (6feb8ef, b8b4850) and
    was pushed by hand both times. A commit whose gates passed is paid for; a clean tree is
    not a reason to keep it here.
    """

    def setUp(self):
        self.dir = mkcase()
        self.origin = os.path.join(self.dir, "origin.git")
        self.work = os.path.join(self.dir, "work")
        subprocess.run(["git", "init", "--bare", "-q", self.origin], check=True)
        subprocess.run(["git", "init", "-q", self.work], check=True)
        self._git("config", "user.name", land.AUTHOR)
        self._git("config", "user.email", land.EMAIL)
        # main() always runs the test-parity gate first; the temp repository has no gates of
        # its own, so a stub that passes is what "the gates pass" means here.
        os.makedirs(os.path.join(self.work, "scripts"), exist_ok=True)
        with open(os.path.join(self.work, "scripts", "check_test_parity.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("import sys\nsys.exit(0)\n")
        with open(os.path.join(self.work, "file.txt"), "w", encoding="utf-8") as fh:
            fh.write("one\n")
        self._git("add", "-A")
        self._git("commit", "-q", "-m", "first")
        self._git("remote", "add", "origin", self.origin)
        self._git("push", "-q", "-u", "origin", "HEAD:main")
        self._git("branch", "-q", "-M", "main")
        self.saved = (land.ROOT, land.PROGRESS, land.LOCK, land.gate_files,
                      land.required_identity)
        land.ROOT = self.work
        land.PROGRESS = os.path.join(self.work, ".git", "sakshi-land-progress.json")
        land.LOCK = os.path.join(self.work, ".git", "sakshi-land.lock")
        land.gate_files = lambda live, post=False: []
        land.required_identity = lambda: (land.AUTHOR, land.EMAIL, ())

    def tearDown(self):
        (land.ROOT, land.PROGRESS, land.LOCK, land.gate_files,
         land.required_identity) = self.saved
        shutil.rmtree(self.dir, ignore_errors=True)

    def _git(self, *args):
        return subprocess.run(["git"] + list(args), cwd=self.work, capture_output=True,
                              encoding="utf-8", errors="replace", check=True).stdout

    def _land(self, *extra):
        argv = ["land.py", "--message", "a change"] + list(extra)
        with mock.patch.object(sys, "argv", argv):
            return land.main()

    def _origin_head(self):
        return subprocess.run(["git", "rev-parse", "main"], cwd=self.origin,
                              capture_output=True, encoding="utf-8", errors="replace").stdout.strip()

    def _change(self):
        with open(os.path.join(self.work, "file.txt"), "a", encoding="utf-8") as fh:
            fh.write("two\n")

    def test_a_later_push_pushes_the_commit_a_previous_run_made(self):
        before = self._origin_head()
        self._change()
        self.assertEqual(self._land(), 0, "the first run should commit")
        local = self._git("rev-parse", "HEAD").strip()
        self.assertNotEqual(self._origin_head(), local, "the first run must not have pushed")
        self.assertEqual(self._land("--push"), 0, "the second run must push")
        self.assertEqual(self._origin_head(), local, "origin must now have the commit")
        self.assertNotEqual(before, self._origin_head())

    def test_a_clean_tree_ahead_of_origin_is_pushed_even_without_a_record(self):
        self._change()
        self.assertEqual(self._land(), 0)
        local = self._git("rev-parse", "HEAD").strip()
        os.unlink(land.PROGRESS)
        self.assertEqual(self._land("--push"), 0,
                         "a lost record must not strand a committed change")
        self.assertEqual(self._origin_head(), local)

    def test_a_clean_tree_with_nothing_to_push_still_says_so(self):
        self._change()
        self.assertEqual(self._land("--push"), 0)
        self.assertEqual(self._land("--push"), 1,
                         "a second push with nothing to push is not a landing")
