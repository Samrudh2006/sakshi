"""The land lock refuses with what it found, not with a claim it did not check.

Measured 2026-12-31: a lock holding an empty string and a lock holding "not-a-pid" were both refused
with "another land is running", which sends a person looking for a process that does not exist. The
reclaim itself was already right - a dead pid is taken over - so what is tested here is that the
refusal names the state: the holder when there is one, and what the file holds when there is not.
"""
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import land  # noqa: E402


class TheLockSaysWhatItFound(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "sakshi-land.lock")
        self.saved = land.LOCK
        land.LOCK = self.path

    def tearDown(self):
        # Remove the lock even when an assertion failed, so a red test does not leave a lock in the
        # system temp directory that the next run trips over.
        try:
            os.remove(self.path)
        except OSError:
            pass
        land.LOCK = self.saved
        land.LOCK_NOTE = ""
        self.tmp.cleanup()

    def take(self, contents, age=0):
        land.LOCK_NOTE = ""
        with open(self.path, "w") as handle:
            handle.write(contents)
        if age:
            stamp = time.time() - age
            os.utime(self.path, (stamp, stamp))
        return land.take_lock()

    def test_a_path_on_another_mount_does_not_crash_the_message(self):
        # Windows keeps the checkout on D: and the system temp on C:, and relpath across two mounts
        # raises ValueError. On Linux the same call returns a relative path with ".." in it; both
        # answers are fine, and raising is not.
        outside = os.path.join(os.sep, "somewhere", "else", "x")
        self.assertTrue(land.display_path(outside))

    def test_a_live_pid_is_named(self):
        self.assertFalse(self.take(str(os.getpid())))
        self.assertIn("process %d holds it" % os.getpid(), land.LOCK_NOTE)

    def test_an_unreadable_lock_says_what_it_holds(self):
        self.assertFalse(self.take("not-a-pid"))
        self.assertIn("not-a-pid", land.LOCK_NOTE)
        self.assertIn("not a process id", land.LOCK_NOTE)

    def test_an_empty_lock_says_it_is_empty(self):
        self.assertFalse(self.take(""))
        self.assertIn("not a process id", land.LOCK_NOTE)

    def test_a_dead_pid_is_reclaimed(self):
        # A pid this test knows is dead, rather than one it assumes is: a process it spawned and
        # reaped. 999999 asserted a platform's errno by proxy, and on Windows the probe answered
        # "alive" for it, so the lock was never reclaimed and the test failed there and nowhere else.
        import subprocess
        child = subprocess.Popen([sys.executable, "-c", "pass"])
        child.wait()
        self.assertFalse(land.pid_alive(child.pid))
        self.assertTrue(self.take(str(child.pid)))
        self.assertEqual(open(self.path).read(), str(os.getpid()))

    def test_a_pid_that_cannot_exist_is_not_alive(self):
        self.assertFalse(land.pid_alive(999999))

    def test_this_process_is_alive(self):
        self.assertTrue(land.pid_alive(os.getpid()))

    def test_an_old_lock_is_reclaimed_whatever_it_holds(self):
        self.assertTrue(self.take("not-a-pid", age=7200))


if __name__ == "__main__":
    unittest.main()
