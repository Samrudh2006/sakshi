"""The identity guard's rules, tested without a repository.

The guard reads git, but its decisions are three pure functions, and the ones that went
wrong in the fleet were decision errors rather than git errors: an address treated as
foreign when it was his, and a refusal that described the clone as unconfigured when the
environment had in fact configured it as the agent. Those are tested here, directly.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scripts import check_commit_identity as guard  # noqa: E402

HIM = (guard.NAME, guard.EMAIL)


class HisAddresses(unittest.TestCase):
    def test_his_gmail_passes(self):
        self.assertEqual(guard.identity_problems(*HIM, "author"), [])

    def test_his_github_handle_address_passes(self):
        # The web editor writes this onto commits made in the browser. It is his.
        self.assertEqual(
            guard.identity_problems("Samrudh2006", "Samrudh2006@users.noreply.github.com", "author"), [])

    def test_the_handle_address_is_case_insensitive(self):
        self.assertEqual(
            guard.identity_problems("Samrudh2006", "samrudh2006@USERS.noreply.github.com", "committer"), [])

    def test_someone_elses_noreply_address_fails(self):
        problems = guard.identity_problems("Someone", "someone@users.noreply.github.com", "author")
        self.assertTrue(any("email" in p for p in problems), problems)

    def test_the_handle_address_does_not_excuse_an_agent_name(self):
        problems = guard.identity_problems("Instinct Agent", "Samrudh2006@users.noreply.github.com", "author")
        self.assertTrue(any("names an agent or a bot" in p for p in problems), problems)


class AgentIdentity(unittest.TestCase):
    def test_the_agent_identity_fails_as_author_and_committer(self):
        for role in ("author", "committer"):
            problems = guard.identity_problems("Instinct Agent", "agent@instinct.com", role)
            self.assertTrue(any("names an agent or a bot" in p for p in problems), (role, problems))
            self.assertTrue(any("email" in p for p in problems), (role, problems))

    def test_the_github_merge_committer_is_allowed_as_committer_only(self):
        self.assertEqual(guard.identity_problems("GitHub", "noreply@github.com", "committer"), [])
        self.assertTrue(guard.identity_problems("GitHub", "noreply@github.com", "author"))


class WhereTheIdentityCameFrom(unittest.TestCase):
    def test_a_shared_config_file_is_not_repository_local(self):
        self.assertFalse(guard.is_repository_local("/etc/gitconfig"))
        self.assertFalse(guard.is_repository_local(""))

    def test_this_clones_own_config_is_repository_local(self):
        self.assertTrue(guard.is_repository_local(os.path.join(guard.ROOT, ".git", "config")))


if __name__ == "__main__":
    unittest.main()


class OneFlagCannotSwitchOffAnother(unittest.TestCase):
    """--staged-identity used to take the branch that skips the history, so passing it together with
    --strict-trailers reported "identity ok" on a history full of co-author trailers. Flags that add
    checks accumulate; this runs the real guard against a real repository to prove the combination
    still finds the trailer, and that the same repository is clean under --staged-identity alone.
    """

    def repo(self, tmp):
        import shutil
        import subprocess
        os.makedirs(os.path.join(tmp, "scripts"))
        shutil.copy(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "scripts", "check_commit_identity.py"),
                    os.path.join(tmp, "scripts", "check_commit_identity.py"))
        def git(*args):
            return subprocess.run(["git", "-C", tmp] + list(args), capture_output=True, encoding="utf-8", errors="replace")
        git("init", "-q")
        git("config", "user.name", guard.NAME)
        git("config", "user.email", guard.EMAIL)
        git("commit", "-q", "--allow-empty", "-m", "a clean commit")
        git("commit", "-q", "--allow-empty", "-m",
            "a commit that carries a trailer\n\nCo-Authored-By: Instinct Agent <agent@instinct.com>")
        return git

    def run_guard(self, tmp, *flags):
        import subprocess
        return subprocess.run([sys.executable, os.path.join(tmp, "scripts", "check_commit_identity.py")]
                              + list(flags), capture_output=True, encoding="utf-8", errors="replace")

    def test_the_trailer_is_found_when_both_flags_are_passed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.repo(tmp)
            both = self.run_guard(tmp, "--staged-identity", "--strict-trailers")
            alone = self.run_guard(tmp, "--staged-identity")
            self.assertEqual(alone.returncode, 0, alone.stdout + alone.stderr)
            self.assertEqual(both.returncode, 1, both.stdout + both.stderr)
            self.assertIn("co-author trailer", both.stderr)

    def test_the_strict_flag_still_finds_it_on_its_own(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.repo(tmp)
            result = self.run_guard(tmp, "--strict-trailers")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("co-author trailer", result.stderr)
