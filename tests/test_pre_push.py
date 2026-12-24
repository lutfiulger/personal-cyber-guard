"""Real pushes between temporary local repositories. All values are synthetic."""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parent.parent / "skills" / "personal-cyber-guard" / "scripts" / "pre_push.py"
KEY = "ghp_" + "a1B2c" * 8


class PrePushTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True) if sys.version_info >= (3, 10) \
            else tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo, target = Path(temp.name) / "repo", Path(temp.name) / "target.git"
        profile = Path(temp.name) / "profile.json"
        profile.write_text('{"entries": []}', encoding="utf-8")
        (Path(temp.name) / "gitconfig").write_text(
            "[user]\nname = Test\nemail = test@example.com\n[init]\ndefaultBranch = main\n", encoding="utf-8")
        self.env = {**os.environ, "CYBER_GUARD_PROFILE": str(profile), "GIT_CONFIG_GLOBAL": str(Path(temp.name) / "gitconfig"),
                    "GIT_CONFIG_NOSYSTEM": "1"}
        self.repo.mkdir()
        self.git("init", "-q", "--bare", str(target))
        self.git("init", "-q")
        self.git("remote", "add", "origin", str(target))
        self.assertEqual(self.install().returncode, 0)

    def install(self):
        return subprocess.run([sys.executable, str(SCRIPT), "--install"], cwd=self.repo, env=self.env, capture_output=True)

    def git(self, *args, **env):
        return subprocess.run(["git", *args], cwd=self.repo, env={**self.env, **env}, capture_output=True, encoding="utf-8")

    def commit(self, name, data, message="change"):
        (self.repo / name).write_bytes(data if isinstance(data, bytes) else data.encode())
        self.git("add", name)
        self.assertEqual(self.git("commit", "-q", "-m", message).returncode, 0)

    def push(self, **env):
        return self.git("push", "origin", "main", **env)

    def test_secret_in_history_stops_the_push_until_approved(self):
        self.commit("a.txt", "hello")
        self.assertEqual(self.push().returncode, 0)
        self.commit("a.txt", "x " + KEY)
        self.commit("a.txt", "removed again")
        result = self.push()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("API_KEY", result.stderr)
        self.assertNotIn(KEY, result.stderr)
        code = re.search(r"CYBER_GUARD_APPROVE=(\w+)", result.stderr).group(1)
        self.assertNotEqual(self.push(CYBER_GUARD_APPROVE="wrong").returncode, 0)
        self.assertEqual(self.push(CYBER_GUARD_APPROVE=code).returncode, 0)

    def test_messages_and_pictures_are_checked(self):
        self.commit("a.txt", "hello", "thanks to someone@" + "mail.co")
        self.assertIn("EMAIL", self.push().stderr)
        self.commit("b.png", b"\x89PNG\0\0")
        self.assertIn("NOT CHECKED", self.push().stderr)

    def test_install_keeps_an_existing_hook(self):
        path = self.repo / ".git" / "hooks" / "pre-push"
        path.write_text("mine", encoding="utf-8")
        self.assertEqual(self.install().returncode, 1)
        self.assertEqual(path.read_text(encoding="utf-8"), "mine")


if __name__ == "__main__":
    unittest.main()
