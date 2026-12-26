#!/usr/bin/env python3
"""Tests for secret_leak_check.py.

Every credential below is assembled at runtime from fragments, so no
secret-shaped literal ever lands in this repository. All values are
fake and were never valid anywhere.

Run: python3 -m unittest discover -s tests -v
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCANNER = ROOT / "secret_leak_check.py"

# Fake credentials, built from fragments on purpose.
FAKE_AWS = "AKIA" + "ZZZZ1111YYYY2222"
FAKE_GITHUB = "ghp" + "_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6"
FAKE_SLACK = "xoxb" + "-" + "123456789012-abcdefghijkl"
FAKE_JWT = ("eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "."
            + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "."
            + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c")
FAKE_PEM = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
FAKE_PASSWORD = "Tr0ub4dor" + "&3-correct-horse"
FAKE_SEED = " ".join(
    "abandon ability able about above absent absorb abstract absurd "
    "abuse access accident".split())


def run_scanner(cwd, *args):
    proc = subprocess.run(
        [sys.executable, str(SCANNER)] + list(args),
        cwd=cwd, capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


def git(cwd, *args):
    subprocess.run(["git"] + list(args), cwd=cwd, check=True,
                   capture_output=True, text=True)


class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "user.email", "test@example.com")
        git(self.repo, "config", "user.name", "Test")
        self.write("app.py", "print('hello')\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "clean base")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, content):
        path = pathlib.Path(self.repo, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit_all(self, message="change"):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", message)

    def test_clean_diff_passes(self):
        self.write("app.py", "print('hello world')\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)
        self.assertIn("passed", out)

    def test_leaked_secrets_fail_without_printing_values(self):
        self.write("config.py", "\n".join([
            'aws_key = "%s"' % FAKE_AWS,
            'github = "%s"' % FAKE_GITHUB,
            'slack = "%s"' % FAKE_SLACK,
            'jwt = "%s"' % FAKE_JWT,
            'db_password = "%s"' % FAKE_PASSWORD,
            'mnemonic = "%s"' % FAKE_SEED,
            "",
        ]))
        self.write("key.pem", FAKE_PEM + "\nZmFrZQ==\n")
        self.commit_all("oops")
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 1, out)
        for label in ("AWS access key ID", "GitHub token", "Slack token",
                      "JSON Web Token", "Hard-coded secret",
                      "Wallet seed phrase", "Private key"):
            self.assertIn(label, out)
        self.assertIn("config.py:1", out)
        for value in (FAKE_AWS, FAKE_GITHUB, FAKE_SLACK, FAKE_JWT,
                      FAKE_PASSWORD, FAKE_SEED):
            self.assertNotIn(value, out)

    def test_placeholders_and_env_lookups_pass(self):
        self.write("settings.py", "\n".join([
            'api_key = "your-api-key-here"',
            'password = "changeme"',
            "token = os.environ['API_TOKEN']",
            'secret = "${{ secrets.MY_SECRET }}"',
            "",
        ]))
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)

    def test_prose_is_not_a_seed_phrase(self):
        self.write("notes.md",
                   "the quick brown fox jumps over the lazy dog near "
                   "the river bank today\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)

    def test_inline_allow_and_allowlist_file(self):
        self.write("fixture.py",
                   'aws_key = "%s"  # checkmate:allow\n' % FAKE_AWS)
        self.write("other.py", 'aws_key = "%s"\n' % FAKE_AWS)
        self.write(".checkmate-allow", "# test fixtures\n"
                   "aws-access-key-id other.py\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)

    def test_env_file_committed_fails_but_example_passes(self):
        self.write(".env.example", "API_KEY=\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)
        self.write(".env", "API_KEY=whatever\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 1, out)
        self.assertIn(".env", out)

    def test_json_output(self):
        self.write("config.py", 'aws_key = "%s"\n' % FAKE_AWS)
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1", "--json")
        self.assertEqual(code, 1, out)
        payload = json.loads(out)
        self.assertEqual(payload["findings"][0]["rule"],
                         "aws-access-key-id")
        self.assertNotIn(FAKE_AWS, out)

    def test_scan_all_tracked_files(self):
        self.write("config.py", 'aws_key = "%s"\n' % FAKE_AWS)
        self.commit_all()
        code, out = run_scanner(self.repo, "--all")
        self.assertEqual(code, 1, out)

    def test_own_repository_is_clean(self):
        code, out = run_scanner(str(ROOT), "--all")
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
