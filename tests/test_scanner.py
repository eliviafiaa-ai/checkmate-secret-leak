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
FAKE_OPENAI = "sk-" + "proj-" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9f"
FAKE_ANTHROPIC = "sk-" + "ant-api03-" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0z"
FAKE_HF = "hf" + "_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC"
FAKE_GROQ = "gsk" + "_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hJ5k"
FAKE_NPM = "npm" + "_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6"
FAKE_PYPI = "pypi" + "-" + "AgEIcHlwaS5vcmc" + \
    "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9f"
FAKE_DOCKER = "dckr" + "_pat_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4v"
FAKE_SENDGRID = "SG" + "." + "aB3dF6hJ9kL2mN5pQ8rS1t" + "." + \
    "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2h"
FAKE_MAILGUN = "key" + "-" + "0123456789abcdef" * 2
FAKE_TWILIO = "SK" + "0123456789abcdef" * 2
FAKE_SHOPIFY = "shp" + "at_" + "0123456789abcdef" * 2
FAKE_LINEAR = "lin" + "_api_" + "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9f"
FAKE_AGE = "AGE" + "-SECRET-KEY-1" + "Q" * 58
FAKE_GCP_ID = "0123456789abcdef" * 2 + "01234567"
FAKE_AZURE_KEY = "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hJ5kL8mN1pQ4rS7tU0vW=="
FAKE_DB_PASSWORD = "S3cure" + "-Db-Pass-42"
FAKE_BEARER = "aB3dF6hJ9kL2mN5pQ8rS1tU4vW7xY0z"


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

    def test_provider_rules_catch_without_printing_values(self):
        values = [
            FAKE_OPENAI, FAKE_ANTHROPIC, FAKE_HF, FAKE_GROQ, FAKE_NPM,
            FAKE_PYPI, FAKE_DOCKER, FAKE_SENDGRID, FAKE_MAILGUN,
            FAKE_TWILIO, FAKE_SHOPIFY, FAKE_LINEAR, FAKE_AGE,
        ]
        lines = ['value_%d = "%s"' % (i, v) for i, v in enumerate(values)]
        lines.append('{"private_key_id": "%s"}' % FAKE_GCP_ID)
        lines.append('conn = "DefaultEndpointsProtocol=https;'
                     'AccountName=demo;AccountKey=%s"' % FAKE_AZURE_KEY)
        lines.append('db = "postgres://app:%s@db.internal:5432/app"'
                     % FAKE_DB_PASSWORD)
        lines.append('header = "Authorization: Bearer %s"' % FAKE_BEARER)
        self.write("providers.py", "\n".join(lines) + "\n")
        self.commit_all("oops")
        code, out = run_scanner(self.repo, "--base", "HEAD~1", "--json")
        self.assertEqual(code, 1, out)
        rules = {f["rule"] for f in json.loads(out)["findings"]}
        self.assertEqual(rules, {
            "openai-api-key", "anthropic-api-key", "huggingface-token",
            "groq-api-key", "npm-token", "pypi-token",
            "docker-hub-token", "sendgrid-api-key", "mailgun-api-key",
            "twilio-api-key", "shopify-token", "linear-api-key",
            "age-secret-key", "gcp-service-account-key",
            "azure-connection-string", "database-url", "bearer-token",
        })
        for value in values + [FAKE_GCP_ID, FAKE_AZURE_KEY,
                               FAKE_DB_PASSWORD, FAKE_BEARER]:
            self.assertNotIn(value, out)

    def test_provider_placeholders_pass(self):
        self.write("docs.md", "\n".join([
            'export OPENAI_API_KEY="sk-proj-your-key-here"',
            'export ANTHROPIC_API_KEY="sk-ant-api03-xxxx"',
            "//registry.npmjs.org/:_authToken=npm_xxxxxxxxxxxxxxxxxxxx",
            'header = "Authorization: Bearer <your-token>"',
            'header = "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE"',
            'db = "postgres://user:password@localhost:5432/dbname"',
            'db = "postgres://{user}:{password}@example.com/db"',
            'conn = "AccountKey=your-account-key-here"',
            'password_change_template = "admin/password_change.html"',
            'usable_password_field_name = "password1"',
            'SECRET_KEY_INSECURE_PREFIX = "django-insecure-"',
            "",
        ]))
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)

    def test_sensitive_config_files_fail(self):
        # A bare .npmrc is fine; one carrying a token is not.
        self.write(".npmrc", "registry=https://registry.npmjs.org/\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 0, out)
        self.write(".npmrc", "//registry.npmjs.org/:_authToken=%s\n"
                   % FAKE_NPM)
        self.write("service-account-prod.json", "{}\n")
        self.commit_all()
        code, out = run_scanner(self.repo, "--base", "HEAD~1")
        self.assertEqual(code, 1, out)
        self.assertIn("npm access token", out)
        self.assertIn("service-account-prod.json", out)
        self.assertNotIn(FAKE_NPM, out)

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
        self.write("months.py",
                   'MONTHS = "jan feb mar apr may jun jul aug sep oct '
                   'nov dec"\n')
        self.write("catatan.md",
                   '"pada basis data telah dibuat dan dapat digunakan '
                   'oleh semua pengguna aplikasi"\n')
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
