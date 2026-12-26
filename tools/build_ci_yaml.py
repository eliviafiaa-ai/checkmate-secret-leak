#!/usr/bin/env python3
"""Regenerate .chainguard/ci.yaml from secret_leak_check.py.

The scanner is embedded in the Check definition so the whole Check is a
single file: copying ``.chainguard/ci.yaml`` into any repository is
enough to use it, with nothing else to install or keep in sync.

Usage: python3 tools/build_ci_yaml.py [--check]
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCANNER = ROOT / "secret_leak_check.py"
TARGET = ROOT / ".chainguard" / "ci.yaml"
MARKER = "SECRET_LEAK_CHECK_PY"

HEADER = """\
# Secret Leak Check for Chainguard Checks.
#
# Fails the pull request when a line it adds contains a leaked secret
# (cloud key, API token, private key, password, wallet seed phrase).
# Findings point at file:line and name the kind of secret; the value
# itself is never printed. No network access is requested.
#
# To reuse: copy this file to .chainguard/ci.yaml in your repository
# (or merge the secret-leak check into your existing ci.yaml), then
# make "Chainguard Checks (presubmit)" a required status check.
# Generated from secret_leak_check.py by tools/build_ci_yaml.py;
# edit the scanner, not this file.
version: 1
environment:
  packages: [git, python-3.13]
checks:
  secret-leak:
    description: >-
      Fails when the pull request adds a leaked secret such as a cloud
      access key, API token, private key, hard-coded password, or
      wallet seed phrase. Reports file:line without printing values.
    timeout: 5m
    script: |
      python3 - <<'SECRET_LEAK_CHECK_PY'
"""

FOOTER = "      SECRET_LEAK_CHECK_PY\n"


def render():
    source = SCANNER.read_text(encoding="utf-8")
    if MARKER in source:
        raise SystemExit("scanner contains the heredoc marker; rename it")
    body = "".join(
        ("      " + line + "\n") if line.strip() else "\n"
        for line in source.splitlines())
    return HEADER + body + FOOTER


def main():
    rendered = render()
    if "--check" in sys.argv:
        current = TARGET.read_text(encoding="utf-8") \
            if TARGET.exists() else ""
        if current != rendered:
            print("ci.yaml is out of sync; run tools/build_ci_yaml.py")
            return 1
        print("ci.yaml is in sync with secret_leak_check.py")
        return 0
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(rendered, encoding="utf-8")
    print("wrote %s (%d bytes)" % (TARGET, len(rendered)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
