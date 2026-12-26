#!/usr/bin/env python3
"""Secret Leak Check: fail a pull request that adds a leaked secret.

Scans the lines a pull request adds (or, without a base revision, every
tracked file) for credentials such as cloud access keys, API tokens,
private keys, passwords, and wallet seed phrases. Findings are reported
as ``file:line`` plus the kind of secret. The secret value itself is
never printed, so the check log is safe to share.

Standard library only, no network access, so it runs in any repository:
as a Chainguard Check, in GitHub Actions, or locally before you push.

Usage:
    python3 secret_leak_check.py [--base <git-revision>] [--all]
                                 [--json] [--allowlist <path>] [paths...]

Exit codes: 0 = clean, 1 = secret found, 2 = usage or git error.

Allowlisting a false positive:
    * Inline: put ``checkmate:allow`` in a comment on the same line
      (optionally ``checkmate:allow=<rule-id>``).
    * File: add a line to ``.checkmate-allow`` in the repository root:
      a path glob (``tests/**``), ``path:line``, or ``<rule-id> <glob>``.
"""

import argparse
import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------
# Detection rules. Each rule is (rule id, human label, compiled pattern).
# Patterns are written so this file does not match its own rules.
# ---------------------------------------------------------------------------

_PEM = "-" * 5 + "BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY" + "-" * 5

RULES = [
    ("aws-access-key-id", "AWS access key ID",
     re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("github-token", "GitHub token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("gitlab-token", "GitLab personal access token",
     re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("slack-token", "Slack token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("discord-token", "Discord bot token",
     re.compile(r"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\."
                r"[A-Za-z0-9_-]{27,}\b"
                r"|\bmfa\.[A-Za-z0-9_-]{84,}\b")),
    ("stripe-secret-key", "Stripe secret key",
     re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google-api-key", "Google API key",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("private-key", "Private key (PEM)",
     re.compile(_PEM)),
    ("jwt", "JSON Web Token (JWT)",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{10,}\b")),
    ("url-password", "Password embedded in a URL",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s:@]{3,})@")),
]

# Generic credential assignment, e.g. some_name = "value" where the name
# says it holds a secret. The value is checked for placeholders and
# entropy before it is reported, to keep false positives down.
GENERIC = re.compile(
    r"(?i)\b([A-Za-z0-9_.\-]*(?:api[_-]?key|secret|password|passwd|pwd|"
    r"access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)"
    r"[A-Za-z0-9_.\-]*)\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']")

# Files that should never be committed at all.
SENSITIVE_FILES = [
    (re.compile(r"(^|/)\.env(\..+)?$"), "Environment file (.env)"),
    (re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$"), "SSH private key file"),
    (re.compile(r"\.(pem|key|p12|pfx|keystore)$"), "Key/certificate file"),
]
SENSITIVE_FILE_OK = re.compile(
    r"(\.example|\.sample|\.template|\.dist)$|(^|/)\.env\.example$")

PLACEHOLDER = re.compile(
    r"(?i)(example|sample|placeholder|changeme|change-me|your[-_]|"
    r"insert[-_]|replace[-_]|dummy|fake|test[-_]?key|xxxx+|\*\*\*+|"
    r"<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|process\.env|os\.environ|"
    r"getenv|redacted|not[-_ ]?a[-_ ]?real|todo|none|null|undefined)")

SEED_LABEL = re.compile(
    r"(?i)\b(mnemonic|seed[\s_-]?phrase|recovery[\s_-]?phrase|"
    r"secret[\s_-]?phrase)\b")
SEED_WORDS = re.compile(r"[a-z]{3,8}(?: [a-z]{3,8}){11,23}")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "have", "will",
    "your", "you", "are", "not", "but", "all", "can", "had", "her",
    "was", "one", "our", "out", "has", "been", "were", "they", "them",
    "then", "than", "into", "over", "also", "more", "when", "what",
}
SEED_COUNTS = {12, 15, 18, 21, 24}

SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv",
             "venv", "dist", "build", ".next", "target"}
MAX_FILE_BYTES = 1024 * 1024
MAX_LINE_CHARS = 4096
INLINE_ALLOW = re.compile(r"checkmate:allow(?:=([a-z0-9-]+))?")


def shannon_entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_like_real_value(value):
    """Reject placeholders and low-information values."""
    if PLACEHOLDER.search(value):
        return False
    if len(set(value)) <= 3:
        return False
    classes = sum(bool(re.search(p, value)) for p in
                  (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if len(value) >= 16 and classes >= 2:
        return True
    return shannon_entropy(value) >= 3.2 and classes >= 2


def find_seed_phrase(line):
    """Return True for a likely 12-24 word wallet seed phrase.

    Requires either an explicit label (mnemonic / seed phrase / ...) on
    the line, or a quoted run of exactly 12/15/18/21/24 distinct short
    lowercase words with almost no common English stopwords. Plain
    prose therefore does not trigger it.
    """
    labelled = bool(SEED_LABEL.search(line))
    for match in SEED_WORDS.finditer(line):
        words = match.group(0).split(" ")
        if len(words) not in SEED_COUNTS:
            continue
        if len(set(words)) < len(words) - 1:
            continue
        stop = sum(1 for w in words if w in STOPWORDS)
        if labelled and stop <= len(words) // 3:
            return True
        quoted = line[max(0, match.start() - 1):match.start()] in "\"'`"
        if quoted and stop == 0:
            return True
    return False


class Allowlist:
    def __init__(self, path):
        self.entries = []  # (rule id or None, glob, line or None)
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    entry = raw.strip()
                    if not entry or entry.startswith("#"):
                        continue
                    self._add(entry)

    def _add(self, entry):
        parts = entry.split(None, 1)
        rule = None
        target = entry
        if len(parts) == 2 and re.fullmatch(r"[a-z0-9-]+", parts[0]):
            rule, target = parts
        line = None
        m = re.match(r"^(.*):(\d+)$", target)
        if m:
            target, line = m.group(1), int(m.group(2))
        self.entries.append((rule, target, line))

    def allows(self, rule, path, line):
        for entry_rule, glob, entry_line in self.entries:
            if entry_rule and entry_rule != rule:
                continue
            if entry_line is not None and entry_line != line:
                continue
            if fnmatch.fnmatch(path, glob) or \
                    fnmatch.fnmatch(path, glob.rstrip("/") + "/*"):
                return True
        return False


def scan_line(path, lineno, line, allowlist, findings):
    if len(line) > MAX_LINE_CHARS:
        line = line[:MAX_LINE_CHARS]
    inline = INLINE_ALLOW.search(line)
    inline_rule = inline.group(1) if inline else None

    def report(rule, label, value):
        if inline and (inline_rule is None or inline_rule == rule):
            return
        if allowlist.allows(rule, path, lineno):
            return
        fingerprint = hashlib.sha256(
            value.encode("utf-8", "replace")).hexdigest()[:8]
        findings.append({
            "rule": rule, "label": label, "file": path, "line": lineno,
            "fingerprint": fingerprint,
        })

    matched_spans = []
    for rule, label, pattern in RULES:
        for match in pattern.finditer(line):
            value = match.group(1) if match.groups() else match.group(0)
            if rule == "url-password" and not looks_like_real_value(value):
                continue
            if PLACEHOLDER.search(match.group(0)):
                continue
            matched_spans.append(match.span())
            report(rule, label, value)

    for match in GENERIC.finditer(line):
        value = match.group(2)
        if any(s <= match.start(2) < e for s, e in matched_spans):
            continue  # already reported by a specific rule
        if looks_like_real_value(value):
            report("generic-secret", "Hard-coded secret assignment", value)

    if find_seed_phrase(line):
        report("seed-phrase", "Wallet seed phrase", line.strip())


def scan_sensitive_filename(path, allowlist, findings):
    if SENSITIVE_FILE_OK.search(path):
        return
    for pattern, label in SENSITIVE_FILES:
        if pattern.search(path):
            if allowlist.allows("sensitive-file", path, 1):
                return
            findings.append({
                "rule": "sensitive-file", "label": label + " committed",
                "file": path, "line": 1,
                "fingerprint": hashlib.sha256(
                    path.encode()).hexdigest()[:8],
            })
            return


def git_output(args):
    proc = subprocess.run(["git"] + args, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git command failed")
    return proc.stdout


def scan_diff(base, allowlist, findings):
    """Scan only the lines added between base and HEAD."""
    diff = git_output(["diff", "--unified=0", "--no-color",
                       "--diff-filter=AMR", base + "...HEAD"])
    path = None
    new_lineno = 0
    seen_files = set()
    for raw in diff.splitlines():
        if raw.startswith("+++ b/"):
            path = raw[6:]
            if path not in seen_files:
                seen_files.add(path)
                scan_sensitive_filename(path, allowlist, findings)
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            new_lineno = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            if path and path != "/dev/null":
                scan_line(path, new_lineno, raw[1:], allowlist, findings)
            new_lineno += 1
    return len(seen_files)


def iter_files(paths):
    if paths:
        for path in paths:
            if os.path.isdir(path):
                for root, dirs, names in os.walk(path):
                    dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                    for name in sorted(names):
                        yield os.path.join(root, name)
            elif os.path.isfile(path):
                yield path
        return
    try:
        tracked = git_output(["ls-files"]).splitlines()
    except RuntimeError:
        tracked = []
    if tracked:
        yield from tracked
        return
    for root, dirs, names in os.walk("."):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in sorted(names):
            yield os.path.join(root, name)


def scan_files(paths, allowlist, findings):
    count = 0
    for path in iter_files(paths):
        rel = os.path.relpath(path)
        scan_sensitive_filename(rel, allowlist, findings)
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if b"\x00" in data[:8192]:
            continue  # binary file
        count += 1
        text = data.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            scan_line(rel, lineno, line, allowlist, findings)
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Fail if a pull request adds a leaked secret.")
    parser.add_argument("--base", default=os.environ.get(
        "CHAINGUARD_BASE_REVISION") or os.environ.get("SECRET_LEAK_BASE"),
        help="git revision to diff against (default: "
             "$CHAINGUARD_BASE_REVISION when set)")
    parser.add_argument("--all", action="store_true",
                        help="scan every tracked file instead of the diff")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON")
    parser.add_argument("--allowlist", default=".checkmate-allow",
                        help="allowlist file (default: .checkmate-allow)")
    parser.add_argument("paths", nargs="*",
                        help="files or directories to scan (implies --all)")
    args = parser.parse_args(argv)

    allowlist = Allowlist(args.allowlist)
    findings = []
    try:
        if args.paths or args.all or not args.base:
            scanned = scan_files(args.paths, allowlist, findings)
            scope = "%d file(s)" % scanned
        else:
            scanned = scan_diff(args.base, allowlist, findings)
            scope = "%d changed file(s)" % scanned
    except RuntimeError as exc:
        print("secret-leak-check: %s" % exc, file=sys.stderr)
        return 2

    # De-duplicate identical findings, keep first-seen order.
    seen, unique = set(), []
    for finding in findings:
        key = (finding["rule"], finding["file"], finding["line"],
               finding["fingerprint"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    findings = unique

    if args.json:
        print(json.dumps({"findings": findings, "scanned": scope},
                         indent=2))
    elif findings:
        for finding in findings[:50]:
            # Annotation format understood by Chainguard Checks and
            # GitHub Actions alike. No secret value is ever printed.
            print("::error file=%s,line=%d,title=Secret leak::%s found. "
                  "Remove it, rotate the credential, and load it from "
                  "the environment instead. (fingerprint %s)"
                  % (finding["file"], finding["line"], finding["label"],
                     finding["fingerprint"]))
        for finding in findings:
            print("%s:%d: %s (fingerprint %s)"
                  % (finding["file"], finding["line"], finding["label"],
                     finding["fingerprint"]))
        print("::sandbox-summary::")
        print("**Secret Leak Check failed:** %d possible secret(s) in %s. "
              "Values are never printed. If one is a false positive, "
              "allowlist it (see the README); if it is real, remove it "
              "and rotate the credential, because git history keeps it."
              % (len(findings), scope))
        print("::end-sandbox-summary::")
    else:
        print("Secret Leak Check passed: no secrets found in %s." % scope)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
