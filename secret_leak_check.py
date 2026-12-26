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
# Detection rules. Each rule is (rule id, human label, compiled pattern,
# hint substrings, case-insensitive hint substrings). A rule's regex only
# runs when one of its hints appears in the line, which keeps scanning a
# large repository fast. Patterns are written so this file does not
# match its own rules.
# ---------------------------------------------------------------------------

_PEM = "-" * 5 + "BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY" + "-" * 5

RULES = [
    ("aws-access-key-id", "AWS access key ID",
     re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
     ("AKIA", "ASIA", "ABIA", "ACCA"), ()),
    ("github-token", "GitHub token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
                r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
     ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"), ()),
    ("gitlab-token", "GitLab personal access token",
     re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
     ("glpat-",), ()),
    ("slack-token", "Slack token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     ("xox",), ()),
    ("discord-token", "Discord bot token",
     re.compile(r"\b[MN][A-Za-z0-9_-]{23,}\.[A-Za-z0-9_-]{6}\."
                r"[A-Za-z0-9_-]{27,}\b"
                r"|\bmfa\.[A-Za-z0-9_-]{84,}\b"),
     (".",), ()),
    ("stripe-secret-key", "Stripe secret key",
     re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
     ("k_live_", "k_test_"), ()),
    ("google-api-key", "Google API key",
     re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
     ("AIza",), ()),
    ("openai-api-key", "OpenAI API key",
     re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}\b"
                r"|\bsk-[A-Za-z0-9]{48}\b"),
     ("sk-",), ()),
    ("anthropic-api-key", "Anthropic API key",
     re.compile(r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{20,}\b"),
     ("sk-ant-",), ()),
    ("huggingface-token", "Hugging Face token",
     re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"),
     ("hf_",), ()),
    ("groq-api-key", "Groq API key",
     re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b"),
     ("gsk_",), ()),
    ("npm-token", "npm access token",
     re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
     ("npm_",), ()),
    ("pypi-token", "PyPI API token",
     re.compile(r"\bpypi-[A-Za-z0-9_\-]{50,}\b"),
     ("pypi-",), ()),
    ("docker-hub-token", "Docker Hub access token",
     re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b"),
     ("dckr_pat_",), ()),
    ("sendgrid-api-key", "SendGrid API key",
     re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,24}\.[A-Za-z0-9_\-]{40,50}\b"),
     ("SG.",), ()),
    ("mailgun-api-key", "Mailgun API key",
     re.compile(r"\bkey-[0-9a-f]{32}\b"
                r"|\b[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}\b"),
     ("key-", "-"), ()),
    ("twilio-api-key", "Twilio API key SID",
     re.compile(r"\bSK[0-9a-f]{32}\b"),
     ("SK",), ()),
    ("shopify-token", "Shopify access token",
     re.compile(r"\bshp(?:at|pa|ss|ca)_[0-9a-f]{32}\b"),
     ("shp",), ()),
    ("linear-api-key", "Linear API key",
     re.compile(r"\blin_api_[A-Za-z0-9]{40,}\b"),
     ("lin_api_",), ()),
    ("age-secret-key", "age secret key",
     re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b"),
     ("AGE-SECRET-KEY-",), ()),
    ("gcp-service-account-key", "Google Cloud service account key",
     re.compile(r"\"private_key_id\"\s*:\s*\"([0-9a-f]{40})\""),
     ("private_key_id",), ()),
    ("azure-connection-string", "Azure connection string",
     re.compile(r"(?i)\bAccountKey\s*=\s*([A-Za-z0-9+/=]{40,})"),
     (), ("AccountKey",)),
    ("database-url", "Database connection string with password",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|"
                r"redis|rediss|amqp|mssql|sqlserver|cockroachdb)://"
                r"[^/\s:@]+:([^/\s:@]{3,})@"),
     ("://",), ()),
    ("bearer-token", "Bearer token",
     re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=\-]{24,})"),
     (), ("Bearer",)),
    ("registry-auth-token", "Package registry auth token",
     re.compile(r"_authToken\s*=\s*([^\s\"']{8,})"),
     ("_authToken",), ()),
    ("private-key", "Private key (PEM)",
     re.compile(_PEM),
     ("PRIVATE KEY",), ()),
    ("jwt", "JSON Web Token (JWT)",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
                r"[A-Za-z0-9_-]{10,}\b"),
     ("eyJ",), ()),
    ("url-password", "Password embedded in a URL",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^/\s:@]{3,})@"),
     ("://",), ()),
]

# Rules whose captured value must also look like a real credential
# (placeholder and entropy filtering) before it is reported.
VALUE_FILTERED = {"url-password", "database-url", "bearer-token",
                  "azure-connection-string", "registry-auth-token"}


def _build_hint_regex():
    """One literal-alternation regex used as a gate for the rule set.

    Almost every line contains none of the hint substrings, so it
    costs one fast regex search instead of running every rule. A line
    that passes the gate runs all rules; that is rare. The two rules
    without a distinctive substring (Discord, Mailgun's hex format)
    have cheap patterns and run on every line instead.
    """
    literals = set()
    for _rule, _label, _pattern, hints, ci_hints in RULES:
        literals.update(hints)
        for hint in ci_hints:
            literals.update((hint, hint.lower(), hint.upper()))
    literals.discard(".")
    literals.discard("-")
    return re.compile("|".join(re.escape(lit) for lit in literals))


HINT_RE = _build_hint_regex()
ALWAYS_RULES = [entry for entry in RULES
                if entry[0] in ("discord-token", "mailgun-api-key")]
GENERIC_HINT_RE = re.compile(
    r"secret|SECRET|Secret|password|PASSWORD|Password|token|TOKEN|"
    r"Token|api|API|Api|private|PRIVATE|Private|passwd|pwd")
SEED_HINT_RE = re.compile(
    r"mnemonic|seed|recovery|secret phrase", re.IGNORECASE)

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
    (re.compile(r"(^|/)(service[-_]?account|gcp[-_]?key|"
                r"firebase[-_]?adminsdk)[^/]*\.json$"),
     "Cloud service account key file"),
]
SENSITIVE_FILE_OK = re.compile(
    r"(\.example|\.sample|\.template|\.dist)$|(^|/)\.env\.example$")

PLACEHOLDER = re.compile(
    r"(?i)(example|sample|placeholder|changeme|change-me|your[-_]|"
    r"insert[-_]|replace[-_]|dummy|fake|test[-_]?key|xxxx+|\*\*\*+|"
    r"<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|\{[A-Za-z_][A-Za-z0-9_]*\}|"
    r"process\.env|os\.environ|getenv|redacted|not[-_ ]?a[-_ ]?real|"
    r"todo|none|null|undefined)"
    r"|^(?i:password|passwd|pass|secret|token|admin|root|user|username|"
    r"dbname|database|letmein)\d*$")

# Variable names that mention a secret but hold something else: a
# template path, a form field name, an environment variable name, a
# prefix constant. Assignments to these are not hard-coded secrets.
GENERIC_NAME_OK = re.compile(
    r"(?i)(template|field|_name|_url|_path|_file|_label|_prefix|"
    r"_suffix|_header|_cookie|_env|_var|_setting)")

SEED_LABEL = re.compile(
    r"(?i)\b(mnemonic|seed[\s_-]?phrase|recovery[\s_-]?phrase|"
    r"secret[\s_-]?phrase)\b")
SEED_WORDS = re.compile(r"[a-z]{3,8}(?: [a-z]{3,8}){11,23}")
STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "have", "will",
    "your", "you", "are", "not", "but", "all", "can", "had", "her",
    "was", "one", "our", "out", "has", "been", "were", "they", "them",
    "then", "than", "into", "over", "also", "more", "when", "what",
    # Indonesian prose is common in this project's home region and
    # shares almost no stopwords with English.
    "yang", "dan", "dari", "untuk", "dengan", "pada", "adalah", "ini",
    "itu", "tidak", "akan", "telah", "dapat", "dalam", "atau", "juga",
    "ada", "oleh", "sebagai", "karena", "sudah", "harus", "lebih",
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
        # Mnemonic words average about five letters; a run of month
        # abbreviations or similar three-letter codes is not a phrase.
        if sum(len(w) for w in words) < 4 * len(words):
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
    inline = INLINE_ALLOW.search(line) if "checkmate:allow" in line \
        else None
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

    if HINT_RE.search(line):
        rules_to_run = RULES
    elif len(line) >= 41 and "-" in line:
        rules_to_run = ALWAYS_RULES
    else:
        rules_to_run = ALWAYS_RULES[:1]  # Discord only; too short
        # for a Mailgun hex key.

    matched_spans = []
    for rule, label, pattern, _hints, _ci_hints in rules_to_run:
        for match in pattern.finditer(line):
            if any(s < match.end() and match.start() < e
                   for s, e in matched_spans):
                continue  # already reported by a more specific rule
            value = match.group(1) if match.groups() else match.group(0)
            if rule in VALUE_FILTERED and \
                    not looks_like_real_value(value):
                continue
            if PLACEHOLDER.search(match.group(0)):
                continue
            matched_spans.append(match.span())
            report(rule, label, value)

    if ("=" in line or ":" in line) and GENERIC_HINT_RE.search(line):
        for match in GENERIC.finditer(line):
            if GENERIC_NAME_OK.search(match.group(1)):
                continue
            value = match.group(2)
            if any(s <= match.start(2) < e for s, e in matched_spans):
                continue  # already reported by a specific rule
            if looks_like_real_value(value):
                report("generic-secret", "Hard-coded secret assignment",
                       value)

    # A seed phrase needs at least eleven spaces and either a label
    # or quotes; skip the word-run scan for every other line.
    if line.count(" ") >= 11 and \
            ('"' in line or "'" in line or "`" in line or
             SEED_HINT_RE.search(line)):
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
