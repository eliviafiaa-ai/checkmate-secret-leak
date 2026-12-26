# Secret Leak Check

A [Chainguard Check](https://www.chainguard.dev/docs/chainguard/checks)
that fails a pull request when a line it adds contains a leaked secret:
a cloud access key, an API token, a private key, a hard-coded password,
or a wallet seed phrase. Findings point at the exact `file:line` and
name the kind of secret. **The secret value is never printed**, so the
check log is safe to share.

Built for the Checkmate hackathon (WeMakeDevs x Chainguard). The same
scanner also runs in GitHub Actions and locally, with no dependencies
beyond Python 3's standard library and no network access.

## Use it in one minute (Chainguard Checks)

1. Copy [`.chainguard/ci.yaml`](.chainguard/ci.yaml) into your
   repository (or merge the `secret-leak` check into your existing
   `ci.yaml`). The scanner is embedded in that one file, so there is
   nothing else to install.
2. Open a pull request. **Chainguard Checks (presubmit)** runs the
   check in its own sealed microVM.
3. In branch protection, make **Chainguard Checks (presubmit)** a
   required status check on your main branch. Now a leaked secret
   cannot merge.

The check requests no network egress and no credentials. It only reads
the pull request diff: Chainguard Checks sets
`CHAINGUARD_BASE_REVISION`, and the scanner diffs against it, so it
judges what the pull request adds, not your repository's whole history.

## Use it in GitHub Actions

Copy [`.github/workflows/secret-leak.yml`](.github/workflows/secret-leak.yml)
to `.github/workflows/` and `secret_leak_check.py` to your repository
root. The workflow diffs against the pull request's base commit and
reports findings as annotations on the changed lines.

## Run it locally

```sh
python3 secret_leak_check.py --base origin/main   # scan your branch diff
python3 secret_leak_check.py --all                # scan every tracked file
python3 secret_leak_check.py --all --json         # machine-readable output
```

Exit code `0` means clean, `1` means a possible secret was found,
`2` means a usage or git error.

## What it catches

| Rule | Example shape (never a real value) |
| --- | --- |
| AWS access key ID | `AKIA` followed by 16 characters |
| GitHub token | `ghp_…`, `github_pat_…` and friends |
| GitLab token | `glpat-…` |
| Slack token | `xoxb-…` |
| Discord bot token | three dot-separated segments |
| Stripe secret key | `sk_live_…` |
| Google API key | `AIza…` |
| OpenAI API key | `sk-proj-…` |
| Anthropic API key | `sk-ant-api03-…` |
| Hugging Face token | `hf_…` |
| Groq API key | `gsk_…` |
| npm access token | `npm_…`, or `_authToken=` in `.npmrc` |
| PyPI API token | `pypi-…` |
| Docker Hub token | `dckr_pat_…` |
| SendGrid API key | `SG.…` |
| Mailgun API key | `key-…` |
| Twilio API key SID | `SK` followed by 32 hex characters |
| Shopify access token | `shpat_…` |
| Linear API key | `lin_api_…` |
| age secret key | `AGE-SECRET-KEY-1…` |
| GCP service account key | a `private_key_id` in key JSON |
| Azure connection string | `AccountKey=…` |
| Database URL | `postgres://user:password@host` and friends |
| Bearer token | `Authorization: Bearer …` |
| Private key | a PEM `PRIVATE KEY` header |
| JWT | three `eyJ…` segments |
| URL password | `scheme://user:password@host` |
| Hard-coded secret | `api_key = "…"` with a high-entropy value |
| Wallet seed phrase | 12–24 mnemonic words, labelled or quoted |
| Sensitive file | committing `.env`, `id_rsa`, `*.pem`, `*.key`, a service-account JSON, … |

Placeholders (`your-api-key-here`, `changeme`, `${{ secrets.… }}`,
`postgres://user:password@localhost/…`, template URLs such as
`{user}:{password}@host`, environment lookups) and ordinary prose do
not trigger it. Variable names that merely mention a secret
(`password_change_template`, `api_key_env_name`, `SECRET_KEY_PREFIX`)
are not treated as hard-coded secrets. The seed phrase rule requires
an explicit label (`mnemonic`, `seed phrase`, …) or a quoted run of
exactly 12/15/18/21/24 distinct words averaging at least four letters
with no common English or Indonesian stopwords, so documentation text
and month abbreviations stay quiet.

False-positive check, scanning every tracked file (`--all`) of four
popular public repositories: Express 0 findings; Flask 7, Requests
11, and Django 11 — all of them documentation examples, test
fixtures, or test certificates of the kind the allowlist exists for,
and none from the provider rules above. A full scan of Django's
5,729 tracked files takes a few seconds; a pull request diff is
effectively instant, because a single literal-hint gate regex skips
almost every line before any rule runs.

Example output (values are never shown):

```text
::error file=config.py,line=1,title=Secret leak::AWS access key ID found. Remove it, rotate the credential, and load it from the environment instead. (fingerprint 1a2b3c4d)
config.py:1: AWS access key ID (fingerprint 1a2b3c4d)
```

The fingerprint is the first 8 hex characters of the value's SHA-256:
enough to tell two findings apart, useless for recovering the secret.

## False positives: the allowlist

Two ways, both meant to be rare and reviewed in the pull request:

- Inline, on the same line: `checkmate:allow` or
  `checkmate:allow=<rule-id>` in a comment.
- In `.checkmate-allow` at the repository root, one entry per line:

  ```text
  tests/**                          # every rule, matching paths
  src/config.py:42                  # one line
  aws-access-key-id docs/**         # one rule, matching paths
  ```

If a finding is real, allowlisting is the wrong fix: remove the secret
and **rotate the credential**, because git history keeps the old value
even after the line is deleted.

## How it works

`secret_leak_check.py` is the single source of truth.
`tools/build_ci_yaml.py` embeds it into `.chainguard/ci.yaml` so the
Chainguard Check is one self-contained file that works in any
repository; a test fails if the two drift apart. Detection is regex
plus placeholder and entropy filtering for generic assignments, all in
the Python standard library, so the check needs only `git` and
`python-3.13` packages and finishes in seconds.

Known limits, honestly: it scans added lines (or tracked files with
`--all`), not git history; binary files and files over 1 MiB are
skipped; and no pattern list catches every provider. It is a safety
net for the mistakes humans and coding agents actually make in a pull
request, not a replacement for a dedicated secret scanner in depth.

## Development

```sh
python3 -m unittest discover -s tests -v   # run the tests
python3 tools/build_ci_yaml.py             # regenerate .chainguard/ci.yaml
python3 tools/build_ci_yaml.py --check     # verify ci.yaml is in sync
```

Tests assemble fake credentials at runtime from fragments, so no
secret-shaped literal exists in this repository, and one test scans
the repository itself to prove it.

## License

MIT. See [LICENSE](LICENSE).
