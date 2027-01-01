# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file or command, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a read-only command-line auditor. It reads a local manifest file, writes output only when you pass `--out-dir`, makes no network calls, stores nothing else, and needs no API keys.

Do not put secrets in a manifest if the audit output will be shared. A SHA-256 receipt hash shows whether recorded content changed. It does not hide the content.

## Receipts

Receipts are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

The receipt schema is the shared Hi Vibes receipt format v1 from [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts). CI fails if the vendored copy drifts.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans Python, JavaScript, and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for pip, npm, and GitHub Actions. A person reviews those pull requests.

## Supported versions

Security fixes land on the current version, 0.1.0, and on `main`.

Not legal advice. Hi Vibes LLC is not a law firm.
