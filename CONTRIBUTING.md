# Contributing

Thank you for helping with mcp-tool-manifest-auditor.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep the auditor read-only. Do not add network calls, stored state, or API keys. It should only read the manifest file it is given.
3. Keep receipt wording stable: SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
4. If you change the vendored receipt schema, copy the canonical file from [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) and update `schemas/SOURCE.json`. CI fails if a copy drifts.
5. Keep the Python and Node CLIs byte-for-byte identical. `tests/parity.py` checks this.
6. Run the same checks CI runs:

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
node --check cli/mcp-auditor.mjs
node --check tests/mcp-auditor.test.mjs
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
python3 tests/validate_schemas.py
python3 scripts/check_wording.py
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_schema_drift.py
python3 scripts/prove_repo_checks.py
```

7. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must keep the "Not legal advice" line and follow the Hi Vibes wording rules.

By contributing, you agree that your contribution is licensed under the MIT License.
