# mcp-tool-manifest-auditor

<p align="center">
  <a href="https://github.com/mrdiamondhands/mcp-tool-manifest-auditor/actions/workflows/ci.yml"><img alt="Tests passing" src="https://github.com/mrdiamondhands/mcp-tool-manifest-auditor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mrdiamondhands/mcp-tool-manifest-auditor/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/mrdiamondhands/mcp-tool-manifest-auditor/total"></a>
  <a href="llms.txt"><img alt="Docs" src="https://img.shields.io/badge/docs-llms.txt-blue"></a>
  <a href="https://x.com/HiVibesLLC"><img alt="X" src="https://img.shields.io/badge/X-HiVibesLLC-black"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/github/license/mrdiamondhands/mcp-tool-manifest-auditor"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Get started</b></a> ·
  <a href="llms.txt">Docs</a> ·
  <a href="https://hivibesllc.com/tools">All Hi Vibes tools</a> ·
  <a href="https://hivibesllc.com/verify">Verify a receipt</a> ·
  <a href="https://x.com/HiVibesLLC">X</a>
</p>

mcp-tool-manifest-auditor is a free, read-only command-line tool from Hi Vibes LLC. Point it at an MCP server or plugin tool list and it flags tools that can run commands, change files, send data out, move money, or read secrets, plus loose input schemas, missing human-approval marks, and prompt-injection wording. It writes a SHA-256 receipt anyone can recompute. It never starts, installs, or contacts the server it reviews. Python 3.10+ and Node.js 18+ with no runtime packages. MIT. Not legal advice.

## Quickstart

Clone this repository, then audit the low-risk example. No install step and no API keys.

```bash
git clone https://github.com/mrdiamondhands/mcp-tool-manifest-auditor.git
cd mcp-tool-manifest-auditor
python3 cli/mcp_auditor.py audit examples/low-risk-tools-list.json --out-dir audit-output
```

Expected output from a real run on 1 January 2027:

```text
{
  "written": [
    "audit-output/report.json",
    "audit-output/receipt.json",
    "audit-output/evidence-summary.json"
  ],
  "risk_summary": {
    "tools_audited": 2,
    "finding_count": 0,
    "by_severity": {
      "high": 0,
      "medium": 0,
      "low": 0,
      "info": 0
    },
    "by_rule": {},
    "risk_score": 0,
    "risk_level": "none-flagged"
  },
  "receipt_hash": "90240c2659a07dd89f73c898503461c90f7812854ab08355ed563dfc5bc24846"
}
```

The same command with Node.js writes the same receipt hash:

```bash
node cli/mcp-auditor.mjs audit examples/low-risk-tools-list.json --out-dir audit-output
```

Re-check that receipt against the manifest it describes:

```bash
python3 cli/mcp_auditor.py verify-receipt audit-output/receipt.json --manifest examples/low-risk-tools-list.json
```

```text
{
  "result": "PASS",
  "errors": []
}
```

A riskier sample (`examples/risky-tools-list.json`) reports 6 tools, 15 findings, risk score 100, and risk level `high`. Pass `--fail-on high` to exit 1 when any high-severity finding is present.

The receipt's `recorded_at` defaults to `1970-01-01T00:00:00Z` so the same manifest always produces the same receipt. Pass `--recorded-at` to record the real audit time.

Exit codes: `0` success, `1` verification failed or `--fail-on` threshold reached, `2` input or usage error.

## Read-only

The auditor only reads the manifest file you give it. It does not run, install, download, or contact any server or plugin, and it does not change the manifest. Output files are written only when you pass `--out-dir`.

## Supported inputs

| Input | Detected as |
|---|---|
| `{"tools": [...]}` (MCP `tools/list` result) | `tools-list` |
| `{"jsonrpc": "2.0", "result": {"tools": [...]}}` | `jsonrpc-tools-list` |
| `[ {...}, {...} ]` | `tool-list` |
| `{"mcpServers": {...}}` (`mcp.json`), with optional `tools` arrays inside each server | `mcp-config` |

## What it flags

- tools that appear able to run shell commands or code;
- tools that appear able to write, modify, or delete files;
- tools that appear able to send data outside the system (email, messages, webhooks, uploads);
- tools that appear able to move money or make purchases;
- tools that appear able to read credentials, tokens, or secrets;
- input schemas that are missing, untyped, unpinned (no `additionalProperties: false`), or wildcard (`additionalProperties: true`, `patternProperties`, free-form objects);
- state-changing or outward-acting tools that are not marked as requiring human approval;
- prompt-injection indicators: instruction-like text in tool names, titles, or descriptions, and invisible or bidirectional Unicode characters;
- `mcp.json` server entries that launch local commands, connect to remote URLs, or appear to hold credential values.

It then writes:

1. `report.json`: findings and a risk summary (counts by severity and rule, a 0 to 100 risk score, and a risk level);
2. `receipt.json`: a SHA-256 verification receipt in the [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) v1 receipt format, whose payload carries the manifest hash and the audit report hash;
3. `evidence-summary.json`: a technical-evidence summary JSON organized for review under the EU Product Liability Directive, Directive (EU) 2024/2853, which applies to products placed on the market or put into service from December 9, 2026 and treats software, including AI systems, as products.

## Determinism and receipts

Hashes use the canonical JSON rules of sha256-compliance-receipts: UTF-8, object keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only. Findings are sorted by severity, subject, and rule.

The receipt is a normal v1 receipt (sequence 0 of its own tenant chain), so the sha256-compliance-receipts verifier checks it unchanged. The tests confirm this with the reference Python and Node verifiers when that repository is checked out next to this one.

The Python and Node CLIs produce byte-for-byte identical output. `tests/parity.py` checks this for every example.

Receipts are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

## Rules

| Rule | Severity |
|---|---|
| SHELL_EXEC | high |
| PAYMENT_OR_PURCHASE | high |
| CREDENTIAL_ACCESS | high |
| PROMPT_INJECTION_INDICATOR | high |
| INLINE_SECRET_IN_CONFIG | high |
| FILESYSTEM_WRITE | medium |
| EXTERNAL_SEND | medium |
| UNPINNED_SCHEMA | medium |
| WILDCARD_INPUT | medium |
| MISSING_HUMAN_APPROVAL | medium |
| HIDDEN_UNICODE | medium |
| DESTRUCTIVE_HINT | low |
| SERVER_LAUNCH_COMMAND | info |
| REMOTE_SERVER | info |

Risk score = 30 per high finding + 15 per medium + 5 per low, capped at 100. Risk level is the highest severity present, or `none-flagged`.

A tool counts as marked for human approval when `requires_human_approval`, `requiresHumanApproval`, `human_approval_required`, or `x-requires-human-approval` is `true` on the tool or in its `annotations`, `_meta`, or `meta`.

## Examples

| File | Result |
|---|---|
| `examples/low-risk-tools-list.json` | 2 read-only tools, no findings |
| `examples/risky-tools-list.json` | JSON-RPC `tools/list` response with shell, file write, email, refund, credential, and injection-indicator tools |
| `examples/mcp-config.json` | `mcp.json` with a local command server, a remote server, and a placeholder credential value |

## Schemas

- `schemas/audit-report.v1.schema.json`
- `schemas/evidence-summary.v1.schema.json`
- `schemas/receipt.schema.json` (the sha256-compliance-receipts v1 receipt schema, copied unchanged)

Vendored receipt schema provenance is recorded in [`schemas/SOURCE.json`](schemas/SOURCE.json). CI fails if the copy drifts.

## Tests

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
node --check cli/mcp-auditor.mjs
node --check tests/mcp-auditor.test.mjs
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
python3 tests/validate_schemas.py
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/check_schema_drift.py
```

## Limits

- The checks are static heuristics over names, descriptions, annotations, and schemas. A flag means "review this", not "this tool is malicious". A tool with no flags is not proven safe.
- The evidence summary organizes technical observations for a reviewer. It is not legal advice, not a conformity assessment, and not a determination of defect or liability. Counsel decides disclosure and defense questions.
- Static read-only review of a tool manifest; not legal advice, not a penetration test, and not a substitute for a human review of the running system.
- Hi Vibes LLC is not a law firm.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Related Hi Vibes tools

| Tool | What it does |
|---|---|
| [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp) | Read-only MCP server for AI hiring scope checks, citation format, and receipts |
| [pqc-receipt-signer](https://github.com/mrdiamondhands/pqc-receipt-signer) | Detached ML-DSA-65 post-quantum signatures for receipts |
| [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) | SHA-256 hash-chained receipts and an offline verifier |
| [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec) | Records who owns each decision and every human override |
| [agent-delegation-manifest](https://github.com/mrdiamondhands/agent-delegation-manifest) | Records who delegated what to an agent and who can stop it |
| [eval-guardrail-hitl-adapter](https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter) | Turns eval and guardrail failures into human-review tickets |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

Published by Hi Vibes LLC · [hivibesllc.com](https://hivibesllc.com)

## Want a person to review your setup?

The $495 Hi Vibes AI agent audit checks how your AI agents are set up, what they can do, who approves their actions, and how they are stopped, and gives you a written report. [Open the $495 AI agent audit](https://buy.stripe.com/bJeeVcdgh4YLcVW5LJ3kt3s). Details: [hivibesllc.com](https://hivibesllc.com).
