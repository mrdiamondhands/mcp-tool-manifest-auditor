# mcp-tool-manifest-auditor

Read-only Python and Node.js CLI from Hi Vibes LLC that audits an MCP server or plugin **tool manifest** and records the result as a deterministic SHA-256 verification receipt.

It reads a manifest file and flags:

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

Static read-only review of a tool manifest; not legal advice, not a security certification, and not a penetration test.

## Read-only

The auditor only reads the manifest file you give it. It does not run, install, download, or contact any server or plugin, and it does not change the manifest. Output files are written only when you pass `--out-dir`.

## Supported inputs

| Input | Detected as |
|---|---|
| `{"tools": [...]}` (MCP `tools/list` result) | `tools-list` |
| `{"jsonrpc": "2.0", "result": {"tools": [...]}}` | `jsonrpc-tools-list` |
| `[ {...}, {...} ]` | `tool-list` |
| `{"mcpServers": {...}}` (`mcp.json`), with optional `tools` arrays inside each server | `mcp-config` |

## Usage

```bash
python3 cli/mcp_auditor.py audit examples/risky-tools-list.json
node cli/mcp-auditor.mjs audit examples/risky-tools-list.json

# Write report.json, receipt.json, and evidence-summary.json
python3 cli/mcp_auditor.py audit examples/mcp-config.json --out-dir audit-output --recorded-at 2026-12-26T18:00:00Z

# Exit 1 if any finding is high severity
node cli/mcp-auditor.mjs audit examples/risky-tools-list.json --fail-on high

# Re-check a receipt, optionally against the manifest it describes
python3 cli/mcp_auditor.py verify-receipt audit-output/receipt.json --manifest examples/mcp-config.json
```

The receipt's `recorded_at` defaults to `1970-01-01T00:00:00Z` so the same manifest always produces the same receipt. Pass `--recorded-at` to record the real audit time.

Exit codes: `0` success, `1` verification failed or `--fail-on` threshold reached, `2` input or usage error.

## Determinism and receipts

Hashes use the canonical JSON rules of sha256-compliance-receipts: UTF-8, object keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only. Findings are sorted by severity, subject, and rule.

The receipt is a normal v1 receipt (sequence 0 of its own tenant chain), so the sha256-compliance-receipts verifier checks it unchanged. The tests confirm this with the reference Python and Node verifiers when that repository is checked out next to this one.

The Python and Node CLIs produce byte-for-byte identical output. `tests/parity.py` checks this for every example.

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

## Tests

```bash
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/parity.py
```

## Limits

- The checks are static heuristics over names, descriptions, annotations, and schemas. A flag means "review this", not "this tool is malicious". A tool with no flags is not proven safe.
- The evidence summary organizes technical observations for a reviewer. It is not legal advice, not a conformity assessment, and not a determination of defect or liability. Counsel decides disclosure and defense questions.

## Publisher

Hi Vibes LLC · hivibes@agenttavern.si · License: MIT

- https://hivibesllc.com
- https://humanintheloop.bot
