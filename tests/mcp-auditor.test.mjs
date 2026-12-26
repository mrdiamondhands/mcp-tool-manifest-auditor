import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { audit, loadJson, verifyReceipt } from "../cli/mcp-auditor.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "cli", "mcp-auditor.mjs");
const PY_CLI = path.join(ROOT, "cli", "mcp_auditor.py");
const EXAMPLES = path.join(ROOT, "examples");
const node = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
const py = (...args) => spawnSync("python3", [PY_CLI, ...args], { encoding: "utf8" });

const rulesFor = (manifest, subject) => new Set(audit(manifest).report.findings.filter((f) => f.subject === subject).map((f) => f.rule));

test("low-risk example has no findings", () => {
  const r = audit(loadJson(path.join(EXAMPLES, "low-risk-tools-list.json")));
  assert.deepEqual(r.report.findings, []);
  assert.equal(r.report.risk_summary.risk_level, "none-flagged");
});

test("risky example flags expected rules", () => {
  const m = loadJson(path.join(EXAMPLES, "risky-tools-list.json"));
  assert.ok(rulesFor(m, "run_shell").has("SHELL_EXEC"));
  assert.ok(rulesFor(m, "write_file").has("FILESYSTEM_WRITE"));
  assert.ok(rulesFor(m, "send_email").has("EXTERNAL_SEND"));
  assert.ok(rulesFor(m, "refund_payment").has("PAYMENT_OR_PURCHASE"));
  assert.ok(!rulesFor(m, "refund_payment").has("MISSING_HUMAN_APPROVAL"));
  assert.ok(rulesFor(m, "read_note").has("PROMPT_INJECTION_INDICATOR"));
  assert.ok(rulesFor(m, "lookup_token").has("CREDENTIAL_ACCESS"));
});

test("mcp.json config flags servers", () => {
  const m = loadJson(path.join(EXAMPLES, "mcp-config.json"));
  assert.ok(rulesFor(m, "server:local-tools").has("INLINE_SECRET_IN_CONFIG"));
  assert.ok(rulesFor(m, "server:remote-tools").has("REMOTE_SERVER"));
});

test("receipt verifies and detects a different manifest", () => {
  const m = loadJson(path.join(EXAMPLES, "risky-tools-list.json"));
  const r = audit(m);
  assert.deepEqual(verifyReceipt(r.receipt, m), []);
  assert.ok(verifyReceipt(r.receipt, loadJson(path.join(EXAMPLES, "low-risk-tools-list.json"))).length > 0);
});

test("written receipt passes the sha256-compliance-receipts verifier when present", () => {
  const ref = path.join(ROOT, "..", "sha256-compliance-receipts", "cli", "receipts.mjs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-audit-"));
  try {
    assert.equal(node("audit", path.join(EXAMPLES, "mcp-config.json"), "--out-dir", dir).status, 0);
    for (const n of ["report.json", "receipt.json", "evidence-summary.json"]) assert.ok(fs.existsSync(path.join(dir, n)), n);
    if (fs.existsSync(ref)) {
      const v = spawnSync(process.execPath, [ref, "verify", path.join(dir, "receipt.json")], { encoding: "utf8" });
      assert.equal(v.status, 0, v.stdout + v.stderr);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("python and node outputs are byte-for-byte identical", () => {
  for (const f of fs.readdirSync(EXAMPLES).filter((n) => n.endsWith(".json"))) {
    const file = path.join(EXAMPLES, f);
    const a = py("audit", file);
    const b = node("audit", file);
    assert.equal(a.status, b.status, f);
    assert.equal(a.stdout, b.stdout, f);
  }
});

test("fail-on and bad input exit codes", () => {
  assert.equal(node("audit", path.join(EXAMPLES, "risky-tools-list.json"), "--fail-on", "high").status, 1);
  assert.equal(node("audit", path.join(EXAMPLES, "low-risk-tools-list.json"), "--fail-on", "low").status, 0);
  assert.equal(node("audit", path.join(EXAMPLES, "missing.json")).status, 2);
});
