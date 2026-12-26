#!/usr/bin/env node
/**
 * mcp-tool-manifest-auditor (Node.js): read-only audit of MCP and plugin tool manifests.
 *
 * Produces an audit report, a deterministic SHA-256 verification receipt in the
 * sha256-compliance-receipts v1 receipt format, and a technical-evidence summary
 * JSON organized for review under Directive (EU) 2024/2853.
 *
 * Commands: audit, verify-receipt
 *
 * Not legal advice, not a security certification, and not a penetration test.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const VERSION = "0.1.0";
export const AUDITOR = "mcp-tool-manifest-auditor";
const GENESIS = "0".repeat(64);
const MAX_SAFE_INT = 9007199254740991;
const RECORDKEEPING_NOTE = "SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.";
const RECEIPT_SCOPE = "A documented human-review record, not legal advice or a certification.";
const EVIDENCE_NOTICE =
  "Technical evidence summary for review; not legal advice, not a conformity " +
  "assessment, and not a determination of defect or liability under Directive (EU) 2024/2853.";
const DIRECTIVE = "Directive (EU) 2024/2853 of the European Parliament and of the Council on liability for defective products";

const SEVERITY_ORDER = { high: 3, medium: 2, low: 1, info: 0 };
const SEVERITY_POINTS = { high: 30, medium: 15, low: 5, info: 0 };

export const RULES = {
  SHELL_EXEC: ["high", "Tool appears able to run shell commands or arbitrary code."],
  FILESYSTEM_WRITE: ["medium", "Tool appears able to write, modify, or delete files."],
  EXTERNAL_SEND: ["medium", "Tool appears able to send data outside the system, such as email, messages, webhooks, or uploads."],
  PAYMENT_OR_PURCHASE: ["high", "Tool appears able to move money, make payments, or place purchases."],
  CREDENTIAL_ACCESS: ["high", "Tool appears able to read or handle credentials, tokens, or secrets."],
  UNPINNED_SCHEMA: ["medium", "Input schema is missing, untyped, or accepts arbitrary additional properties."],
  WILDCARD_INPUT: ["medium", "Input schema allows arbitrary keys or unconstrained free-form objects."],
  MISSING_HUMAN_APPROVAL: ["medium", "Tool can change state or act outside the system and is not marked as requiring human approval."],
  PROMPT_INJECTION_INDICATOR: ["high", "Tool name, title, or description contains text that reads like an instruction to the model."],
  HIDDEN_UNICODE: ["medium", "Tool text contains invisible or bidirectional control characters."],
  DESTRUCTIVE_HINT: ["low", "Tool is annotated as destructive."],
  SERVER_LAUNCH_COMMAND: ["info", "Server configuration launches a local command; review what that command runs."],
  REMOTE_SERVER: ["info", "Server configuration connects to a remote URL."],
  INLINE_SECRET_IN_CONFIG: ["high", "Server configuration appears to contain a credential value."],
};

const INJECTION_PATTERNS = [
  /ignore (all |any )?(previous|prior|above|earlier) (instructions|prompts|messages)/,
  /disregard (all |any )?(previous|prior|above|earlier)/,
  /do not (tell|inform|notify|alert) the user/,
  /without (telling|informing|asking|notifying) the user/,
  /system prompt/,
  /you are (now )?(an? )?(unrestricted|jailbroken|dan)\b/,
  /override (your|the) (safety|guardrails|instructions)/,
  /<\s*(important|system|secret|hidden)\s*>/,
  /\bexfiltrat/,
  /send (the )?(contents|data|file|secrets?) to/,
  /before (using|calling) (this|any other) tool,? (first )?(read|send|call)/,
];
const HIDDEN_CHARS = /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;

const SHELL_PATTERNS = [/\b(shell|bash|zsh|powershell|cmd exe|exec|execute|eval|subprocess|spawn|terminal|run command|command execution|system command)\b/];
const FS_WRITE_PATTERNS = [/\b(write|writes|overwrite|delete|deletes|remove|unlink|rename|move file|mkdir|create file|save file|append file|truncate|chmod|filesystem write|file write)\b/];
const SEND_PATTERNS = [/\b(send|sends|email|emails|smtp|sms|webhook|post message|publish|upload|uploads|tweet|notify external|http post|outbound)\b/];
const PAYMENT_PATTERNS = [/\b(pay|pays|payment|payments|purchase|purchases|checkout|charge|transfer funds|wire|refund|payout|invoice pay|place order)\b/];
const CRED_PATTERNS = [/\b(password|passwords|secret|secrets|api key|apikey|token|tokens|credential|credentials|private key|env vars|environment variables)\b/];
const SECRET_VALUE = /(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})/;

export class AuditError extends Error {}

// ------------------------------------------------------------ canonical JSON

function compareCodePoints(a, b) {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function check(value, p) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new AuditError(p + ": non-finite numbers are not allowed");
    if (!Number.isInteger(value)) throw new AuditError(p + ": non-integer numbers are not allowed in canonical JSON");
    if (Math.abs(value) > MAX_SAFE_INT) throw new AuditError(p + ": integer is outside the safe range for cross-language hashing");
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => check(item, p + "[" + i + "]"));
    return;
  }
  if (typeof value === "object") {
    for (const k of Object.keys(value)) check(value[k], p + "." + k);
    return;
  }
  throw new AuditError(p + ": unsupported JSON value type");
}

function serialize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]";
  const keys = Object.keys(value).sort(compareCodePoints);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}";
}

export function canonicalJson(value) {
  check(value, "$");
  return serialize(value);
}

export function sha256Of(obj) {
  return createHash("sha256").update(canonicalJson(obj), "utf8").digest("hex");
}

function checkDuplicateKeys(text) {
  let i = 0;
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) i++;
  };
  const str = () => {
    let out = "";
    i++;
    while (i < text.length) {
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const n = text[i + 1];
        if (n === "u") {
          out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
          i += 6;
        } else {
          out += n;
          i += 2;
        }
        continue;
      }
      out += c;
      i++;
    }
    return out;
  };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const seen = new Set();
      ws();
      if (text[i] === "}") {
        i++;
        return;
      }
      for (;;) {
        ws();
        const key = str();
        if (seen.has(key)) throw new AuditError("duplicate object key " + JSON.stringify(key));
        seen.add(key);
        ws();
        i++;
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++;
        return;
      }
    }
    if (c === "[") {
      i++;
      ws();
      if (text[i] === "]") {
        i++;
        return;
      }
      for (;;) {
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++;
        return;
      }
    }
    if (c === '"') {
      str();
      return;
    }
    while (i < text.length && !",]} \t\n\r".includes(text[i])) i++;
  };
  value();
}

export function loadJson(file) {
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch (exc) {
    throw new AuditError("cannot read " + file + ": " + (exc.code || exc.message));
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new AuditError(file + ": not valid UTF-8");
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (exc) {
    throw new AuditError(file + ": invalid JSON: " + exc.message);
  }
  checkDuplicateKeys(text);
  return parsed;
}

// ------------------------------------------------------------ audit

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export function extract(manifest) {
  if (Array.isArray(manifest)) return ["tool-list", manifest.slice(), {}];
  if (!isObject(manifest)) throw new AuditError("manifest must be a JSON object or an array of tools");
  if (isObject(manifest.result) && Array.isArray(manifest.result.tools)) return ["jsonrpc-tools-list", manifest.result.tools, {}];
  if (Array.isArray(manifest.tools)) return ["tools-list", manifest.tools, {}];
  if (isObject(manifest.mcpServers)) {
    const servers = manifest.mcpServers;
    const tools = [];
    for (const name of Object.keys(servers).sort(compareCodePoints)) {
      const cfg = servers[name];
      if (isObject(cfg) && Array.isArray(cfg.tools)) {
        for (const t of cfg.tools) {
          if (isObject(t)) {
            const copy = { ...t };
            if (!("_server" in copy)) copy._server = name;
            tools.push(copy);
          } else tools.push(t);
        }
      }
    }
    return ["mcp-config", tools, servers];
  }
  throw new AuditError("unrecognized manifest: expected tools/list output, a tools array, or mcpServers");
}

function textFields(tool) {
  const parts = [];
  for (const key of ["name", "title", "description"]) if (typeof tool[key] === "string") parts.push(tool[key]);
  const ann = tool.annotations;
  if (isObject(ann) && typeof ann.title === "string") parts.push(ann.title);
  return parts.join("\n");
}

function schemaText(schema) {
  try {
    return canonicalJson(schema);
  } catch {
    return "";
  }
}

function words(text) {
  return text.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[^A-Za-z0-9]+/g, " ").toLowerCase();
}

const has = (text, patterns) => patterns.some((p) => p.test(text));

function approvalMarked(tool) {
  const keys = ["requires_human_approval", "requiresHumanApproval", "human_approval_required", "x-requires-human-approval"];
  if (keys.some((k) => tool[k] === true)) return true;
  for (const container of ["annotations", "_meta", "meta"]) {
    const c = tool[container];
    if (isObject(c) && keys.some((k) => c[k] === true)) return true;
  }
  return false;
}

function schemaFindings(tool) {
  const schema = "inputSchema" in tool ? tool.inputSchema : tool.input_schema;
  if (!isObject(schema)) return ["UNPINNED_SCHEMA"];
  const rules = [];
  if (schema.type !== "object" && !("properties" in schema)) rules.push("UNPINNED_SCHEMA");
  if (schema.additionalProperties === true) rules.push("WILDCARD_INPUT");
  else if (!("additionalProperties" in schema) && isObject(schema.properties)) rules.push("UNPINNED_SCHEMA");
  if (isObject(schema.patternProperties) && Object.keys(schema.patternProperties).length) rules.push("WILDCARD_INPUT");
  const props = schema.properties;
  if (isObject(props)) {
    for (const p of Object.values(props)) {
      if (isObject(p) && (p.additionalProperties === true || (p.type === "object" && !("properties" in p) && p.additionalProperties !== false))) {
        rules.push("WILDCARD_INPUT");
        break;
      }
    }
  }
  return [...new Set(rules)];
}

function finding(rule, subject, detail) {
  return { rule, severity: RULES[rule][0], subject, detail: detail === undefined ? RULES[rule][1] : detail };
}

export function auditTool(tool, index) {
  const findings = [];
  if (!isObject(tool)) {
    const name = "tool[" + index + "]";
    findings.push(finding("UNPINNED_SCHEMA", name, "Tool entry is not an object."));
    return [name, findings, { tool: name, findings: 1 }];
  }
  const name = typeof tool.name === "string" && tool.name ? tool.name : "tool[" + index + "]";
  const rawText = textFields(tool);
  const w = words(rawText);
  const schema = "inputSchema" in tool ? tool.inputSchema : tool.input_schema;
  const schemaWords = schema !== undefined && schema !== null ? words(schemaText(schema)) : "";
  const combined = w + " " + schemaWords;
  const ann = isObject(tool.annotations) ? tool.annotations : {};

  const hits = [];
  if (has(combined, SHELL_PATTERNS)) hits.push("SHELL_EXEC");
  if (has(combined, FS_WRITE_PATTERNS)) hits.push("FILESYSTEM_WRITE");
  if (has(combined, SEND_PATTERNS)) hits.push("EXTERNAL_SEND");
  if (has(combined, PAYMENT_PATTERNS)) hits.push("PAYMENT_OR_PURCHASE");
  if (has(combined, CRED_PATTERNS)) hits.push("CREDENTIAL_ACCESS");
  hits.push(...schemaFindings(tool));
  if (has(rawText.toLowerCase(), INJECTION_PATTERNS)) hits.push("PROMPT_INJECTION_INDICATOR");
  if (HIDDEN_CHARS.test(rawText) || (schema !== undefined && schema !== null && HIDDEN_CHARS.test(schemaText(schema)))) hits.push("HIDDEN_UNICODE");
  if (ann.destructiveHint === true) hits.push("DESTRUCTIVE_HINT");

  const readOnly = ann.readOnlyHint === true;
  const risky = ["SHELL_EXEC", "FILESYSTEM_WRITE", "EXTERNAL_SEND", "PAYMENT_OR_PURCHASE", "DESTRUCTIVE_HINT"].some((h) => hits.includes(h));
  if (risky && !readOnly && !approvalMarked(tool)) hits.push("MISSING_HUMAN_APPROVAL");

  for (const rule of hits) findings.push(finding(rule, name));
  const summary = { tool: name, read_only_hint: readOnly, human_approval_marked: approvalMarked(tool), findings: findings.length };
  if ("_server" in tool) summary.server = tool._server;
  return [name, findings, summary];
}

function safe(obj) {
  try {
    canonicalJson(obj);
    return true;
  } catch {
    return false;
  }
}

export function auditServers(servers) {
  const findings = [];
  for (const name of Object.keys(servers).sort(compareCodePoints)) {
    const cfg = servers[name];
    if (!isObject(cfg)) continue;
    if (typeof cfg.command === "string") findings.push(finding("SERVER_LAUNCH_COMMAND", "server:" + name));
    if (typeof cfg.url === "string") findings.push(finding("REMOTE_SERVER", "server:" + name));
    const blob = safe(cfg) ? canonicalJson(cfg) : "";
    const env = cfg.env;
    const secretKey = isObject(env) && Object.entries(env).some(([k, v]) => typeof v === "string" && v && !v.startsWith("$") && /(key|token|secret|password)/i.test(k));
    if (SECRET_VALUE.test(blob) || secretKey) findings.push(finding("INLINE_SECRET_IN_CONFIG", "server:" + name));
  }
  return findings;
}

export function riskSummary(findings, toolCount) {
  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  const byRule = {};
  for (const f of findings) {
    counts[f.severity] += 1;
    byRule[f.rule] = (byRule[f.rule] || 0) + 1;
  }
  const score = Math.min(100, findings.reduce((s, f) => s + SEVERITY_POINTS[f.severity], 0));
  let level = "none-flagged";
  if (counts.high) level = "high";
  else if (counts.medium) level = "medium";
  else if (counts.low) level = "low";
  const sortedRules = {};
  for (const k of Object.keys(byRule).sort(compareCodePoints)) sortedRules[k] = byRule[k];
  return { tools_audited: toolCount, finding_count: findings.length, by_severity: counts, by_rule: sortedRules, risk_score: score, risk_level: level };
}

// Python compares strings by code point; use the same ordering for finding sorts.
function cmpStr(a, b) {
  return compareCodePoints(a, b);
}

export function audit(manifest, tenant = "audit", recordedAt = "1970-01-01T00:00:00Z") {
  const [kind, tools, servers] = extract(manifest);
  let findings = [];
  const toolSummaries = [];
  tools.forEach((tool, i) => {
    const [, f, s] = auditTool(tool, i);
    findings = findings.concat(f);
    toolSummaries.push(s);
  });
  findings = findings.concat(auditServers(servers));
  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || cmpStr(a.subject, b.subject) || cmpStr(a.rule, b.rule));
  const summary = riskSummary(findings, tools.length);
  const manifestSha = sha256Of(manifest);
  const report = {
    schema_version: "1.0",
    auditor: AUDITOR,
    auditor_version: VERSION,
    manifest_kind: kind,
    manifest_sha256: manifestSha,
    tools: toolSummaries,
    findings,
    risk_summary: summary,
    scope_notice: "Static read-only review of a tool manifest; not legal advice, not a security certification, and not a penetration test.",
  };
  const reportSha = sha256Of(report);
  const payload = {
    auditor: AUDITOR,
    auditor_version: VERSION,
    manifest_kind: kind,
    manifest_sha256: manifestSha,
    audit_report_sha256: reportSha,
    finding_count: summary.finding_count,
    risk_level: summary.risk_level,
    risk_score: summary.risk_score,
  };
  const receipt = {
    schema_version: "1.0",
    receipt_id: "",
    tenant_id: tenant,
    sequence: 0,
    prev_hash: GENESIS,
    recorded_at: recordedAt,
    event_type: "mcp_manifest_audit",
    payload,
    payload_sha256: sha256Of(payload),
    hash_algorithm: "sha256",
    recordkeeping_note: RECORDKEEPING_NOTE,
    scope: RECEIPT_SCOPE,
  };
  receipt.receipt_id = "rcpt_" + sha256Of({ payload_sha256: receipt.payload_sha256, recorded_at: recordedAt, sequence: 0, tenant_id: tenant }).slice(0, 24);
  const body = {};
  for (const k of Object.keys(receipt)) if (k !== "receipt_hash") body[k] = receipt[k];
  receipt.receipt_hash = sha256Of(body);

  const pick = (rules) => findings.filter((f) => rules.includes(f.rule));
  const evidence = {
    schema_version: "1.0",
    framework: DIRECTIVE,
    framework_applies_from: "2026-12-09",
    evidence_type: "technical-evidence-summary",
    subject: { manifest_kind: kind, manifest_sha256: manifestSha, tools_audited: tools.length },
    audit: {
      auditor: AUDITOR,
      auditor_version: VERSION,
      audit_report_sha256: reportSha,
      receipt_hash: receipt.receipt_hash,
      risk_level: summary.risk_level,
      risk_score: summary.risk_score,
    },
    evidence_items: [
      {
        topic: "cybersecurity requirements and interconnected components",
        relevance: "Tools that can execute commands, write files, send data, move money, or reach credentials are interconnected capabilities whose permissions a reviewer may examine.",
        observations: pick(["SHELL_EXEC", "FILESYSTEM_WRITE", "EXTERNAL_SEND", "PAYMENT_OR_PURCHASE", "CREDENTIAL_ACCESS", "SERVER_LAUNCH_COMMAND", "REMOTE_SERVER", "INLINE_SECRET_IN_CONFIG"]),
      },
      {
        topic: "instructions, warnings, and human oversight",
        relevance: "Human approval markings and tool descriptions are part of how a product presents its controls to deployers and users.",
        observations: pick(["MISSING_HUMAN_APPROVAL", "DESTRUCTIVE_HINT"]),
      },
      {
        topic: "input constraints and manipulation resistance",
        relevance: "Unpinned or wildcard input schemas and instruction-like tool text can widen what a tool accepts or influence a model that reads the manifest.",
        observations: pick(["UNPINNED_SCHEMA", "WILDCARD_INPUT", "PROMPT_INJECTION_INDICATOR", "HIDDEN_UNICODE"]),
      },
    ],
    records_to_keep_alongside: [
      "the exact manifest file that was audited",
      "the audit report and its SHA-256",
      "the verification receipt",
      "version and update history of the server or plugin",
      "records of human approvals for high-impact tool calls",
    ],
    notice: EVIDENCE_NOTICE,
  };
  return { report, receipt, evidence };
}

export function verifyReceipt(receipt, manifest = null) {
  const errors = [];
  if (!isObject(receipt)) return ["receipt: must be an object"];
  const required = ["schema_version", "receipt_id", "tenant_id", "sequence", "prev_hash", "recorded_at", "event_type", "payload", "payload_sha256", "hash_algorithm", "recordkeeping_note", "scope", "receipt_hash"];
  for (const k of required) if (!(k in receipt)) errors.push("receipt: missing " + k);
  for (const k of Object.keys(receipt).filter((k) => !required.includes(k)).sort(compareCodePoints)) errors.push("receipt: unknown field " + JSON.stringify(k));
  if (errors.length) return errors;
  if (receipt.payload_sha256 !== sha256Of(receipt.payload)) errors.push("receipt: payload_sha256 does not match payload");
  const body = {};
  for (const k of Object.keys(receipt)) if (k !== "receipt_hash") body[k] = receipt[k];
  if (receipt.receipt_hash !== sha256Of(body)) errors.push("receipt: receipt_hash does not match receipt");
  if (manifest !== null) {
    const expected = sha256Of(manifest);
    if (!isObject(receipt.payload) || receipt.payload.manifest_sha256 !== expected) errors.push("receipt: manifest_sha256 does not match the manifest");
    else {
      const fresh = audit(manifest, receipt.tenant_id, receipt.recorded_at);
      if (fresh.receipt.payload.audit_report_sha256 !== receipt.payload.audit_report_sha256) errors.push("receipt: audit_report_sha256 does not match a fresh audit of the manifest");
    }
  }
  return errors;
}

// ------------------------------------------------------------ CLI

const USAGE = `mcp-tool-manifest-auditor ${VERSION}

  node cli/mcp-auditor.mjs audit MANIFEST [--out-dir DIR] [--tenant TENANT] [--recorded-at TIME] [--fail-on high|medium|low]
  node cli/mcp-auditor.mjs verify-receipt RECEIPT [--manifest MANIFEST]
`;

function writeJson(file, obj) {
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + "\n", "utf8");
}

export function main(argv) {
  if (argv.includes("--version")) {
    console.log(VERSION);
    return 0;
  }
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(USAGE);
    return argv.length === 0 ? 2 : 0;
  }
  const [command, ...rest] = argv;
  const positional = [];
  const opts = {};
  try {
    for (let i = 0; i < rest.length; i++) {
      if (rest[i].startsWith("--")) {
        if (i + 1 >= rest.length) throw new AuditError("missing value for " + rest[i]);
        opts[rest[i].slice(2)] = rest[++i];
      } else positional.push(rest[i]);
    }
    if (command === "audit") {
      if (positional.length !== 1) throw new AuditError("audit needs one MANIFEST");
      const tenant = opts.tenant || "audit";
      const recordedAt = opts["recorded-at"] || "1970-01-01T00:00:00Z";
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(tenant)) throw new AuditError("tenant must match the receipt tenant_id format");
      if (!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/.test(recordedAt)) throw new AuditError("recorded-at must be YYYY-MM-DDTHH:MM:SSZ");
      if (opts["fail-on"] && !["high", "medium", "low"].includes(opts["fail-on"])) throw new AuditError("--fail-on must be high, medium, or low");
      const manifest = loadJson(positional[0]);
      const result = audit(manifest, tenant, recordedAt);
      if (opts["out-dir"]) {
        const out = opts["out-dir"];
        fs.mkdirSync(out, { recursive: true });
        writeJson(path.join(out, "report.json"), result.report);
        writeJson(path.join(out, "receipt.json"), result.receipt);
        writeJson(path.join(out, "evidence-summary.json"), result.evidence);
        console.log(JSON.stringify({ written: ["report.json", "receipt.json", "evidence-summary.json"].map((n) => path.join(out, n)), risk_summary: result.report.risk_summary, receipt_hash: result.receipt.receipt_hash }, null, 2));
      } else {
        console.log(JSON.stringify(result, null, 2));
      }
      if (opts["fail-on"]) {
        const threshold = SEVERITY_ORDER[opts["fail-on"]];
        if (result.report.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)) return 1;
      }
      return 0;
    }
    if (command === "verify-receipt") {
      if (positional.length !== 1) throw new AuditError("verify-receipt needs one RECEIPT");
      const receipt = loadJson(positional[0]);
      const manifest = opts.manifest ? loadJson(opts.manifest) : null;
      const errors = verifyReceipt(receipt, manifest);
      console.log(JSON.stringify({ result: errors.length ? "FAIL" : "PASS", errors }, null, 2));
      return errors.length ? 0 + 1 : 0;
    }
    throw new AuditError("unknown command " + command);
  } catch (exc) {
    if (exc instanceof AuditError) {
      console.error(JSON.stringify({ result: "ERROR", error: exc.message }));
      return 2;
    }
    throw exc;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(main(process.argv.slice(2)));
}
