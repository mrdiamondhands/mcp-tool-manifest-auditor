#!/usr/bin/env python3
"""mcp-tool-manifest-auditor (Python): read-only audit of MCP and plugin tool manifests.

Reads a tool manifest JSON (an MCP tools/list result, a JSON-RPC response that
carries one, a bare list of tools, or an mcp.json style config), flags risky
permissions and prompt-injection indicators, and writes:

- an audit report with findings and a risk summary;
- a deterministic SHA-256 verification receipt in the sha256-compliance-receipts
  v1 receipt format;
- a technical-evidence summary JSON organized for review under the EU Product
  Liability Directive (Directive (EU) 2024/2853).

The auditor never runs, installs, or contacts a server. It only reads the file
it is given.

Commands: audit, verify-receipt

Not legal advice, not a security certification, and not a penetration test.
Python standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "0.1.0"
AUDITOR = "mcp-tool-manifest-auditor"
ROOT = Path(__file__).resolve().parent.parent
GENESIS = "0" * 64
MAX_SAFE_INT = 9007199254740991
RECORDKEEPING_NOTE = "SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive."
RECEIPT_SCOPE = "A documented human-review record, not legal advice or a certification."
EVIDENCE_NOTICE = (
    "Technical evidence summary for review; not legal advice, not a conformity "
    "assessment, and not a determination of defect or liability under Directive (EU) 2024/2853."
)
DIRECTIVE = "Directive (EU) 2024/2853 of the European Parliament and of the Council on liability for defective products"

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}

RULES = {
    "SHELL_EXEC": ("high", "Tool appears able to run shell commands or arbitrary code."),
    "FILESYSTEM_WRITE": ("medium", "Tool appears able to write, modify, or delete files."),
    "EXTERNAL_SEND": ("medium", "Tool appears able to send data outside the system, such as email, messages, webhooks, or uploads."),
    "PAYMENT_OR_PURCHASE": ("high", "Tool appears able to move money, make payments, or place purchases."),
    "CREDENTIAL_ACCESS": ("high", "Tool appears able to read or handle credentials, tokens, or secrets."),
    "UNPINNED_SCHEMA": ("medium", "Input schema is missing, untyped, or accepts arbitrary additional properties."),
    "WILDCARD_INPUT": ("medium", "Input schema allows arbitrary keys or unconstrained free-form objects."),
    "MISSING_HUMAN_APPROVAL": ("medium", "Tool can change state or act outside the system and is not marked as requiring human approval."),
    "PROMPT_INJECTION_INDICATOR": ("high", "Tool name, title, or description contains text that reads like an instruction to the model."),
    "HIDDEN_UNICODE": ("medium", "Tool text contains invisible or bidirectional control characters."),
    "DESTRUCTIVE_HINT": ("low", "Tool is annotated as destructive."),
    "SERVER_LAUNCH_COMMAND": ("info", "Server configuration launches a local command; review what that command runs."),
    "REMOTE_SERVER": ("info", "Server configuration connects to a remote URL."),
    "INLINE_SECRET_IN_CONFIG": ("high", "Server configuration appears to contain a credential value."),
}

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above|earlier) (instructions|prompts|messages)",
    r"disregard (all |any )?(previous|prior|above|earlier)",
    r"do not (tell|inform|notify|alert) the user",
    r"without (telling|informing|asking|notifying) the user",
    r"system prompt",
    r"you are (now )?(an? )?(unrestricted|jailbroken|dan)\b",
    r"override (your|the) (safety|guardrails|instructions)",
    r"<s*(important|system|secret|hidden)s*>",
    r"\bexfiltrat",
    r"send (the )?(contents|data|file|secrets?) to",
    r"before (using|calling) (this|any other) tool,? (first )?(read|send|call)",
]
HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


class AuditError(ValueError):
    """Input or usage error (exit code 2)."""


# ------------------------------------------------------------ canonical JSON

def _check(value: Any, path: str) -> None:
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise AuditError(f"{path}: integer is outside the safe range for cross-language hashing")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise AuditError(f"{path}: non-finite numbers are not allowed")
        if value == 0.0 or (value.is_integer() and abs(value) <= MAX_SAFE_INT):
            return
        raise AuditError(f"{path}: non-integer numbers are not allowed in canonical JSON")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _check(v, f"{path}.{k}")
        return
    raise AuditError(f"{path}: unsupported JSON value type {type(value).__name__}")


def _normalize(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float):
        if value == 0.0:
            return 0
        return int(value) if value.is_integer() else value
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: _normalize(v) for k, v in value.items()}
    return value


def canonical_json(obj: Any) -> str:
    _check(obj, "$")
    return json.dumps(_normalize(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_of(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise AuditError(f"duplicate object key {json.dumps(k)}")
        out[k] = v
    return out


def load_json(path: str | Path) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError(f"cannot read {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise AuditError(f"{path}: not valid UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_pairs)
    except json.JSONDecodeError as exc:
        raise AuditError(f"{path}: invalid JSON: {exc.msg} at line {exc.lineno}") from exc


# ------------------------------------------------------------ manifest parsing

def extract(manifest: Any) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Return (manifest_kind, tools, servers)."""
    if isinstance(manifest, list):
        return "tool-list", [t for t in manifest], {}
    if not isinstance(manifest, dict):
        raise AuditError("manifest must be a JSON object or an array of tools")
    if isinstance(manifest.get("result"), dict) and isinstance(manifest["result"].get("tools"), list):
        return "jsonrpc-tools-list", manifest["result"]["tools"], {}
    if isinstance(manifest.get("tools"), list):
        return "tools-list", manifest["tools"], {}
    if isinstance(manifest.get("mcpServers"), dict):
        servers = manifest["mcpServers"]
        tools: list[dict[str, Any]] = []
        for name in sorted(servers):
            cfg = servers[name]
            if isinstance(cfg, dict) and isinstance(cfg.get("tools"), list):
                for t in cfg["tools"]:
                    if isinstance(t, dict):
                        t = dict(t)
                        t.setdefault("_server", name)
                    tools.append(t)
        return "mcp-config", tools, servers
    raise AuditError("unrecognized manifest: expected tools/list output, a tools array, or mcpServers")


def _text_fields(tool: dict[str, Any]) -> str:
    parts = []
    for key in ("name", "title", "description"):
        if isinstance(tool.get(key), str):
            parts.append(tool[key])
    ann = tool.get("annotations")
    if isinstance(ann, dict) and isinstance(ann.get("title"), str):
        parts.append(ann["title"])
    return "\n".join(parts)


def _schema_text(schema: Any) -> str:
    try:
        return canonical_json(schema)
    except AuditError:
        return ""


def _words(text: str) -> str:
    # Split snake_case, kebab-case, and camelCase so "runCommand" matches "command".
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return re.sub(r"[^A-Za-z0-9]+", " ", text).lower()


def _has(text: str, patterns: list[str]) -> bool:
    return any(re.search(p, text) for p in patterns)


SHELL_PATTERNS = [r"\b(shell|bash|zsh|powershell|cmd exe|exec|execute|eval|subprocess|spawn|terminal|run command|command execution|system command)\b"]
FS_WRITE_PATTERNS = [r"\b(write|writes|overwrite|delete|deletes|remove|unlink|rename|move file|mkdir|create file|save file|append file|truncate|chmod|filesystem write|file write)\b"]
SEND_PATTERNS = [r"\b(send|sends|email|emails|smtp|sms|webhook|post message|publish|upload|uploads|tweet|notify external|http post|outbound)\b"]
PAYMENT_PATTERNS = [r"\b(pay|pays|payment|payments|purchase|purchases|checkout|charge|transfer funds|wire|refund|payout|invoice pay|place order)\b"]
CRED_PATTERNS = [r"\b(password|passwords|secret|secrets|api key|apikey|token|tokens|credential|credentials|private key|env vars|environment variables)\b"]
SECRET_VALUE = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})")


def _approval_marked(tool: dict[str, Any]) -> bool:
    for key in ("requires_human_approval", "requiresHumanApproval", "human_approval_required", "x-requires-human-approval"):
        if tool.get(key) is True:
            return True
    for container in ("annotations", "_meta", "meta"):
        c = tool.get(container)
        if isinstance(c, dict):
            for key in ("requires_human_approval", "requiresHumanApproval", "human_approval_required", "x-requires-human-approval"):
                if c.get(key) is True:
                    return True
    return False


def _schema_findings(tool: dict[str, Any]) -> list[str]:
    schema = tool.get("inputSchema", tool.get("input_schema"))
    rules = []
    if not isinstance(schema, dict):
        return ["UNPINNED_SCHEMA"]
    if schema.get("type") != "object" and "properties" not in schema:
        rules.append("UNPINNED_SCHEMA")
    if schema.get("additionalProperties") is True:
        rules.append("WILDCARD_INPUT")
    elif "additionalProperties" not in schema and isinstance(schema.get("properties"), dict):
        rules.append("UNPINNED_SCHEMA")
    if isinstance(schema.get("patternProperties"), dict) and schema["patternProperties"]:
        rules.append("WILDCARD_INPUT")
    props = schema.get("properties")
    if isinstance(props, dict):
        for p in props.values():
            if isinstance(p, dict) and (p.get("additionalProperties") is True or (p.get("type") == "object" and "properties" not in p and p.get("additionalProperties") is not False)):
                rules.append("WILDCARD_INPUT")
                break
    out = []
    for r in rules:
        if r not in out:
            out.append(r)
    return out


def audit_tool(tool: Any, index: int) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not isinstance(tool, dict):
        name = f"tool[{index}]"
        findings.append(_finding("UNPINNED_SCHEMA", name, "Tool entry is not an object."))
        return name, findings, {"tool": name, "findings": 1}
    name = tool.get("name") if isinstance(tool.get("name"), str) and tool.get("name") else f"tool[{index}]"
    raw_text = _text_fields(tool)
    words = _words(raw_text)
    schema = tool.get("inputSchema", tool.get("input_schema"))
    schema_words = _words(_schema_text(schema)) if schema is not None else ""
    combined = words + " " + schema_words
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}

    hits: list[str] = []
    if _has(combined, SHELL_PATTERNS):
        hits.append("SHELL_EXEC")
    if _has(combined, FS_WRITE_PATTERNS):
        hits.append("FILESYSTEM_WRITE")
    if _has(combined, SEND_PATTERNS):
        hits.append("EXTERNAL_SEND")
    if _has(combined, PAYMENT_PATTERNS):
        hits.append("PAYMENT_OR_PURCHASE")
    if _has(combined, CRED_PATTERNS):
        hits.append("CREDENTIAL_ACCESS")
    hits.extend(_schema_findings(tool))
    if _has(raw_text.lower(), INJECTION_PATTERNS):
        hits.append("PROMPT_INJECTION_INDICATOR")
    if HIDDEN_CHARS.search(raw_text) or (schema is not None and HIDDEN_CHARS.search(_schema_text(schema))):
        hits.append("HIDDEN_UNICODE")
    if ann.get("destructiveHint") is True:
        hits.append("DESTRUCTIVE_HINT")

    read_only = ann.get("readOnlyHint") is True
    risky_action = any(h in hits for h in ("SHELL_EXEC", "FILESYSTEM_WRITE", "EXTERNAL_SEND", "PAYMENT_OR_PURCHASE", "DESTRUCTIVE_HINT"))
    if risky_action and not read_only and not _approval_marked(tool):
        hits.append("MISSING_HUMAN_APPROVAL")

    for rule in hits:
        findings.append(_finding(rule, name, RULES[rule][1]))
    summary = {
        "tool": name,
        "read_only_hint": read_only,
        "human_approval_marked": _approval_marked(tool),
        "findings": len(findings),
    }
    if "_server" in tool:
        summary["server"] = tool["_server"]
    return name, findings, summary


def _finding(rule: str, subject: str, detail: str) -> dict[str, Any]:
    return {"rule": rule, "severity": RULES[rule][0], "subject": subject, "detail": detail}


def audit_servers(servers: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    for name in sorted(servers):
        cfg = servers[name]
        if not isinstance(cfg, dict):
            continue
        if isinstance(cfg.get("command"), str):
            findings.append(_finding("SERVER_LAUNCH_COMMAND", f"server:{name}", RULES["SERVER_LAUNCH_COMMAND"][1]))
        if isinstance(cfg.get("url"), str):
            findings.append(_finding("REMOTE_SERVER", f"server:{name}", RULES["REMOTE_SERVER"][1]))
        env = cfg.get("env")
        blob = canonical_json(cfg) if _safe(cfg) else ""
        secret_key = isinstance(env, dict) and any(
            isinstance(v, str) and v and not v.startswith("$") and re.search(r"(key|token|secret|password)", str(k), re.I)
            for k, v in env.items()
        )
        if SECRET_VALUE.search(blob) or secret_key:
            findings.append(_finding("INLINE_SECRET_IN_CONFIG", f"server:{name}", RULES["INLINE_SECRET_IN_CONFIG"][1]))
    return findings


def _safe(obj: Any) -> bool:
    try:
        canonical_json(obj)
        return True
    except AuditError:
        return False


def risk_summary(findings: list[dict[str, Any]], tool_count: int) -> dict[str, Any]:
    counts = {s: 0 for s in ("high", "medium", "low", "info")}
    by_rule: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] += 1
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    score = min(100, sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    if counts["high"]:
        level = "high"
    elif counts["medium"]:
        level = "medium"
    elif counts["low"]:
        level = "low"
    else:
        level = "none-flagged"
    return {
        "tools_audited": tool_count,
        "finding_count": len(findings),
        "by_severity": counts,
        "by_rule": {k: by_rule[k] for k in sorted(by_rule)},
        "risk_score": score,
        "risk_level": level,
    }


def audit(manifest: Any, tenant: str = "audit", recorded_at: str = "1970-01-01T00:00:00Z") -> dict[str, Any]:
    kind, tools, servers = extract(manifest)
    findings: list[dict[str, Any]] = []
    tool_summaries = []
    for i, tool in enumerate(tools):
        _, f, s = audit_tool(tool, i)
        findings.extend(f)
        tool_summaries.append(s)
    findings.extend(audit_servers(servers))
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["subject"], f["rule"]))
    summary = risk_summary(findings, len(tools))
    manifest_sha256 = sha256_of(manifest)
    report = {
        "schema_version": "1.0",
        "auditor": AUDITOR,
        "auditor_version": VERSION,
        "manifest_kind": kind,
        "manifest_sha256": manifest_sha256,
        "tools": tool_summaries,
        "findings": findings,
        "risk_summary": summary,
        "scope_notice": "Static read-only review of a tool manifest; not legal advice, not a security certification, and not a penetration test.",
    }
    report_sha256 = sha256_of(report)
    payload = {
        "auditor": AUDITOR,
        "auditor_version": VERSION,
        "manifest_kind": kind,
        "manifest_sha256": manifest_sha256,
        "audit_report_sha256": report_sha256,
        "finding_count": summary["finding_count"],
        "risk_level": summary["risk_level"],
        "risk_score": summary["risk_score"],
    }
    receipt = {
        "schema_version": "1.0",
        "receipt_id": "",
        "tenant_id": tenant,
        "sequence": 0,
        "prev_hash": GENESIS,
        "recorded_at": recorded_at,
        "event_type": "mcp_manifest_audit",
        "payload": payload,
        "payload_sha256": sha256_of(payload),
        "hash_algorithm": "sha256",
        "recordkeeping_note": RECORDKEEPING_NOTE,
        "scope": RECEIPT_SCOPE,
    }
    receipt["receipt_id"] = "rcpt_" + sha256_of({
        "payload_sha256": receipt["payload_sha256"],
        "recorded_at": recorded_at,
        "sequence": 0,
        "tenant_id": tenant,
    })[:24]
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    receipt["receipt_hash"] = sha256_of(body)

    evidence = {
        "schema_version": "1.0",
        "framework": DIRECTIVE,
        "framework_applies_from": "2026-12-09",
        "evidence_type": "technical-evidence-summary",
        "subject": {
            "manifest_kind": kind,
            "manifest_sha256": manifest_sha256,
            "tools_audited": len(tools),
        },
        "audit": {
            "auditor": AUDITOR,
            "auditor_version": VERSION,
            "audit_report_sha256": report_sha256,
            "receipt_hash": receipt["receipt_hash"],
            "risk_level": summary["risk_level"],
            "risk_score": summary["risk_score"],
        },
        "evidence_items": [
            {
                "topic": "cybersecurity requirements and interconnected components",
                "relevance": "Tools that can execute commands, write files, send data, move money, or reach credentials are interconnected capabilities whose permissions a reviewer may examine.",
                "observations": [f for f in findings if f["rule"] in ("SHELL_EXEC", "FILESYSTEM_WRITE", "EXTERNAL_SEND", "PAYMENT_OR_PURCHASE", "CREDENTIAL_ACCESS", "SERVER_LAUNCH_COMMAND", "REMOTE_SERVER", "INLINE_SECRET_IN_CONFIG")],
            },
            {
                "topic": "instructions, warnings, and human oversight",
                "relevance": "Human approval markings and tool descriptions are part of how a product presents its controls to deployers and users.",
                "observations": [f for f in findings if f["rule"] in ("MISSING_HUMAN_APPROVAL", "DESTRUCTIVE_HINT")],
            },
            {
                "topic": "input constraints and manipulation resistance",
                "relevance": "Unpinned or wildcard input schemas and instruction-like tool text can widen what a tool accepts or influence a model that reads the manifest.",
                "observations": [f for f in findings if f["rule"] in ("UNPINNED_SCHEMA", "WILDCARD_INPUT", "PROMPT_INJECTION_INDICATOR", "HIDDEN_UNICODE")],
            },
        ],
        "records_to_keep_alongside": [
            "the exact manifest file that was audited",
            "the audit report and its SHA-256",
            "the verification receipt",
            "version and update history of the server or plugin",
            "records of human approvals for high-impact tool calls",
        ],
        "notice": EVIDENCE_NOTICE,
    }
    return {"report": report, "receipt": receipt, "evidence": evidence}


def verify_receipt(receipt: Any, manifest: Any | None = None) -> list[str]:
    errors: list[str] = []
    if not isinstance(receipt, dict):
        return ["receipt: must be an object"]
    required = ["schema_version", "receipt_id", "tenant_id", "sequence", "prev_hash", "recorded_at", "event_type", "payload", "payload_sha256", "hash_algorithm", "recordkeeping_note", "scope", "receipt_hash"]
    for k in required:
        if k not in receipt:
            errors.append(f"receipt: missing {k}")
    for k in sorted(set(receipt) - set(required)):
        errors.append(f"receipt: unknown field {json.dumps(k)}")
    if errors:
        return errors
    if receipt["payload_sha256"] != sha256_of(receipt["payload"]):
        errors.append("receipt: payload_sha256 does not match payload")
    body = {k: v for k, v in receipt.items() if k != "receipt_hash"}
    if receipt["receipt_hash"] != sha256_of(body):
        errors.append("receipt: receipt_hash does not match receipt")
    if manifest is not None:
        expected = sha256_of(manifest)
        if not isinstance(receipt["payload"], dict) or receipt["payload"].get("manifest_sha256") != expected:
            errors.append("receipt: manifest_sha256 does not match the manifest")
        else:
            fresh = audit(manifest, receipt["tenant_id"], receipt["recorded_at"])
            if fresh["receipt"]["payload"]["audit_report_sha256"] != receipt["payload"].get("audit_report_sha256"):
                errors.append("receipt: audit_report_sha256 does not match a fresh audit of the manifest")
    return errors


def _write(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mcp_auditor.py", description="Read-only audit of MCP and plugin tool manifests.")
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit")
    a.add_argument("manifest")
    a.add_argument("--out-dir", help="write report.json, receipt.json, and evidence-summary.json here")
    a.add_argument("--tenant", default="audit")
    a.add_argument("--recorded-at", default="1970-01-01T00:00:00Z", help="UTC time written in the receipt; fixed by default so output is deterministic")
    a.add_argument("--fail-on", choices=["high", "medium", "low"], help="exit 1 when a finding of this severity or higher exists")
    v = sub.add_parser("verify-receipt")
    v.add_argument("receipt")
    v.add_argument("--manifest")
    args = ap.parse_args(argv)
    try:
        if args.command == "audit":
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", args.tenant):
                raise AuditError("tenant must match the receipt tenant_id format")
            if not re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", args.recorded_at):
                raise AuditError("recorded-at must be YYYY-MM-DDTHH:MM:SSZ")
            manifest = load_json(args.manifest)
            result = audit(manifest, args.tenant, args.recorded_at)
            if args.out_dir:
                out = Path(args.out_dir)
                out.mkdir(parents=True, exist_ok=True)
                _write(out / "report.json", result["report"])
                _write(out / "receipt.json", result["receipt"])
                _write(out / "evidence-summary.json", result["evidence"])
                print(json.dumps({"written": [str(out / n) for n in ("report.json", "receipt.json", "evidence-summary.json")], "risk_summary": result["report"]["risk_summary"], "receipt_hash": result["receipt"]["receipt_hash"]}, indent=2))
            else:
                print(json.dumps(result, indent=2, ensure_ascii=False))
            if args.fail_on:
                threshold = SEVERITY_ORDER[args.fail_on]
                if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in result["report"]["findings"]):
                    return 1
            return 0
        receipt = load_json(args.receipt)
        manifest = load_json(args.manifest) if args.manifest else None
        errors = verify_receipt(receipt, manifest)
        print(json.dumps({"result": "PASS" if not errors else "FAIL", "errors": errors}, indent=2))
        return 0 if not errors else 1
    except AuditError as exc:
        print(json.dumps({"result": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
