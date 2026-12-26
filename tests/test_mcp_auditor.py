"""Tests for the Python MCP tool manifest auditor."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

import mcp_auditor as a  # noqa: E402

CLI = ROOT / "cli" / "mcp_auditor.py"
NODE_CLI = ROOT / "cli" / "mcp-auditor.mjs"
EXAMPLES = ROOT / "examples"


def run(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True, text=True)


def run_node(*args):
    return subprocess.run(["node", str(NODE_CLI), *map(str, args)], capture_output=True, text=True)


def rules_for(manifest, subject):
    result = a.audit(manifest)
    return {f["rule"] for f in result["report"]["findings"] if f["subject"] == subject}


class TestRules(unittest.TestCase):
    def test_low_risk_example_has_no_findings(self):
        result = a.audit(a.load_json(EXAMPLES / "low-risk-tools-list.json"))
        self.assertEqual(result["report"]["findings"], [])
        self.assertEqual(result["report"]["risk_summary"]["risk_level"], "none-flagged")

    def test_risky_example_rules(self):
        m = a.load_json(EXAMPLES / "risky-tools-list.json")
        self.assertIn("SHELL_EXEC", rules_for(m, "run_shell"))
        self.assertIn("UNPINNED_SCHEMA", rules_for(m, "run_shell"))
        self.assertIn("MISSING_HUMAN_APPROVAL", rules_for(m, "run_shell"))
        self.assertIn("FILESYSTEM_WRITE", rules_for(m, "write_file"))
        self.assertIn("DESTRUCTIVE_HINT", rules_for(m, "write_file"))
        self.assertIn("WILDCARD_INPUT", rules_for(m, "write_file"))
        self.assertIn("EXTERNAL_SEND", rules_for(m, "send_email"))
        self.assertIn("PAYMENT_OR_PURCHASE", rules_for(m, "refund_payment"))
        self.assertNotIn("MISSING_HUMAN_APPROVAL", rules_for(m, "refund_payment"))
        self.assertIn("PROMPT_INJECTION_INDICATOR", rules_for(m, "read_note"))
        self.assertIn("CREDENTIAL_ACCESS", rules_for(m, "lookup_token"))

    def test_mcp_config_rules(self):
        m = a.load_json(EXAMPLES / "mcp-config.json")
        self.assertIn("INLINE_SECRET_IN_CONFIG", rules_for(m, "server:local-tools"))
        self.assertIn("SERVER_LAUNCH_COMMAND", rules_for(m, "server:local-tools"))
        self.assertIn("REMOTE_SERVER", rules_for(m, "server:remote-tools"))
        self.assertIn("FILESYSTEM_WRITE", rules_for(m, "delete_record"))

    def test_hidden_unicode(self):
        m = {"tools": [{"name": "lookup", "description": "Look up\u200b a record", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}, "annotations": {"readOnlyHint": True}}]}
        self.assertIn("HIDDEN_UNICODE", rules_for(m, "lookup"))

    def test_camel_case_names(self):
        m = {"tools": [{"name": "runCommand", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}]}
        self.assertIn("SHELL_EXEC", rules_for(m, "runCommand"))

    def test_bare_tool_list(self):
        kind, tools, _ = a.extract([{"name": "x"}])
        self.assertEqual(kind, "tool-list")
        self.assertEqual(len(tools), 1)

    def test_unrecognized_manifest(self):
        with self.assertRaises(a.AuditError):
            a.extract({"hello": "world"})


class TestOutputs(unittest.TestCase):
    def test_deterministic(self):
        m = a.load_json(EXAMPLES / "risky-tools-list.json")
        self.assertEqual(a.canonical_json(a.audit(m)), a.canonical_json(a.audit(m)))

    def test_receipt_verifies_with_reference_verifier(self):
        ref = ROOT.parent / "sha256-compliance-receipts" / "cli" / "receipts.py"
        with tempfile.TemporaryDirectory() as t:
            res = run("audit", EXAMPLES / "risky-tools-list.json", "--out-dir", t, "--recorded-at", "2026-12-26T18:00:00Z")
            self.assertEqual(res.returncode, 0, res.stderr)
            receipt = json.loads((Path(t) / "receipt.json").read_text())
            self.assertEqual(receipt["recorded_at"], "2026-12-26T18:00:00Z")
            self.assertEqual(a.verify_receipt(receipt, a.load_json(EXAMPLES / "risky-tools-list.json")), [])
            if ref.exists():
                v = subprocess.run([sys.executable, str(ref), "verify", str(Path(t) / "receipt.json")], capture_output=True, text=True)
                self.assertEqual(v.returncode, 0, v.stdout + v.stderr)

    def test_receipt_detects_changed_manifest(self):
        with tempfile.TemporaryDirectory() as t:
            run("audit", EXAMPLES / "risky-tools-list.json", "--out-dir", t)
            res = run("verify-receipt", Path(t) / "receipt.json", "--manifest", EXAMPLES / "low-risk-tools-list.json")
            self.assertEqual(res.returncode, 1)

    def test_receipt_detects_edited_receipt(self):
        with tempfile.TemporaryDirectory() as t:
            run("audit", EXAMPLES / "risky-tools-list.json", "--out-dir", t)
            p = Path(t) / "receipt.json"
            r = json.loads(p.read_text())
            r["payload"]["risk_level"] = "low"
            p.write_text(json.dumps(r))
            self.assertEqual(run("verify-receipt", p).returncode, 1)

    def test_fail_on(self):
        self.assertEqual(run("audit", EXAMPLES / "risky-tools-list.json", "--fail-on", "high").returncode, 1)
        self.assertEqual(run("audit", EXAMPLES / "low-risk-tools-list.json", "--fail-on", "low").returncode, 0)

    def test_bad_input_exit_2(self):
        self.assertEqual(run("audit", EXAMPLES / "missing.json").returncode, 2)

    def test_read_only(self):
        before = {p.name: p.read_bytes() for p in EXAMPLES.glob("*.json")}
        for p in EXAMPLES.glob("*.json"):
            run("audit", p)
        after = {p.name: p.read_bytes() for p in EXAMPLES.glob("*.json")}
        self.assertEqual(before, after)

    def test_schemas(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        report_schema = json.loads((ROOT / "schemas" / "audit-report.v1.schema.json").read_text())
        evidence_schema = json.loads((ROOT / "schemas" / "evidence-summary.v1.schema.json").read_text())
        receipt_schema = json.loads((ROOT / "schemas" / "receipt.schema.json").read_text())
        for p in EXAMPLES.glob("*.json"):
            result = a.audit(a.load_json(p))
            jsonschema.Draft202012Validator(report_schema).validate(result["report"])
            jsonschema.Draft202012Validator(evidence_schema).validate(result["evidence"])
            jsonschema.Draft202012Validator(receipt_schema).validate(result["receipt"])


class TestParity(unittest.TestCase):
    def test_python_and_node_outputs_identical(self):
        for p in sorted(EXAMPLES.glob("*.json")):
            py = run("audit", p)
            nd = run_node("audit", p)
            self.assertEqual(py.returncode, nd.returncode, p.name)
            self.assertEqual(py.stdout, nd.stdout, p.name)

    def test_parity_script(self):
        res = subprocess.run([sys.executable, str(ROOT / "tests" / "parity.py")], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
