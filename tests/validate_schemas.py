"""Validate audit outputs against the output schemas (requires jsonschema)."""
import json
import sys
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))
import mcp_auditor as a  # noqa: E402

schemas = {n: json.loads((ROOT / "schemas" / n).read_text()) for n in ("audit-report.v1.schema.json", "evidence-summary.v1.schema.json", "receipt.schema.json")}
for s in schemas.values():
    jsonschema.Draft202012Validator.check_schema(s)
failures = 0
for f in sorted((ROOT / "examples").glob("*.json")):
    result = a.audit(a.load_json(f))
    for key, name in (("report", "audit-report.v1.schema.json"), ("evidence", "evidence-summary.v1.schema.json"), ("receipt", "receipt.schema.json")):
        errors = list(jsonschema.Draft202012Validator(schemas[name]).iter_errors(result[key]))
        failures += len(errors)
        print(f"{f.name} {key}: {'valid' if not errors else 'INVALID: ' + errors[0].message}")
print("schema validation", "PASS" if failures == 0 else "FAIL")
sys.exit(0 if failures == 0 else 1)
