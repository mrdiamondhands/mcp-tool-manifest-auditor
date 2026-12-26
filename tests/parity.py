"""Cross-language parity: Python and Node audit output must be byte-for-byte identical."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    failures = 0
    files = sorted((ROOT / "examples").glob("*.json"))
    for f in files:
        a = subprocess.run([sys.executable, str(ROOT / "cli" / "mcp_auditor.py"), "audit", str(f)], capture_output=True)
        b = subprocess.run(["node", str(ROOT / "cli" / "mcp-auditor.mjs"), "audit", str(f)], capture_output=True)
        if a.returncode != b.returncode or a.stdout != b.stdout:
            failures += 1
            print(f"MISMATCH {f.name}")
    print(f"parity {'PASS' if failures == 0 else 'FAIL'}: {len(files)} example manifests")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
