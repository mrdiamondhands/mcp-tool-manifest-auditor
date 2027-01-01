#!/usr/bin/env python3
"""Fail if a copied receipt schema or PQC sidecar spec differs from the canonical source.

Reusable by other Hi Vibes repos that vendor schemas/SOURCE.json:
  python scripts/check_schema_drift.py
  python scripts/check_schema_drift.py --root /path/to/repo
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "hi-vibes-schema-drift"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def check_drift(root: Path, source_path: Path, skip_fetch: bool = False) -> list[str]:
    errors: list[str] = []
    source = json.loads(source_path.read_text(encoding="utf-8"))
    for item in source["files"]:
        path = root / item["path"]
        if not path.is_file():
            errors.append(f"missing vendored file: {item['path']}")
            continue
        local = path.read_bytes()
        local_hash = sha256_bytes(local)
        if local_hash != item["sha256"]:
            errors.append(
                f"{item['path']} SHA-256 is {local_hash}, SOURCE.json records {item['sha256']}"
            )
        if skip_fetch:
            continue
        try:
            remote = fetch(item["canonical_url"])
        except (urllib.error.URLError, TimeoutError) as exc:
            errors.append(f"could not fetch canonical {item['canonical_url']}: {exc}")
            continue
        remote_hash = sha256_bytes(remote)
        if remote != local:
            errors.append(
                f"{item['path']} drifted from {item['canonical_url']} "
                f"(local {local_hash}, canonical {remote_hash})"
            )
        else:
            print(f"OK {item['path']} matches {item['source_repo']} ({local_hash})")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--source", default="schemas/SOURCE.json")
    parser.add_argument(
        "--skip-fetch",
        action="store_true",
        help="Compare only against SOURCE.json hashes. CI should fetch the canonical files.",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    source_path = Path(args.source)
    if not source_path.is_absolute():
        source_path = root / source_path
    if not source_path.is_file():
        print(f"::error::SOURCE.json not found: {source_path}", file=sys.stderr)
        return 1
    errors = check_drift(root, source_path, skip_fetch=args.skip_fetch)
    if errors:
        for error in errors:
            print(f"::error::{error}", file=sys.stderr)
        return 1
    print("Vendored receipt schemas and sidecar spec match the canonical copies.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
