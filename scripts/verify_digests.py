#!/usr/bin/env python3
"""Verify SHA256SUMS and print the primary digest (full 64-char hex).

Primary digest = SHA-256 of the SHA256SUMS file itself.
Run from the pack root: python3 scripts/verify_digests.py
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    sums_path = os.path.join(ROOT, "SHA256SUMS")
    mismatches = 0
    with open(sums_path, encoding="utf-8") as fh:
        entries = [line.split("  ", 1) for line in fh.read().splitlines() if line]
    for expected, rel in entries:
        rel = rel.strip()
        try:
            data = open(os.path.join(ROOT, rel), "rb").read()
            actual = hashlib.sha256(data).hexdigest()
        except OSError:
            actual = "MISSING"
        ok = actual == expected
        mismatches += 0 if ok else 1
        print(f"{'OK' if ok else 'MISMATCH'} {actual}  {rel}")
    primary = hashlib.sha256(open(sums_path, "rb").read()).hexdigest()
    print(f"PRIMARY_DIGEST sha256(SHA256SUMS)={primary}")
    manifest = json.load(open(os.path.join(ROOT, "manifest.json"), encoding="utf-8"))
    match = manifest.get("primary_digest") == primary
    print(f"manifest_primary_digest_match: {'YES' if match else 'NO'}")
    print(f"SUMMARY mismatches={mismatches}")
    return 0 if mismatches == 0 and match else 1


if __name__ == "__main__":
    sys.exit(main())
