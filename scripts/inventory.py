#!/usr/bin/env python3
"""Inventory ML-KEM-relevant surface of a pinned postfiatd checkout.

Usage: python3 scripts/inventory.py <checkout>
Deterministic output: sorted hits, no timestamps, no absolute paths,
no file counts (untracked local files must not change the output).
Skips .git and build directories.
"""
import os
import re
import subprocess
import sys

PATTERNS = {
    "mlkem": re.compile(r"ml-?kem|kyber", re.I),
    "liboqs": re.compile(r"liboqs|open-quantum-safe", re.I),
    "lattice": re.compile(r"lattice", re.I),
    "encapsulat": re.compile(r"encapsulat", re.I),
}
SKIP_DIRS = {".git", "build", "__pycache__"}
TEXT_EXT = {".h", ".hpp", ".cpp", ".c", ".cc", ".md", ".txt", ".py",
            ".cmake", ".json", ".yml", ".yaml", ".toml", ".proto"}


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if os.path.splitext(name)[1] in TEXT_EXT or name == "CMakeLists.txt":
                yield os.path.join(dirpath, name)


def main():
    if len(sys.argv) != 2:
        print("usage: inventory.py <checkout>", file=sys.stderr)
        return 2
    root = sys.argv[1]
    head = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"],
                          capture_output=True, text=True)
    print(f"postfiatd_head: {head.stdout.strip() if head.returncode == 0 else 'UNKNOWN'}")
    hits = {k: [] for k in PATTERNS}
    for path in iter_files(root):
        rel = os.path.relpath(path, root)
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                for lineno, line in enumerate(fh, 1):
                    for key, pat in PATTERNS.items():
                        if pat.search(line):
                            hits[key].append(f"{rel}:{lineno}:{line.strip()[:120]}")
        except OSError:
            continue
    for key in PATTERNS:
        print(f"{key}_term_hits: {len(hits[key])}")
        for hit in hits[key][:20]:
            print(f"  hit: {hit}")
        print(f"{key}_term_present: {'YES' if hits[key] else 'NO'}")

    def show(rel, start, end, label):
        print(f"{label}:")
        try:
            lines = open(os.path.join(root, rel), encoding="utf-8",
                         errors="ignore").read().splitlines()
            for i in range(start - 1, min(end, len(lines))):
                print(f"  {rel}:{i + 1}:{lines[i].strip()}")
        except OSError:
            print(f"  {rel}: MISSING")

    show("include/xrpl/protocol/KeyType.h", 28, 31, "keytype_enum")
    show("include/xrpl/protocol/PublicKey.h", 63, 66, "publickey_size")
    show("CMakeLists.txt", 98, 100, "crypto_subdirectories")
    print("INVENTORY: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
