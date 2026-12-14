#!/usr/bin/env python3
"""Compile and run the ML-KEM harness against a local liboqs build.

Usage: python3 scripts/run_harness.py [tamper_trials_per_position_mask]
liboqs location: $LIBOQS_DIR, else scripts/vendor/liboqs/build (CI),
else ~/_oqs. If none exists, prints UNMEASURED and exits 2 — results
are never fabricated without the library.
"""
import os
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_liboqs():
    candidates = []
    if os.environ.get("LIBOQS_DIR"):
        candidates.append(os.environ["LIBOQS_DIR"])
    candidates.append(os.path.join(ROOT, "scripts", "vendor", "liboqs", "build"))
    candidates.append(os.path.expanduser("~/_oqs"))
    for cand in candidates:
        inc = os.path.join(cand, "include", "oqs", "oqs.h")
        lib_a = os.path.join(cand, "lib", "liboqs.a")
        lib_so = os.path.join(cand, "lib", "liboqs.so")
        if os.path.exists(inc) and (os.path.exists(lib_a) or os.path.exists(lib_so)):
            return cand, lib_a if os.path.exists(lib_a) else lib_so
    return None, None


def main():
    tamper = sys.argv[1] if len(sys.argv) > 1 else "100"
    print(f"date_utc: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print(f"platform: {platform.platform()}")
    print(f"machine: {platform.machine()}")
    print(f"python: {platform.python_version()}")
    cc = subprocess.run(["cc", "--version"], capture_output=True, text=True)
    print(f"cc: {cc.stdout.splitlines()[0] if cc.stdout else 'unknown'}")
    base, lib = find_liboqs()
    if base is None:
        print("UNMEASURED: no local liboqs build found "
              "(set LIBOQS_DIR or build scripts/vendor/liboqs)")
        return 2
    print("liboqs_build: present")
    print("compile_cmd: cc -O3 -Wall -Wextra -I<liboqs>/include "
          "mlkem_harness.c <liboqs>/lib/liboqs.a -lcrypto -lm -o mlkem_harness")
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, "mlkem_harness")
        build = subprocess.run(
            ["cc", "-O3", "-Wall", "-Wextra", f"-I{base}/include",
             os.path.join(ROOT, "scripts", "mlkem_harness.c"), lib,
             "-lcrypto", "-lm", "-o", exe],
            capture_output=True, text=True)
        if build.returncode != 0:
            print(build.stdout)
            print(build.stderr, file=sys.stderr)
            print("COMPILE: FAIL")
            return 1
        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = os.path.join(base, "lib")
        run = subprocess.run([exe, tamper], capture_output=True, text=True, env=env)
        sys.stdout.write(run.stdout)
        sys.stderr.write(run.stderr)
        return run.returncode


if __name__ == "__main__":
    sys.exit(main())
