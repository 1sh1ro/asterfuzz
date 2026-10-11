#!/usr/bin/env python3
"""Print the fs function names a profraw blob covered, one per line.

Same parsing as tools/fsreplay.py, but emitting the names so several boots can
be unioned/differenced outside the engine (calibration of candidate images).

Usage: python3 blobnames.py <blob.raw> [pattern]
"""
import os
import subprocess
import sys

PROFDATA = os.environ.get("ASTERFUZZ_LLVM_PROFDATA", "/home/ubuntu/af14/llvm-profdata")
LD = os.environ.get("ASTERFUZZ_LD_LIBRARY_PATH", "/home/ubuntu/af14")


def main() -> None:
    blob = sys.argv[1]
    pattern = sys.argv[2] if len(sys.argv) > 2 else "10aster_core2fs"
    env = dict(os.environ, LD_LIBRARY_PATH=LD)
    out = subprocess.run([PROFDATA, "show", "--all-functions", "--counts", blob],
                         capture_output=True, env=env, text=True,
                         errors="replace").stdout
    cur = None
    for line in out.split("\n"):
        l = line.rstrip()
        if (l.startswith("  ") and l.endswith(":")
                and not l.startswith("  Counters:")
                and not l.startswith("  Functions shown:")):
            cur = l.strip()[:-1]
        elif "Function count:" in l:
            if cur is not None:
                if int(l.split("Function count:")[1].strip()) > 0 and pattern in cur:
                    print(cur)
                cur = None


if __name__ == "__main__":
    main()
