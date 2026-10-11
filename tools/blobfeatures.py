#!/usr/bin/env python3
"""Emit coverage features from a profraw dump, for comparing feature designs.

Three modes, because the choice decides whether the signal is stable across
identical boots:
  fn            one feature per function entered              (what the engine used before)
  all           entry buckets + region buckets                (what the engine uses now)
  region        one feature per region (block counter) taken
  region_bucket one feature per (region, AFL-style hit-count bucket)

The hit-count buckets are AFL's count_class_lookup8. They add resolution AFL
relies on (a loop that runs more times is new coverage), but AFL's target is
deterministic; a boot here is not, so the buckets have to be checked against
two runs of the same program before being trusted.

Usage: python3 blobfeatures.py <blob.raw> [mode] [pattern]
"""
import os
import re
import subprocess
import sys

PROFDATA = os.environ.get("ASTERFUZZ_LLVM_PROFDATA", "/home/ubuntu/af14/llvm-profdata")
LD = os.environ.get("ASTERFUZZ_LD_LIBRARY_PATH", "/home/ubuntu/af14")
PATTERN = "10aster_core2fs"
BLOCKS = re.compile(r"Block counts: \[(.*)\]")


def bucket(c: int) -> int:
    """AFL's count_class_lookup8, applied to a 64-bit counter."""
    if c <= 3:
        return c
    if c <= 7:
        return 4
    if c <= 15:
        return 5
    if c <= 31:
        return 6
    if c <= 127:
        return 7
    return 8


def main() -> None:
    blob = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "region"
    pattern = sys.argv[3] if len(sys.argv) > 3 else PATTERN
    env = dict(os.environ, LD_LIBRARY_PATH=LD)
    out = subprocess.run([PROFDATA, "show", "--all-functions", "--counts", blob],
                         capture_output=True, env=env, text=True,
                         errors="replace").stdout
    cur = None
    in_fs = False
    for line in out.split("\n"):
        if (line.startswith("  ") and line.endswith(":")
                and not line.startswith("  Counters:")
                and not line.startswith("  Functions shown:")):
            cur = line.strip()[:-1]
            in_fs = pattern in cur
        elif in_fs and "Function count:" in line and mode in ("fn", "all"):
            c = int(line.split("Function count:")[1].strip())
            if c > 0:
                print(f"fn:{cur}" if mode == "fn" else f"eb:{cur}:{bucket(c)}")
        elif in_fs and line.lstrip().startswith("Block counts:"):
            m = BLOCKS.search(line)
            if not m:
                continue
            for i, tok in enumerate(m.group(1).split(",")):
                tok = tok.strip()
                if not tok:
                    continue
                c = int(tok)
                if c == 0:
                    continue
                if mode == "region":
                    print(f"rg:{cur}#{i}")
                else:
                    print(f"rb:{cur}#{i}:{bucket(c)}")


if __name__ == "__main__":
    main()
