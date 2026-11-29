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

# The nightly toolchain that built the coverage kernel carries its own
# llvm-profdata; the af14 dir these defaulted to is gone. Same env names the
# engine uses, so one variable drives both sides.
PROFDATA = os.environ.get(
    "ASTERFUZZ_LLVM_PROFDATA",
    os.path.expanduser("~/.rustup/toolchains/"
                       "nightly-2026-07-21-x86_64-unknown-linux-gnu/lib/"
                       "rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"))
LD = os.environ.get(
    "ASTERFUZZ_LD_LIBRARY_PATH",
    os.path.expanduser("~/.rustup/toolchains/"
                       "nightly-2026-07-21-x86_64-unknown-linux-gnu/lib"))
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


def features(blob: str, mode: str = "all", pattern: str = None) -> set:
    """The set of feature strings `main()` would print, computed in-process.

    Same parsing, same bucketing, same prefix vocabulary as the CLI -- the
    oracle's Feedback imports this rather than shelling out, so the engine's
    rule and the driver's rule cannot drift apart. `pattern` defaults to the
    module's PATTERN (the fs filter the runs use); pass a wider string or
    None-shaped pattern to widen the net.
    """
    if pattern is None:
        pattern = PATTERN
    env = dict(os.environ, LD_LIBRARY_PATH=LD)
    out = subprocess.run([PROFDATA, "show", "--all-functions", "--counts",
                          blob],
                         capture_output=True, env=env, text=True,
                         errors="replace").stdout
    cur = None
    in_fs = False
    feats = set()
    for line in out.split("\n"):
        if (line.startswith("  ") and line.endswith(":")
                and not line.startswith("  Counters:")
                and not line.startswith("  Functions shown:")):
            cur = line.strip()[:-1]
            in_fs = pattern in cur
        elif in_fs and "Function count:" in line and mode in ("fn", "all"):
            c = int(line.split("Function count:")[1].strip())
            if c > 0:
                feats.add(f"fn:{cur}" if mode == "fn" else
                          f"eb:{cur}:{bucket(c)}")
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
                    feats.add(f"rg:{cur}#{i}")
                else:
                    feats.add(f"rb:{cur}#{i}:{bucket(c)}")
    return feats


def main() -> None:
    blob = sys.argv[1]
    mode = sys.argv[2] if len(sys.argv) > 2 else "region"
    pattern = sys.argv[3] if len(sys.argv) > 3 else PATTERN
    for f in sorted(features(blob, mode, pattern)):
        print(f)


if __name__ == "__main__":
    main()
