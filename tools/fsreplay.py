#!/usr/bin/env python3
"""Measure filesystem coverage alone, by replaying saved minicov blobs.

Why this exists: the engine reports whole-kernel function coverage, and that
number is dominated by the boot path, so it answers a question nobody asked.
Attribution over one boot's profile puts 63% of the covered functions in the
`alloc` crate and `raw_vec`, 13% in `aster_core::fs`, and 0.6% in the syscall
layer. A boot reaches ~35,600 functions before any testcase runs -- page
tables, scheduler, driver probe, initramfs decompression -- so the headline
figure is close to "the kernel booted" and is ~99% identical from boot to
boot. Corpus growth measured against that set is driven by allocator shapes
drifting, not by reaching new filesystem code.

This restricts the same profiles to `aster_core::fs` and replays them in boot
order, which yields the two numbers that matter: how many filesystem functions
the run actually reached, and how many testcases a novelty rule over *those*
functions would have kept.

Symbol attribution is by Rust v0 mangling, where the crate and module path is
literals-in-the-name: `10aster_core2fs` is the crate `aster_core` (10 bytes)
whose module path starts `fs`. Substring matching on bare words like "fs" or
"file" is not usable here -- `4file` matches inside `_5alloc3vec9into_iter`
and `2fs` matches inside generic `core` symbols, which inflates the count by
more than a third. Use the length-prefixed crate form.

Usage:
    python3 tools/fsreplay.py <minicov-dir> [--pattern 10aster_core2fs]
Blobs must be named <boot-number>.raw; ordering is by that number, because
the boot number is what ties a blob to its position in the run.
"""
import argparse
import glob
import os
import re
import subprocess
import sys

DEFAULT_PATTERN = "10aster_core2fs"
DEFAULT_PROFDATA = "/home/ubuntu/af14/llvm-profdata"
DEFAULT_LD = "/home/ubuntu/af14"


def covered_names(profdata, ld_path, blob, binary):
    """Names of functions with a non-zero entry count in one profile.

    `Function count` is LLVM's entry count for the function: zero means the
    function was instrumented but never entered. `--all-functions` is what
    makes the zero rows appear at all, which is why the denominator is
    available as well as the numerator.
    """
    env = dict(os.environ, LD_LIBRARY_PATH=ld_path)
    out = subprocess.run([profdata, "show", "--all-functions", "--counts", blob],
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
                if int(l.split("Function count:")[1].strip()) > 0:
                    if binary is None or binary in cur:
                        yield cur
                cur = None


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("minicov_dir")
    ap.add_argument("--pattern", default=DEFAULT_PATTERN,
                    help="length-prefixed crate/module prefix to keep")
    ap.add_argument("--profdata", default=DEFAULT_PROFDATA)
    ap.add_argument("--ld-path", default=DEFAULT_LD)
    ap.add_argument("--stride", type=int, default=1,
                    help="print a progress row every N boots")
    a = ap.parse_args()

    blobs = sorted(glob.glob(os.path.join(a.minicov_dir, "*.raw")),
                   key=lambda p: int(re.search(r"(\d+)", os.path.basename(p)).group(1)))
    if not blobs:
        sys.exit("no *.raw in %s" % a.minicov_dir)

    seen = set()
    kept = 0
    print("boot   fs_single  fs_union  gained  would_keep")
    for i, b in enumerate(blobs, 1):
        fs = set(covered_names(a.profdata, a.ld_path, b, a.pattern))
        before = len(seen)
        seen |= fs
        gained = len(seen) - before
        if gained:
            kept += 1
        if i % a.stride == 0 or gained:
            print("%-6d %-10d %-9d %-7d %s"
                  % (i, len(fs), len(seen), gained, "KEEP" if gained else "-"),
                  flush=True)

    print()
    print("boots                       : %d" % len(blobs))
    print("filesystem coverage (union) : %d" % len(seen))
    print("testcases a fs-only rule    : %d kept" % kept)


if __name__ == "__main__":
    main()
