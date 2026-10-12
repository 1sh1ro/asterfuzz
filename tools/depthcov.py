#!/usr/bin/env python3
"""Per-file line coverage for the depth targets, from `llvm-cov report` output.

Usage: python3 depthcov.py <report.txt> [<report2.txt> ...]

Prints each report's four depth-target files plus the ext2 and fs-module
aggregates. The report's columns (13, whitespace separated): Filename Regions
MissedRegions Cover% Functions MissedFn Executed% Lines MissedLines Cover%
Branches MissedBranches Cover%.
"""
import sys

TARGETS = (
    "inode/block_manager/block_ptr_tree.rs",
    "inode/dir/mod.rs",
    "fs_impls/ext2/xattr.rs",
    "fs_impls/ext2/fs.rs",
)


def main():
    for path in sys.argv[1:]:
        print("===", path)
        agg = {}
        for ln in open(path, encoding="utf-8", errors="replace"):
            f = ln.split()
            if len(f) < 13 or not f[0].startswith("asterinas/"):
                continue
            try:
                lines, missed, cov = int(f[7]), int(f[8]), f[9]
            except ValueError:
                continue
            for t in TARGETS:
                if f[0].endswith(t):
                    print("  %-44s lines=%-5d missed=%-5d cover=%s"
                          % (t, lines, missed, cov))
            if "fs/fs_impls/ext2/" in f[0]:
                a = agg.setdefault("ext2", [0, 0, 0])
                a[0] += lines
                a[1] += missed
            if "/core/src/fs/" in f[0]:
                a = agg.setdefault("fs-module", [0, 0, 0])
                a[0] += lines
                a[1] += missed
        for k, (l, m, _) in agg.items():
            print("  [%-9s] lines=%-6d missed=%-6d cover=%.1f%%"
                  % (k, l, m, 100.0 * (l - m) / l if l else 0))


if __name__ == "__main__":
    main()
