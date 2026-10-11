#!/usr/bin/env python3
"""Summarize an `llvm-cov report` table: FS module, per subsystem, reachable split.

Usage: python3 linecov.py <report.txt> [<report2.txt> ...]

The report's columns (13, whitespace separated; filenames carry no spaces):
Filename Regions MissedRegions Cover% Functions MissedFn Executed% Lines
MissedLines Cover% Branches MissedBranches Cover%

"Unreachable" is the set this harness cannot exercise by construction: filesystems
nothing mounts (no image, no mount call) and `pipe` (no pipe syscall template).
"""
import re
import sys

FS = "core/src/fs/"
UNREACHABLE = re.compile(
    r"core/src/fs/(fs_impls/(exfat|virtiofs|overlayfs|devpts|configfs)/|pipe/|rootfs\.rs)")

FIELDS = ("regions", "missed_regions", "cover_r", "functions", "missed_fn",
          "exec_r", "lines", "missed_lines", "cover_l", "branches",
          "missed_br", "cover_b")


def rows(path):
    for ln in open(path, encoding="utf-8", errors="replace"):
        f = ln.split()
        if len(f) < 13 or not f[0].startswith("asterinas/"):
            continue
        try:
            vals = [int(f[1]), int(f[2]), f[3], int(f[4]), int(f[5]), f[6],
                    int(f[7]), int(f[8]), f[9], int(f[10]), int(f[11]), f[12]]
        except ValueError:
            continue
        yield f[0], dict(zip(FIELDS, vals))


def agg(rs):
    t = {"regions": 0, "missed_regions": 0, "lines": 0, "missed_lines": 0,
         "functions": 0, "missed_fn": 0, "files": 0}
    for _, r in rs:
        t["files"] += 1
        for k in ("regions", "missed_regions", "lines", "missed_lines", "functions", "missed_fn"):
            t[k] += r[k]
    return t


def show(label, t):
    rc = 100.0 * (t["regions"] - t["missed_regions"]) / t["regions"] if t["regions"] else 0
    lc = 100.0 * (t["lines"] - t["missed_lines"]) / t["lines"] if t["lines"] else 0
    print("%-26s files=%-4d regions=%-7d region_cover=%5.1f%%  lines=%-6d line_cover=%5.1f%%"
          % (label, t["files"], t["regions"], rc, t["lines"], lc))


def main():
    for path in sys.argv[1:]:
        fs = [r for r in rows(path) if FS in r[0]]
        print("=== %s ===" % path)
        show("FS module (all)", agg(fs))
        show("  unreachable subset", agg([r for r in fs if UNREACHABLE.search(r[0])]))
        show("  reachable subset", agg([r for r in fs if not UNREACHABLE.search(r[0])]))
        per = {}
        for name, r in fs:
            sub = name.split(FS, 1)[1]
            parts = sub.split("/")
            key = "fs_impls/" + parts[1] if parts[0] == "fs_impls" else parts[0]
            per.setdefault(key, []).append((name, r))
        print("  --- by subsystem ---")
        for key, rs in sorted(per.items(), key=lambda kv: -agg(kv[1])["lines"]):
            show("  " + key, agg(rs))
        print()


if __name__ == "__main__":
    main()
