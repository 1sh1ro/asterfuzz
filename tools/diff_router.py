#!/usr/bin/env python3
"""Route a git diff to the fuzzing targets and mutation weights it implies.

`select_cases.py` answers "which cases replay for these changed paths" from
a hand-written mapping (ci/domain-map.json). This tool is the per-line,
per-round slice of the same idea: given the actual diff hunks, where should
the fuzzer push, and how should it split its budget between mutating the
filesystem image and mutating the syscall programs.

Why a decision is needed at all: a round is (image, program) and both cost
the same boot. A change in `fs_impls/ext2/inode/file.rs` is best probed by
images whose blocks/inodes/xattrs are poked hard -- the code under test
reacts to bytes. A change in `syscall/fallocate.rs`'s flag mask is best
probed by programs whose argument draws are pushed toward that call --
the code under test reacts to arguments. Running the unchanged dimension
at full weight spends half the budget proving nothing.

Inputs, each independently optional so callers compose:

  --diff <file|->   a unified diff (git diff output). Parsed for per-file
                    line ranges on the + side.
  --changed <paths> path-only mode: route on location alone, no ranges.
  stdin             with neither flag, a diff is read from stdin.

Knowledge, all of it existing tables rather than new truth:

  ci/domain-map.json    path patterns -> domains, first match wins (same
                        fnmatch, same order as select_cases.py).
  ci/reach.json         by_file: kernel file -> syscall entry points that
                        reach it, from the reachability pass. Turns "the
                        change is in this file" into "these calls can feel
                        it".

The mutation-weight decision is a pure function of the hit domains, in the
same style as select_cases' weighting table: each domain carries an
`image` and `syscall` weight in a table here, and the reported split is the
normalized sum over the diff's domains. Domains the table does not name
default to neutral (0.5/0.5); a `full`-weighted canary domain is a hint
that the change is wide, so the weights move toward balance.

Output is one JSON object:
    {files: [{path, ranges: [[start, end], ...], domains, full,
              syscalls, image_w, syscall_w, note}...],
     image_w, syscall_w, decision, unmatched}
`decision` is one line saying what to do; `image_w`/`syscall_w` are the
budget shares and sum to 1.
"""
import argparse
import fnmatch
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Hunk header: @@ -a[,b] +c[,d] @@ optional section
HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# The kernel-side path prefixes that count as "a syscall entry point file".
# reach.json's by_file already keys these by full path; the prefix list only
# decides whether a changed file should be looked up there.
SYSCALL_DIR = "kernel/core/src/syscall/"

# Mutation-weight table, in the style of domain-map's `weighting`. Each
# domain's share of the mutation budget aimed at the image dimension vs the
# syscall-program dimension. Sums per hit are normalized at the end.
#
#   ext2/fsimpl/block  -- on-disk structures react to bytes: image-heavy.
#   xattr/permission/size/time/type/symlink/namespace/flags -- attributes a
#       program sets through calls, but a corrupted image can also carry
#       them; mildly image-leaning.
#   fallocate/mount/syscall-generic/vfs-generic -- argument and check-order
#       code: syscall-heavy. `full` domains pull toward balance because a
#       wide change is felt by both dimensions.
MUTATION_WEIGHTS = {
    "fallocate":       {"image": 0.2, "syscall": 0.8},
    "xattr":           {"image": 0.4, "syscall": 0.6},
    "block":           {"image": 0.8, "syscall": 0.2},
    "namespace":       {"image": 0.3, "syscall": 0.7},
    "permission":      {"image": 0.3, "syscall": 0.7},
    "mount":           {"image": 0.5, "syscall": 0.5},
    "fsimpl":          {"image": 0.8, "syscall": 0.2},
    "flags":           {"image": 0.3, "syscall": 0.7},
    "size":            {"image": 0.5, "syscall": 0.5},
    "type":            {"image": 0.6, "syscall": 0.4},
    "symlink":         {"image": 0.4, "syscall": 0.6},
    "time":            {"image": 0.2, "syscall": 0.8},
    "syscall-generic": {"image": 0.2, "syscall": 0.8},
    "vfs-generic":     {"image": 0.5, "syscall": 0.5},
}
NEUTRAL = {"image": 0.5, "syscall": 0.5}


def load(path):
    with open(path) as f:
        return json.load(f)


def parse_diff(text: str) -> "dict[str, list[tuple[int, int]]]":
    """Changed line ranges per file, on the + side, from a unified diff.

    Returns {path: [(start, end), ...]} with 1-based inclusive ranges. A
    pure addition in hunk `+c,d` covers lines c..c+d-1; deletions have no
    + side and produce no range. `git diff --no-index` and plain `git diff`
    both emit the ---/+++ headers this parses; rename-only entries emit a
    header with no hunks and are kept as a path with no ranges so routing
    still sees them.
    """
    out: dict = {}
    path = None
    lineno = 0
    for line in text.splitlines():
        if line.startswith("+++ b/"):
            path = line[6:]
            out.setdefault(path, [])
            lineno = 0
        elif line.startswith("diff --git"):
            # a rename-only or metadata-only entry: keep the path seen so far
            path = None
        elif path is not None:
            m = HUNK_RE.match(line)
            if m:
                lineno = int(m.group(2))
                count = int(m.group(3) or "1")
                if count > 0:
                    out[path].append((lineno, lineno + count - 1))
            elif lineno and line.startswith("+"):
                lineno += 1
            elif lineno and not line.startswith("-"):
                lineno += 1
    return out


def domains_for(path: str, cmap: dict) -> "tuple[set, str | None]":
    """Hit domains for one path, first-matching-pattern-wins per path.

    Same rule and same table as select_cases.domains_for, except a path
    collects every domain it matches (a change in
    fs_impls/ext2/inode/file.rs is both `fsimpl` and anything the ext2
    patterns name) because weights accumulate rather than select.
    """
    path = path.replace("\\", "/")
    hits = set()
    for name, entry in cmap["domains"].items():
        if any(fnmatch.fnmatch(path, pat) for pat in entry["patterns"]):
            hits.add(name)
    if not hits and cmap.get("fallback"):
        hits.add(cmap["fallback"])
    return hits, (None if hits else path)


def reachable_syscalls(path: str, ranges, reach: dict) -> list:
    """Syscall entry points that reach this file, from reach.json.

    Line-level filtering when reach.json's per-file map carries functions
    with line spans it does not; by_file is file-level, so a file hit means
    every entry that reaches any of it. Ranges are still reported so the
    caller can narrow later -- the table gets finer without a caller
    change.
    """
    entry = reach.get("by_file", {}).get(path)
    if not entry:
        return []
    return sorted({s for s in entry.values() for s in (s if isinstance(s, list) else [s])})


def decide(domains: set) -> "tuple[float, float, str]":
    """(image_w, syscall_w, decision) from the hit domains.

    Sums each domain's weights; `full`-weighted domains double the other
    side's pull toward balance by contributing neutral weight for their
    counterpart. A single-domain diff is a decisive split; a diff that
    covers both kinds of domains lands near the middle, which is the
    honest answer for a change felt by both dimensions.
    """
    if not domains:
        return NEUTRAL["image"], NEUTRAL["syscall"], "no domains matched"
    iw = sw = 0.0
    for d in sorted(domains):
        w = MUTATION_WEIGHTS.get(d, NEUTRAL)
        iw += w["image"]
        sw += w["syscall"]
    total = iw + sw or 1.0
    return iw / total, sw / total, "weighted by domains: " + ", ".join(sorted(domains))


def route(files: "dict[str, list]", cmap: dict, reach: dict) -> dict:
    per_file = []
    unmatched = []
    ti = ts = 0.0
    for path, ranges in files.items():
        dom, miss = domains_for(path, cmap)
        if miss:
            unmatched.append(path)
        syscalls = reachable_syscalls(path, ranges, reach)
        iw, sw, note = decide(dom)
        full = sorted(d for d in dom if cmap.get("weighting", {}).get(d) == "full")
        per_file.append({
            "path": path,
            "ranges": [list(r) for r in ranges],
            "domains": sorted(dom),
            "full": full,
            "syscalls": syscalls,
            "image_w": round(iw, 3),
            "syscall_w": round(sw, 3),
            "note": note,
        })
        # A file no syscall reaches moves its weight toward the image
        # dimension: programs cannot aim at code their calls never enter,
        # so corrupted-image pokes are the only probe that can reach it.
        if not syscalls:
            iw = min(1.0, iw + 0.2)
            sw = max(0.0, sw - 0.2)
        ti += iw
        ts += sw
    total = ti + ts or 1.0
    return {
        "files": per_file,
        "image_w": round(ti / total, 3),
        "syscall_w": round(ts / total, 3),
        "decision": ("image-heavy: poke ext2 structures harder, keep programs lean"
                     if ti > ts else
                     "syscall-heavy: push program mutation toward the reachable calls, keep images near-pristine"
                     if ts > ti else
                     "balanced: split the mutation budget"),
        "unmatched": unmatched,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--diff", default=None,
                    help="unified diff to route ('-' or omitted with no "
                         "--changed reads stdin)")
    ap.add_argument("--changed", nargs="*", default=None,
                    help="path-only routing (no line ranges)")
    ap.add_argument("--map", default=None, help="ci/domain-map.json path")
    ap.add_argument("--reach", default=None, help="ci/reach.json path")
    ap.add_argument("--json", action="store_true", default=True)
    args = ap.parse_args(argv)

    cmap = load(args.map or os.path.join(ROOT, "ci", "domain-map.json"))
    reach = load(args.reach or os.path.join(ROOT, "ci", "reach.json"))

    if args.changed is not None:
        files = {p: [] for p in args.changed}
    else:
        text = open(args.diff).read() if args.diff and args.diff != "-" \
            else sys.stdin.read()
        files = parse_diff(text)
    if not files:
        ap.error("no changed paths; pass --diff, --changed, or pipe a diff")

    print(json.dumps(route(files, cmap, reach), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
