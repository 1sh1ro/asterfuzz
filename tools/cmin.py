#!/usr/bin/env python3
"""Pick the smallest set of seeds that still covers every feature.

Nightly distillation is otherwise a judgement call: someone reads the queue,
keeps what still looks distinct, and Tier 0 replays whatever that produced. But
the distilled set is a per-commit cost and its coverage is the regression gate,
so both want the same object -- the smallest subset covering the union -- and a
judgement call is not it.

That is a set-cover problem, solved here in the only order that is honest:

* a feature reached by exactly one seed forces that seed in. There is no
  choice to make, and a greedy pass could otherwise spend a seed to reach it
  and then need this one anyway;
* the rest is greedy, largest uncovered count first, ties broken by seed name
  so two runs over the same matrix agree;
* the result is checked against the union before it is reported. A minimizer
  that quietly drops coverage is a gate that quietly stops gating, which is
  worse than carrying a few redundant seeds.

Features are compared as opaque strings. The engine hashes them to u64 for its
own novelty rule, but `DefaultHasher` is not stable across Rust versions, so
anything written down has to be the pre-hash form (`blobfeatures.py` emits it).

Input is one file per seed, `<tag>.feats`, with whitespace-separated features.

Usage:
    tools/cmin.py --features <dir> [--list] [--json]
    tools/cmin.py --features <dir> --queue <corpus> --apply <dir>
"""
import argparse
import json
import os
import shutil
import sys


def load_features(features_dir: str) -> dict:
    """Read every `<tag>.feats` in `features_dir` into a tag -> feature set map."""
    matrix = {}
    for name in sorted(os.listdir(features_dir)):
        if not name.endswith(".feats"):
            continue
        path = os.path.join(features_dir, name)
        with open(path, encoding="utf-8", errors="replace") as fh:
            matrix[name[: -len(".feats")]] = set(fh.read().split())
    return matrix


def minimize(matrix: dict, always=()) -> dict:
    """Return the kept tags plus a report; never drops a feature silently."""
    if not matrix:
        raise ValueError("no seeds to minimize")

    always = {t for t in always}
    unknown = always - set(matrix)
    if unknown:
        raise ValueError("--always names unknown seeds: %s" % ", ".join(sorted(unknown)))

    owners = {}
    for tag, feats in matrix.items():
        for f in feats:
            owners.setdefault(f, []).append(tag)
    universe = set(owners)
    empty = sorted(t for t, f in matrix.items() if not f)

    forced = {tags[0] for tags in owners.values() if len(tags) == 1}
    kept = forced | (always & set(matrix))
    covered = set().union(*(matrix[t] for t in kept)) if kept else set()

    greedy = []
    while True:
        remaining = universe - covered
        if not remaining:
            break
        best, best_gain = None, 0
        for tag in sorted(matrix):
            if tag in kept:
                continue
            gain = len(matrix[tag] & remaining)
            if gain > best_gain:  # sorted order breaks ties, so this is stable
                best, best_gain = tag, gain
        if best is None:
            # Only reachable if a feature has no owner, which cannot happen
            # because `universe` is built from the owners themselves.
            raise AssertionError("uncovered features with no candidate seed")
        kept.add(best)
        greedy.append(best)
        covered |= matrix[best]

    lost = universe - covered
    if lost:
        raise AssertionError("minimization lost %d features" % len(lost))

    return {
        "seeds_in": len(matrix),
        "seeds_kept": len(kept),
        "features_total": len(universe),
        "features_kept": len(covered),
        "features_lost": 0,
        "empty_seeds": empty,
        "forced_seeds": sorted(forced),
        "always_seeds": sorted(always & set(matrix)),
        "greedy_seeds": greedy,
        "kept": sorted(kept),
    }


def _seed_files(name: str, tag: str) -> bool:
    """Whether `name` belongs to seed `tag`.

    The corpus writes a seed as `<tag>.prog`, `<tag>.txt` and `<tag>_meta.json`
    -- note the underscore on the metadata file, so splitting on the last dot
    silently drops it.
    """
    return (name == tag
            or name.startswith(tag + ".")
            or name.startswith(tag + "_"))


def apply_selection(kept, queue_dir: str, out_dir: str) -> int:
    """Copy each kept seed's files from `queue_dir` into `out_dir`."""
    os.makedirs(out_dir, exist_ok=True)
    copied = 0
    for tag in kept:
        for name in sorted(os.listdir(queue_dir)):
            if not _seed_files(name, tag):
                continue
            shutil.copyfile(os.path.join(queue_dir, name),
                            os.path.join(out_dir, name))
            copied += 1
    return copied


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--features", required=True, help="directory of <tag>.feats")
    ap.add_argument("--always", default="", help="comma-separated tags to keep")
    ap.add_argument("--queue", help="corpus directory, needed with --apply")
    ap.add_argument("--apply", help="copy the kept seeds here")
    ap.add_argument("--list", action="store_true", help="print kept tags, one per line")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    args = ap.parse_args()

    matrix = load_features(args.features)
    if not matrix:
        print("cmin: no *.feats in %s" % args.features, file=sys.stderr)
        return 2

    always = [t for t in args.always.split(",") if t]
    try:
        report = minimize(matrix, always)
    except ValueError as err:
        print("cmin: %s" % err, file=sys.stderr)
        return 2

    if args.apply:
        if not args.queue:
            print("cmin: --apply needs --queue", file=sys.stderr)
            return 2
        report["files_copied"] = apply_selection(report["kept"], args.queue, args.apply)

    if args.list:
        for tag in report["kept"]:
            print(tag)
    elif args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("seeds %d -> %d (%d forced, %d greedy), features %d/%d"
              % (report["seeds_in"], report["seeds_kept"],
                 len(report["forced_seeds"]), len(report["greedy_seeds"]),
                 report["features_kept"], report["features_total"]))
        if report["empty_seeds"]:
            print("dropped %d seed(s) with no features: %s"
                  % (len(report["empty_seeds"]), ", ".join(report["empty_seeds"])))
        if args.apply:
            print("copied %d file(s) to %s" % (report["files_copied"], args.apply))
    return 0


if __name__ == "__main__":
    sys.exit(main())
