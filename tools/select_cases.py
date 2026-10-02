"""Choose which canary cases to replay, given a set of changed kernel paths.

Running all 35 cases costs about 201 s of QEMU boots, which is fine nightly and
too expensive on every pull request. Running none of them detects nothing. So
the selection is driven by *where the change is*: `ci/domain-map.json` maps
kernel paths to case domains, and this turns that into a list of case ids.

Three rules, and the third is the one that makes the other two honest:

* A changed path is matched against each domain's patterns in file order, first
  match wins. Order matters -- `syscall/fallocate.rs` has to reach the fallocate
  rule, not the catch-all syscall rule below it.
* Domains in `always` are always selected, because they hold the probes for
  confirmed bugs.
* A domain weighted `full` is not trusted, so its presence selects the whole
  canary. That is the honest answer for the VFS-to-filesystem boundary and for
  the syscall dispatch table, where one changed line is felt by every case at
  once and a partial selection would quietly prove nothing.

Input is a list of paths, one per line, from stdin or from `--changed`. The
kernel is a different repository from this one, so there is no local `git diff`
to read; the caller passes the paths.

    tools/select_cases.py --changed kernel/core/src/syscall/fallocate.rs
    git diff --name-only main... | tools/select_cases.py

Prints one case id per line, so it composes with `canary.py --only`.
"""
import argparse
import fnmatch
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_map(path=None):
    with open(path or os.path.join(ROOT, "ci", "domain-map.json")) as f:
        return json.load(f)


def load_manifest(path=None):
    with open(path or os.path.join(ROOT, "canary", "manifest.json")) as f:
        return json.load(f)


def domains_for(paths, cmap):
    """The kernel domains a set of changed paths falls into, in map order.

    `dict` preserves insertion order in Python 3.7+, and `json.load` preserves
    the order the file was written in, which is what "first matching pattern
    wins" relies on. A path matching nothing at all lands in the fallback.
    """
    hit = set()
    unmatched = []
    for path in paths:
        path = path.strip().replace("\\", "/")
        if not path:
            continue
        for name, entry in cmap["domains"].items():
            if any(fnmatch.fnmatch(path, pat) for pat in entry["patterns"]):
                hit.add(name)
                break
        else:
            unmatched.append(path)
    if unmatched and cmap.get("fallback"):
        hit.add(cmap["fallback"])
    return hit, unmatched


def select(paths, cmap, manifest):
    """Return (case ids, report dict).

    The report is returned alongside the ids rather than printed, so a test can
    assert on *why* a case was chosen -- a selection that silently falls back
    to everything is indistinguishable from a careful one at the call site.
    """
    hits, unmatched = domains_for(paths, cmap)
    weighting = cmap.get("weighting", {})
    always = list(cmap.get("always", []))

    # `full` escalates on a *hit from the diff*, never on `always`. A domain
    # can be both: `block` is always-on because it holds the GPT probes, and it
    # is `full` because a change under comps/block is felt by every case. If
    # `always` escalated too, every diff would select everything and the
    # selector would be a very expensive way of running the whole canary.
    full = sorted(d for d in hits if weighting.get(d) == "full")
    targeted = sorted(d for d in hits if weighting.get(d) != "full")

    by_domain = {}
    for case in manifest["cases"]:
        by_domain.setdefault(case["domain"], []).append(case["id"])

    if full:
        ids = [c["id"] for c in manifest["cases"]]
        why = "domain(s) %s are weighted `full`: running everything" \
            % ", ".join(full)
    else:
        picked = set()
        for d in always + targeted:
            picked.update(by_domain.get(d, []))
        ids = [c["id"] for c in manifest["cases"] if c["id"] in picked]
        why = "always-on domains %s, plus %s" % (
            ", ".join(always), ", ".join(targeted) or "nothing else")

    return ids, {
        "changed": [p.strip() for p in paths if p.strip()],
        "domains": sorted(hits | set(always)),
        "always": always,
        "full": full,
        "targeted": targeted,
        "unmatched": unmatched,
        "selected": ids,
        "total_cases": len(manifest["cases"]),
        "why": why,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--changed", nargs="*", default=None,
                    help="changed kernel paths (default: stdin)")
    ap.add_argument("--map", default=None, help="path to domain-map.json")
    ap.add_argument("--manifest", default=None,
                    help="path to canary/manifest.json")
    ap.add_argument("--report", default=None,
                    help="write the selection report as JSON here")
    ap.add_argument("--explain", action="store_true",
                    help="print the report to stderr instead of only ids")
    args = ap.parse_args(argv)

    paths = args.changed
    if paths is None:
        paths = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    if not paths:
        ap.error("no changed paths given; pass --changed or pipe a list on "
                 "stdin. An empty diff selects nothing, which is a bug in the "
                 "caller, not a reason to run the full canary.")

    ids, report = select(paths, load_map(args.map), load_manifest(args.manifest))
    if args.report:
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
    if args.explain:
        sys.stderr.write(json.dumps(report, indent=2) + "\n")
    for cid in ids:
        print(cid)
    return 0


if __name__ == "__main__":
    sys.exit(main())