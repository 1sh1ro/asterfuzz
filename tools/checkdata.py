"""Check that a deployment carries the data files the code needs, at the
version the code expects.

A workspace copy is deployed by copying files, not by `git clone`, so a data
file can be older than the code that reads it and nothing notices until a test
fails with a message about the data rather than the deployment. That happened:
`ci/operators.json` on the 122 box was 32 lines behind, so two `confirmed`
operators had no `canary` field and `test_operators` failed -- the code was
correct and the copy was stale.

    python3 tools/checkdata.py            # verify, exit 1 on a gap
    python3 tools/checkdata.py --json     # machine-readable

What it checks, and why each one matters:

  ci/operators.json      every `confirmed` operator must name a canary case,
                         and that case must exist in the baseline. A confirmed
                         claim with no evidence is folklore.
  canary/known-divergences.json
                         every case a signature lists must exist as a file
                         under canary/cases/, or the canary cannot replay it.
  engine/syscalls.txt    must match what `dumpsys.py table` generates now, or
                         the mutator pins the wrong argument positions.
  engine/operators.txt   same, from `dumpsys.py operators`.
"""
import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read_json(*parts):
    path = os.path.join(ROOT, *parts)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_operators():
    """Every confirmed operator names a canary case the baseline actually has."""
    kb = _read_json("ci", "operators.json")
    baseline = _read_json("canary", "known-divergences.json")
    known = {c for e in baseline["entries"] for c in e.get("cases", [])}
    out = []
    for op in kb.get("operators", []):
        if op.get("status") != "confirmed":
            continue
        case = op.get("canary")
        if not case:
            out.append(f"{op['id']}: confirmed but names no canary case")
        elif case not in known:
            out.append(f"{op['id']}: cites {case!r}, absent from "
                       f"known-divergences.json")
    return out


def check_canary_cases():
    """Every case a signature lists is one the canary can actually build.

    The manifest is the authority on what a case is. `kind: "program"` cases
    are files under canary/cases/; `kind: "image"` cases are 16-byte image
    probes the canary constructs on the fly (`mkcanary.py`), so they have no
    file and demanding one reports a gap that is not there. Asking the manifest
    rather than globbing the directory is what keeps those two apart.
    """
    baseline = _read_json("canary", "known-divergences.json")
    manifest = _read_json("canary", "manifest.json")
    by_id = {c["id"]: c for c in manifest.get("cases", [])}
    out = []
    for e in baseline.get("entries", []):
        for case in e.get("cases", []):
            entry = by_id.get(case)
            if entry is None:
                out.append(f"{e.get('sig')}: case {case!r} is not in the manifest")
            elif entry.get("kind") == "program" \
                    and not os.path.exists(os.path.join(ROOT, "canary",
                                                        entry["file"])):
                out.append(f"{e.get('sig')}: case {case!r} names "
                           f"{entry['file']}, which is missing")
    return out


def _generated(*args):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools",
                                                     "dumpsys.py"), *args],
                       capture_output=True, text=True, check=True)
    return r.stdout.replace("\r\n", "\n")


def _committed(name):
    with open(os.path.join(ROOT, "engine", name), encoding="utf-8",
              newline="") as f:
        return f.read().replace("\r\n", "\n")


def check_tables():
    """The engine's committed tables match what the generator emits now."""
    out = []
    if _generated("table") != _committed("syscalls.txt"):
        out.append("engine/syscalls.txt is stale: regenerate with "
                   "`python3 tools/dumpsys.py table > engine/syscalls.txt`")
    if _generated("operators", os.path.join(ROOT, "ci", "operators.json")) \
            != _committed("operators.txt"):
        out.append("engine/operators.txt is stale: regenerate with "
                   "`python3 tools/dumpsys.py operators ci/operators.json "
                   "> engine/operators.txt`")
    return out


CHECKS = [
    ("operators", check_operators),
    ("canary cases", check_canary_cases),
    ("engine tables", check_tables),
]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true",
                    help="emit {check: [problems]} instead of prose")
    args = ap.parse_args(argv)

    report = {}
    for name, fn in CHECKS:
        try:
            problems = fn()
        except (OSError, ValueError, KeyError) as exc:
            problems = [f"{type(exc).__name__}: {exc}"]
        report[name] = problems

    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        total = 0
        for name, problems in report.items():
            if not problems:
                print(f"ok       {name}")
                continue
            total += len(problems)
            print(f"STALE    {name}: {len(problems)} problem(s)")
            for p in problems:
                print(f"           {p}")
        if total:
            print(f"\n{total} problem(s): this copy is older than the code.")
        else:
            print("\nall data files match the code.")
    return 1 if any(report.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
