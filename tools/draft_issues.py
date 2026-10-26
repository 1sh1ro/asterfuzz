#!/usr/bin/env python3
"""Draft GitHub issues from new oracle findings.

Called by the L2 nightly and L3 weekly workflows: for every signature the
oracle reported that the baseline does not contain, write a Markdown draft
whose title is the dedup key and whose body carries the console excerpt and
a reproduction command. Drafts only -- the tracker write stays a human
decision, which is what keeps a noisy night from filing fifty tickets.

Shape follows the repo's own issue documents (docs/issues/github_issue_*.md):
title a sentence about the behaviour, then Summary / Reproduction / Impact.
The dedup key is kept verbatim in the title and the body so the issue list
deduplicates the same way canary/known-divergences.json does.

Usage:
    python3 tools/draft_issues.py \
        --findings new-findings.json \
        --report nightly-report.json \
        --out-dir issues-drafts
"""

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Every draft cites the kernel commit it was observed against, because a
# divergence report without the kernel version is unfalsifiable a week later.
def _kernel_head():
    k = os.environ.get("ASTERINAS", "/home/ubuntu/asterinas")
    try:
        import subprocess
        h = subprocess.run(["git", "-C", k, "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=10)
        s = subprocess.run(["git", "-C", k, "log", "-1", "--pretty=%s"],
                           capture_output=True, text=True, timeout=10)
        return (h.stdout.strip(), s.stdout.strip())
    except Exception:
        return ("unknown", "unknown")


def _safe(s):
    """Filename-safe form of a dedup key (keys contain ':' and '/')."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:80]


def _case_bodies(report, sig):
    """The per-case console evidence for one signature, as Markdown chunks."""
    chunks = []
    for r in report.get("results", []):
        hits = [f for f in (r.get("findings", []) + r.get("l2", []))
                if f == sig]
        if not hits:
            continue
        lines = ["### case `%s`" % r["id"], ""]
        if r.get("panic_at"):
            lines += ["panic at: `%s`" % r["panic_at"], ""]
        for f in hits:
            lines += ["- `%s`" % f]
        lines.append("")
        chunks.append("\n".join(lines))
    return chunks


def draft_one(sig, report, kernel_head, kernel_subject):
    cases = [r for r in report.get("results", [])
             if sig in r.get("findings", []) + r.get("l2", [])]
    title = "New divergence: %s" % sig
    body = ["# %s" % title, "",
            "Found by the %s tier; the signature is not in "
            "`canary/known-divergences.json`." % _tier(),
            "",
            "## Summary", "",
            "- signature (dedup key): `%s`" % sig,
            "- observed on kernel `%s` (%s)" % (kernel_head, kernel_subject),
            "- reproducing cases: %s" % (", ".join("`%s`" % c["id"]
                                                   for c in cases) or "n/a"),
            "- status: **draft -- a human reduces this before anything is filed**",
            ""]
    body += ["## Evidence", ""] + _case_bodies(report, sig)
    body += ["## Reproduction", "",
             "```bash",
             "python3 tools/canary.py --only %s --keep"
             % ",".join(c["id"] for c in cases),
             "```",
             "",
             "The `--keep` flag leaves each case's scratch directory in place; "
             "the answer to 'what did the guest actually return' is in there.",
             "",
             "## Next steps", "",
             "1. Reduce the program to the shortest sequence that still "
             "produces `%s`." % sig,
             "2. Decide kernel bug vs model gap; if the model is wrong, fix "
             "the model and note why in the baseline entry.",
             "3. Add the reduced case to `canary/` via `tools/mkcanary.py`, "
             "with the signature recorded in `known-divergences.json`.",
             ""]
    return title, "\n".join(body)


def _tier():
    # The report does not carry its tier; the caller's directory does. Fall
    # back to the generic word rather than guess wrong in the body.
    if os.path.exists("/home/ubuntu/asterfuzz-nightly"):
        return "L2 nightly"
    if os.path.exists("/home/ubuntu/asterfuzz-weekly"):
        return "L3 weekly"
    return "fuzzing"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True,
                    help="JSON array of new signature strings")
    ap.add_argument("--report", required=True,
                    help="the canary/oracle JSON report the findings came from")
    ap.add_argument("--out-dir", default="issues-drafts")
    args = ap.parse_args()

    new = json.load(open(args.findings))
    if isinstance(new, dict):
        new = new.get("new", [])
    if not new:
        print("no new findings -- no drafts")
        return 0

    report = json.load(open(args.report))
    head, subject = _kernel_head()
    os.makedirs(args.out_dir, exist_ok=True)
    index = ["# Issue drafts", "",
             "kernel `%s` (%s)" % (head, subject), ""]
    for i, sig in enumerate(new, 1):
        title, body = draft_one(sig, report, head, subject)
        name = "%02d-%s.md" % (i, _safe(sig))
        with open(os.path.join(args.out_dir, name), "w") as f:
            f.write(body)
        index.append("- [%s](%s)" % (title, name))
        print("drafted %s" % name)
    with open(os.path.join(args.out_dir, "README.md"), "w") as f:
        f.write("\n".join(index) + "\n")
    print("%d drafts in %s (not filed -- see README)" % (len(new), args.out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
