#!/usr/bin/env python3
"""Shrink one finding's program to the shortest that still produces it.

The fuzzer reports a signature (a dedup key) and a 40-call program that
produced it. Neither is what gets filed: the ledger's rule is that a human
reduces the program first, because "whatever 40 calls mutation happened to
build" is not a bug report and cannot be checked against Linux by hand.

This does that reduction automatically, by the only sound method available:
propose a smaller program, boot it, and keep the proposal only if the target
signature still comes back. Deletion is greedy and repeated until a full pass
changes nothing, which is delta-debugging's cheap half -- it does not try the
exponential subsets, and each candidate costs one real boot, so the budget is
counted out loud (`--max-boots`, default 200).

    python3 tools/minimize.py queue/id_0003_r004_feats9.prog \
        --signature priv-escalation --signature fchmodat:1:0

    # with no --signature: keep *every* signature the original produced
    python3 tools/minimize.py case.prog

What it does NOT do: touch the image. A finding produced on a perturbed
fixture is only reproducible on that fixture, so a `<stem>.img` sitting next
to the program is used as-is and the rest of the reduction happens on the
program dimension. Program-only reduction on a dirty image can legitimately
fail to reproduce (the model is judging bytes it did not parse); the tool says
so rather than reporting a reduction it did not achieve.
"""
import argparse
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from oracle import config, model, oracle  # noqa: E402
from oracle.fuzzer import Executor  # noqa: E402
from oracle.program import deserialize, serialize  # noqa: E402


def signatures_of(findings):
    """The dedup keys a round reported, as a set of strings."""
    return {f["dedup"] for f in findings}


class Runner:
    """One boot of one program against one image, judged by the oracle."""

    def __init__(self, image: bytes, dirty: bool):
        self.image = image
        self.dirty = dirty
        self.base_tree = model.tree_from_image(image)
        self.ex = Executor()
        self.boots = 0

    def run(self, prog):
        self.ex.write_image(self.image)
        self.ex.write_workload(serialize(prog))
        t0 = time.time()
        console, _blob, timed_out = self.ex.boot()
        dur = time.time() - t0
        replay = model.replay(prog, base=self.base_tree)
        verdict = oracle.check(
            console, prog, replay,
            strict_image=not self.dirty,
            dur=dur, timeout_s=config.BOOT_TIMEOUT_S,
            timed_out=timed_out,
            base_image=self.image,
            post_image=config.TARGET_IMAGE.read_bytes(),
        )
        self.boots += 1
        return signatures_of(verdict["findings"]), dur


def minimize(prog, target, runner, max_boots):
    """Delete ops one at a time, keeping each deletion that preserves target.

    A full pass that changes nothing ends the search. Ops are tried in the
    order the fuzzer issued them, so the surviving program reads in its
    original causal order.
    """
    best = prog
    log = []
    while runner.boots < max_boots:
        changed = False
        for i in range(len(best.syscalls) - 1, -1, -1):
            if runner.boots >= max_boots:
                break
            cand = best.clone()
            removed = cand.syscalls.pop(i)
            got, dur = runner.run(cand)
            keep = target <= got
            log.append((i, removed.name, keep, len(cand.syscalls), dur))
            print(f"  [{runner.boots:3d}] drop #{i:<3d} {removed.name:<12} "
                  f"-> {len(cand.syscalls):2d} ops  "
                  f"{'KEPT' if keep else 'no'}  ({dur:.1f}s)", flush=True)
            if keep:
                best = cand
                changed = True
        if not changed:
            break
    return best, log


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prog", help="the program to shrink (.prog)")
    ap.add_argument("--signature", action="append", default=[],
                    help="dedup key that must survive (repeatable). "
                         "Default: every signature the original produces")
    ap.add_argument("--image", help="fixture the finding was produced on "
                                    "(default: <stem>.img next to the program, "
                                    "else the seed image)")
    ap.add_argument("--max-boots", type=int, default=200,
                    help="boot budget (default 200; each costs one boot)")
    ap.add_argument("--out", help="where to write the reduced program "
                                  "(default: <stem>.min.prog)")
    args = ap.parse_args(argv)

    src = Path(args.prog)
    prog = deserialize(src.read_bytes(), for_execution=True)

    paired = src.with_suffix(".img")
    if args.image:
        img_path, dirty = Path(args.image), True
    elif paired.exists():
        img_path, dirty = paired, True
    else:
        img_path, dirty = config.SEED_IMAGE, False
    image = img_path.read_bytes()

    print(f"[min] program   {src} ({len(prog.syscalls)} ops)")
    print(f"[min] image     {img_path}{'  (dirty: strict L2 disabled)' if dirty else ''}",
          flush=True)

    runner = Runner(image, dirty)
    base_sigs, dur = runner.run(prog)
    print(f"[min] baseline  {len(base_sigs)} signature(s) in {dur:.1f}s: "
          f"{', '.join(sorted(base_sigs)) or '(none)'}", flush=True)

    target = set(args.signature) if args.signature else base_sigs
    missing = target - base_sigs
    if missing:
        print(f"[min] ERROR: the original does not report {sorted(missing)}; "
              f"nothing to preserve. Repro must come before reduction.",
              flush=True)
        return 2
    if not target:
        print("[min] ERROR: no signatures to preserve; pass --signature",
              flush=True)
        return 2

    best, log = minimize(prog, target, runner, args.max_boots)

    out = Path(args.out) if args.out else src.with_suffix(".min.prog")
    out.write_bytes(serialize(best))
    kept = [row for row in log if row[2]]
    print()
    print(f"[min] {len(prog.syscalls)} -> {len(best.syscalls)} ops "
          f"({len(kept)} deletion(s) kept) using {runner.boots} boot(s)")
    print(f"[min] preserved {', '.join(sorted(target))}")
    print(f"[min] written to {out}")

    # Verify the saved program stands alone: re-read it from disk and boot it
    # once. A reduction that only existed in memory would be exactly the kind
    # of "looks right" result this project's evidence rule forbids.
    check_prog = deserialize(out.read_bytes(), for_execution=True)
    got, dur = runner.run(check_prog)
    ok = target <= got
    print(f"[min] re-boot from disk: {len(got)} signature(s), "
          f"{'PRESERVED' if ok else 'LOST'} ({dur:.1f}s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
