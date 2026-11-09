#!/usr/bin/env python3
"""Shrink one finding's program to the shortest that still produces it.

Two phases, split the way syzkaller's reproducer splits them, because the
difference is a boot per trial:

  syntactic (zero executions)   drop variables nothing references any more,
                                renumber the references that survive, drop
                                image objects whose path variable is gone.
                                This is `prog.Minimize()`.

  semantic (one boot per trial) propose a smaller program, boot it, keep the
                                proposal only if the target signature comes
                                back. This is `pkg/repro`.

The syntactic phase is worth running between semantic steps, not just once:
every accepted deletion usually strands a variable, and a program that still
carries sixteen dead variables is not a reproducer anyone wants to read.

Neither phase is a global minimiser. Semantic reduction is a chunk-deletion
pass at halving granularity (remove a block, keep the rest) followed by a
single-op pass repeated to a fixpoint, which leaves a program no single
deletion can shrink -- ddmin's 1-minimal, the strongest guarantee that is
cheap to state and prove.

    python3 tools/minimize.py queue/id_0003_r004_feats9.prog \
        --signature priv-escalation --signature fchmodat:1:0

    # with no --signature: keep *every* signature the original produced
    python3 tools/minimize.py case.prog

What it does NOT do: touch the image. A finding produced on a perturbed
fixture is only reproducible on that fixture, so a `<stem>.img` sitting next
to the program is used as-is and the rest of the reduction happens on the
program dimension. It says so when strict L2 is disabled as a consequence.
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


def syntactic_minimize(prog):
    """Drop what nothing references; no boots, no oracle.

    A variable is reachable if a call argument names it, a call stores its
    return into it, or an image object is keyed by it. Dropping an unreachable
    variable cannot change what the guest does -- the guest only ever reads a
    variable through one of those three references -- so this is free of the
    usual "did the meaning change" question. Indices are rebuilt in order and
    every surviving reference is remapped to match.

    Returns (program, dropped) where `dropped` is the number of variables
    removed, so a caller can tell whether the program is already clean.
    """
    used = set()
    for sc in prog.syscalls:
        if sc.ret_index >= 0:
            used.add(sc.ret_index)
        for a in sc.args:
            if a.is_variable:
                used.add(a.index)
    for fo in prog.file_objects:
        if 0 <= fo.path_var < len(prog.variables):
            used.add(fo.path_var)
    # Descriptor bookkeeping describes state before the program runs; an entry
    # naming a variable that no longer exists can only mislead the generator.
    used |= {var for var, _path, _kind in prog.active_fds
             if 0 <= var < len(prog.variables)}

    dropped = len(prog.variables) - len(used)
    if dropped == 0:
        return prog, 0

    remap = {}
    kept = []
    for old in sorted(used):
        remap[old] = len(kept)
        kept.append(prog.variables[old])

    out = prog.clone()
    out.variables = [v.clone() if hasattr(v, "clone") else v for v in kept]
    for sc in out.syscalls:
        if sc.ret_index >= 0:
            sc.ret_index = remap[sc.ret_index]
        for a in sc.args:
            if a.is_variable:
                a.index = remap[a.index]
    for fo in out.file_objects:
        if fo.path_var in remap:
            fo.path_var = remap[fo.path_var]
    out.var_paths = {remap[k]: v for k, v in prog.var_paths.items()
                     if k in remap}
    out.active_fds = [(remap[var], path, kind)
                      for var, path, kind in prog.active_fds if var in remap]
    out._vcnt = len(out.variables)
    return out, dropped


class Runner:
    """One boot of one program against one image, judged by the oracle."""

    def __init__(self, image: bytes, dirty: bool, repeat: int = 1):
        self.image = image
        self.dirty = dirty
        self.repeat = repeat
        self.base_tree = model.tree_from_image(image)
        self.ex = Executor()
        self.boots = 0

    def run(self, prog):
        """(signatures, elapsed) over `repeat` boots; signatures intersect.

        Repetition exists for flaky findings: a candidate that reproduces two
        times out of three is not something a single boot can distinguish from
        one that reproduces zero times out of three. With repeat == 1 (the
        default) this is one boot, which is sound for the deterministic runs
        these campaigns produce.
        """
        common = None
        total = 0.0
        for _ in range(self.repeat):
            sigs, dur = self._one(prog)
            common = sigs if common is None else (common & sigs)
            total += dur
        return (common or set()), total

    def _one(self, prog):
        self.ex.write_image(self.image)
        self.ex.write_workload(serialize(prog))
        t0 = time.time()
        console, _feats, timed_out, _launched = self.ex.boot()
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


def _try(cand, target, runner, budget, log, what):
    """One candidate: syntactic-clean, boot, keep if the target survives."""
    if runner.boots >= budget:
        return None
    cand, _dropped = syntactic_minimize(cand)
    got, dur = runner.run(cand)
    keep = target <= got
    log.append((what, keep, len(cand.syscalls), dur))
    print(f"  [{runner.boots:3d}] {what:<24} -> {len(cand.syscalls):2d} ops  "
          f"{'KEPT' if keep else 'no'}  ({dur:.1f}s)", flush=True)
    return cand if keep else None


def semantic_minimize(prog, target, runner, budget):
    """Chunk deletion at halving granularity, then single-op to a fixpoint.

    Chunk deletion is what makes a 40-call program cheap to shrink: the first
    candidate drops half of it, and a pass over one granularity costs
    len/chunk boots. The single-op pass afterwards is what buys the 1-minimal
    guarantee, and it is also what catches the block pass's blind spot -- a
    call whose removal only pays off after some other call is gone.
    """
    best = prog
    log = []

    chunk = max(1, len(best.syscalls) // 2)
    while chunk >= 1 and runner.boots < budget:
        # Deletion only: drop one block, keep everything else. ddmin's
        # complement test ("keep only this block") was tried and removed -- on
        # a real 40-op program it added 45 boots and produced the same result,
        # because a signature that needs setup state never reproduces from a
        # bare block. It pays when the input is a set of independent items,
        # which a syscall sequence is not.
        i = 0
        while i < len(best.syscalls) and runner.boots < budget:
            n = len(best.syscalls)
            if chunk >= n:
                break
            cand = best.clone()
            del cand.syscalls[i:i + chunk]
            kept = _try(cand, target, runner, budget, log,
                        f"drop ops {i}..{i + chunk - 1}")
            if kept is not None:
                best = kept
            else:
                i += chunk
        chunk //= 2

    while runner.boots < budget:
        changed_any = False
        # Alternate direction. Which 1-minimal a greedy pass lands in depends
        # on the order it tries deletions in: a call whose removal only pays
        # off after another one is gone blocks a forward pass and falls out of
        # a backward one. Two orders per round is a few boots when the program
        # is already short, and it is what turned a 3-op result into a 2-op
        # one on the same finding.
        for direction in (-1, 1):
            order = (range(len(best.syscalls) - 1, -1, -1) if direction < 0
                     else range(len(best.syscalls)))
            for i in list(order):
                if runner.boots >= budget or i >= len(best.syscalls):
                    break
                cand = best.clone()
                removed = cand.syscalls.pop(i)
                kept = _try(cand, target, runner, budget, log,
                            f"drop #{i} {removed.name}")
                if kept is not None:
                    best = kept
                    changed_any = True
        if not changed_any:
            break
    return best, log


def main(argv):
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("prog", help="the program to shrink (.prog)")
    ap.add_argument("--signature", action="append", default=[],
                    help="dedup key that must survive (repeatable). "
                         "Default: every signature the original produces")
    ap.add_argument("--image", help="fixture the finding was produced on "
                                    "(default: <stem>.img next to the program, "
                                    "else the seed image)")
    ap.add_argument("--max-boots", type=int, default=200,
                    help="boot budget (default 200; each costs one boot)")
    ap.add_argument("--repeat", type=int, default=1,
                    help="boots each candidate must reproduce on (default 1; "
                         "raise for a finding that does not reproduce every "
                         "time)")
    ap.add_argument("--out", help="where to write the reduced program "
                                  "(default: <stem>.min.prog)")
    args = ap.parse_args(argv)

    src = Path(args.prog)
    prog, dropped = syntactic_minimize(
        deserialize(src.read_bytes(), for_execution=True))

    paired = src.with_suffix(".img")
    if args.image:
        img_path, dirty = Path(args.image), True
    elif paired.exists():
        img_path, dirty = paired, True
    else:
        img_path, dirty = config.SEED_IMAGE, False
    image = img_path.read_bytes()

    print(f"[min] program   {src} ({len(prog.syscalls)} ops, "
          f"{len(prog.variables)} vars)")
    print(f"[min] image     {img_path}"
          f"{'  (dirty: strict L2 disabled)' if dirty else ''}")
    if dropped:
        print(f"[min] syntactic -{dropped} unreferenced variable(s), no boot spent",
              flush=True)

    runner = Runner(image, dirty, repeat=args.repeat)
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

    best, log = semantic_minimize(prog, target, runner, args.max_boots)
    best, dropped = syntactic_minimize(best)

    out = Path(args.out) if args.out else src.with_suffix(".min.prog")
    out.write_bytes(serialize(best))
    kept = [row for row in log if row[1]]
    print()
    print(f"[min] {len(prog.syscalls)} -> {len(best.syscalls)} ops, "
          f"{len(prog.variables)} -> {len(best.variables)} vars "
          f"({len(kept)} decision(s) kept, {runner.boots} boot(s))")
    print(f"[min] preserved {', '.join(sorted(target))}")
    print(f"[min] written to {out}")

    # Verify the saved program stands alone: re-read it from disk and boot it.
    # A reduction that only existed in memory would be exactly the kind of
    # "looks right" result this project's evidence rule forbids.
    check_prog = deserialize(out.read_bytes(), for_execution=True)
    got, dur = runner.run(check_prog)
    ok = target <= got
    print(f"[min] re-boot from disk: {len(got)} signature(s), "
          f"{'PRESERVED' if ok else 'LOST'} ({dur:.1f}s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
