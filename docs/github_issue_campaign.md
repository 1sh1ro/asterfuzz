# asterfuzz on Asterinas: coverage-guided syscall fuzzing — campaign result

> **Ready-to-paste**: this file is formatted as a GitHub issue body. Both
> curve images live in this repository under `docs/img/`; pasted
> cross-repository, use the raw URLs
> `https://raw.githubusercontent.com/1sh1ro/asterfuzz/main/docs/img/campaign_best_curve.png`
> and
> `https://raw.githubusercontent.com/1sh1ro/asterfuzz/main/docs/img/campaign_baseline_subtracted.png`.
>
> 中文版：[github_issue_campaign.zh-CN.md](github_issue_campaign.zh-CN.md)

[asterfuzz](https://github.com/1sh1ro/asterfuzz) is a coverage-guided
syscall-sequence fuzzer for the Asterinas kernel: a test case is an ext2
image plus a parsed list of syscalls, both dimensions mutated, judged on a
real QEMU boot by a three-layer differential oracle (crash / per-syscall
errno against a Linux-semantics model / filesystem persistence after
remount).

## The run

2026-10-12 campaign: two independent 10-pair A/B samples (40 instances,
1 h each, ~9,000 boots total; every instance KVM-booting the coverage-built
kernel and dumping an LLVM profile per boot). The curve below is the
best-covering single instance of that campaign.

![best single-instance coverage curve](img/campaign_best_curve.png)

Instance `fk2/off9` (seed 19, coverage-only keep rule): **458 boots in one
hour, 5,514 of the 19,997 `aster_core::fs` function names covered (27.6%)**,
43 distinct divergence signatures in that hour alone. The staircase is the
coverage story in one picture: each step is a *shape unlock* — a mutation
that assembles a syscall combination reaching new code (the xattr family
assembling a full reader, directory churn carrying create/unlink/rename
into new entry-set shapes, a `truncate` chain walking the block-pointer
tree) — and the
plateaus between steps are why: coverage here is a property of finding new
program shapes, not of re-running known ones.

## Reading the curve honestly

- 4,656 of every curve (23.3%) is the harness itself — mount, `ls -laR`,
  teardown — measured by booting the empty program and auto-subtracted
  (`fuzzer_added` = +858 for this instance).
- The totals, for scale: the `aster_core::fs` module is **19,997 function
  names / 23,069 instrumented lines**. Everything this configuration finds
  above the floor — unioned over 16 instances and ~7,400 boots — is 5,665,
  i.e. **+1,009**; the best single hour's +858 is ~85% of that entire
  discoverable delta.
- The upper dotted line is the previous 1 h record (5,553, ledger §1f arm
  A): single instances ceiling out in the mid-5,500s; what scales with
  instances is findings (319 distinct signatures at n=20 × 1 h, §1f), not
  coverage (15× boots bought +2%).
- The remainder splits cleanly: 5,977 lines (26% of the module) belong to
  filesystems this harness never mounts (exfat, virtiofs, overlayfs,
  devpts, pipe, rootfs, configfs). Of the reachable 17,092 lines the
  campaign covers 47.3% (one 1 h run: 44.3%) — 78.5% of ext2 proper, the
  filesystem under test.

With the harness baseline subtracted, the same hour starts at zero and ends
at **+858 functions / +2,512 features** — the quantity a Janus/Hydra-style
curve is actually showing:

![the same curve with the harness baseline subtracted](img/campaign_baseline_subtracted.png)

Janus and Hydra start near zero because their measurement window excludes
the kernel boot entirely: the kernel runs as a userspace library (LKL)
behind an AFL forkserver, and Janus's target gates its counters with
`__afl_in_trace` from `mount` to `umount` (`lkl/tools/lkl/combined.cpp`) —
boot is never counted, and the image arrives by `userfaultfd` from AFL's
shared buffer. Asterinas has no LKL mode — the target is a real kernel
image that must boot — so the 4,656 floor is the price of the target, and
it is subtracted rather than hidden.

## What the campaign found

The confirmed kernel bugs from this harness (all re-runnable via
`tools/canary.py`, pinned in `canary/known-divergences.json`):
GPT partition-parser panics on malformed headers, `fallocate` reporting
success on ext2 where Linux refuses (and refusing where Linux succeeds),
missing ownership gates across the setattr family (`chown`/`fchmodat`/
`utimensat`), `removexattr` mishandling POSIX ACL names, and xattr
name-before-path check ordering. Full accounting — including withdrawn and
refuted claims — is in `docs/FINDINGS_LEDGER.md`.

## What's next: depth

The floor, the totals, and the plateau agree: coverage here counts
*functions entered*, and one hour already enters ~85% of every function
this configuration can enter at all — more boots cannot move that number
(15× bought +2%). The headroom is inside the functions: 47.3% of reachable
lines are covered, and ext2's remaining ~1,000 uncovered lines (1,375
after a single hour) concentrate in indirect-block writes
(`block_ptr_tree.rs`, 17% covered) and directory mutation
(`dir/mod.rs`, 15%) — the data-consuming shapes the reader-seed
arm already showed can be opened (78 functions nothing else reached,
+20-29% features per boot). The next runs push depth — deeper shapes, not
bigger budgets.

## Reproducing

```sh
# engine: one instance, 1 h, same fixture pool and auto-baselines
cd engine && cargo build --release
ASTERFUZZ_MINICOV=<dir> ./target/release/asterafl -t 3600 -seed 19 \
    -seedimg seed_ext2_v2.img -seeds <corpus> -oracle oracle_bridge.py

# the campaign itself (20 paired instances)
tools/findkeep_campaign.sh launch 3600 10
```

Every number above is re-derivable from the run's own logs and blobs;
nothing is quoted from memory. Ledger: `docs/FINDINGS_LEDGER.md` §1f/§1h.
