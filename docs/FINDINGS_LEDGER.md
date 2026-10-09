# Findings ledger

One place that says what has actually been found, how it was found, and what
is still only a claim. `docs/DESIGN_AND_ROADMAP.md` §3.2 used to carry a
headline of 22 defects; this file replaces that number with something that can
be checked.

Two questions are kept apart on purpose:

* **Reproduced** — a case in `canary/` drives the guest, the guest's answer and
  Linux's answer differ, and the difference is recorded in
  `canary/known-divergences.json`. Anyone can re-run it.
* **Claimed** — the defect is described somewhere but nothing in this
  repository can produce or refute it.

Everything in the second group was previously presented in the first.

---

## 1. Reproduced: divergences pinned by the canary

Eleven signatures, all re-runnable with `tools/canary.py`. Linux answers were
measured on the fuzzing host against the same seed image as uid 1000; the
Asterinas answers are what the guest printed.

| signature | what differs | Linux | Asterinas | case |
|---|---|---|---|---|
| `fallocate:0:95` | `fallocate(fd, 0, 0, 4096)` reserves nothing and reports success | 95 | 0 | `p01-fallocate-mode0` |
| `fallocate:95:0` | `fallocate(fd, PUNCH_HOLE\|KEEP_SIZE, ...)` is refused | 0 | 95 | `c24-fallocate-punch` |
| `setxattr:95:2` | a missing path with an unprefixed name reports the *name's* problem | 2 | 95 | `p03-setxattr-order` |
| `removexattr:22:0` | removing a POSIX ACL that was never set is an error | 0 | 22 | `p04-removexattr-acl` |
| `chown:0:1` | an unprivileged user changes a file's owner | 1 | 0 | `c16-chown-other-file-as-user` |
| `fchmodat:0:1` | an unprivileged user changes another user's file's mode | 1 | 0 | `c26-fchmodat-other-owner` |
| `utimensat:0:1` | timestamps on a file the caller cannot write are forged | 13 | 0 | `c27-utimensat-other-owner` |
| `unlinkat:13:1` | sticky-directory denial answers EACCES instead of EPERM | 1 | 13 | `c28-sticky-rootdir-denial` |
| `L1:panic:partition.rs:divide-by-zero` | GPT entry size 0 and 1024 | no panic | panic | `p06`, `p07` |
| `L1:panic:partition.rs:unwrap-none` | entry table past the end; device shorter than two sectors | no panic | panic | `p08`, `p09` |
| `L1:panic:fs.rs:unwrap-none` | a deleted root inode panics the mount (VFS adapter `unwrap()`) | no panic | panic | `p11-ext2-root-inode-deleted` |

By root cause that is seven causes, not eleven: a capability advertised that
ext2 does not have (the two `fallocate` rows are the same rule read from both
sides), two checks in the wrong order (`setxattr`), one namespace not
recognised (`removexattr`), missing ownership gates across the setattr
family (`chown`, `fchmodat`, `utimensat`), one parser with no bounds
checking (both GPT panics), one denial that exists but answers the wrong
errno (sticky `unlink`/`rmdir`), and one `unwrap()` at the VFS boundary that
turns a recoverable mount error into a panic (upstream carries this as
#3866).

Provenance splits the table in two. The first five rows were found by the
run itself; the last four were not found by the fuzzer — they were encoded
from a manual audit's list of surface-reachable gaps, written as canary
cases whose model half predicts the Linux answer, and the three-way check
then settled each claim on its own: four reproduced, and one was refuted —
the audit claimed sticky was not checked at all and any user could delete
root's files; the guest denies both operations and merely answers the wrong
errno. The `utimensat` control also corrected *us*: with `times=NULL` Linux
answers EACCES (the write-permission path), not EPERM, so the model's owner
check was wrong for that shape and is being fixed under the same entry.

How each was reached matters, because it decides what the run can find on
its own:

* **`fallocate`** — genuinely discovered. A 400-iteration run produced
  both directions as model/guest mismatches.
* **GPT panics** — found by hand-written image cases, not by the fuzzer. The
  image mutator in `oracle/fuzzer.py` is ext2-only: it parses the superblock
  and pokes inode tables, block groups and `gd_alias`, and there is no
  partition-table handling anywhere in it. These two bugs are structurally
  unreachable from a generated run.
* **`setxattr` ordering** — reachable only by mutating a string. The generator
  in `oracle/generator.py` always emits a dotted name, so the "unprefixed name"
  half of the shape has to come from the mutation stage.
* **`removexattr` ACL** — reachable only because a human wrote the two ACL
  names into `oracle/syscalls.py`'s `XATTR_REAL`. Nothing generates them.
* **`chown`** — reachable from any generated run. This one needed no help.

## 1a. Measured under the corrected harness

After the environment defect recorded in §2 was found and fixed, the fuzzer
independently rediscovered **five** audited bugs. Independently means no canary
input: the shape was assembled by mutation and the divergence was found by the
model-vs-guest errno comparison alone.

| dedup | model | guest | matching canary | run_real (blind) | ctl_blind (blind) | run_cov (coverage) |
|---|---|---|---|---|---|---|
| `setxattr:2:95` | 2 (`ENOENT`) | 95 (`EOPNOTSUPP`) | `p03-setxattr-order` | 23 | 6 | 69 |
| `removexattr:0:22` | 0 | 22 (`EINVAL`) | `p04-removexattr-acl` | 14 | 4 | 6 |
| `fallocate:0:95` | 0 | 95 (`EOPNOTSUPP`) | `p01-fallocate-mode0` | 7 | 4 | 0 |
| `fallocate:95:0` | 95 | 0 | `c24-fallocate-punch` | 13 | 3 | 4 |
| `chown:1:0` | 1 (`EPERM`) | 0 | `c16-chown-as-user` | 9 | 1 | 4 |

Counts are how many times each signature was reported, not distinct testcases.

Shapes were checked against the cases rather than assumed, because a signature
that matches while the shape does not would be a coincidence:

* **`setxattr:2:95`** — the xattr name is `noDotName` in 64 of 69 occurrences
  (no dot, so no namespace prefix) and the path is `d1/does_not_exist` in 42,
  at `op0` with no preceding state. That is `p03-setxattr-order` exactly:
  Linux resolves the path and answers `ENOENT`, Asterinas judges the name first
  and answers `EOPNOTSUPP`.
* **`chown:1:0`** — the program is `setresuid(1000,1000,1000)`,
  `chown(d1/a_rw, 1001, 1001)`, `chown(...)`, `setresuid(0,0,0)`. Identical to
  `c16-chown-other-file-as-user`, including the drop and the restore.

Both directions of the `fallocate` rule and the `chown` ownership gap were
reached by mutation alone, which retires an earlier reading of this file: the
setattr family was described as structurally unreachable for want of a
drop-privilege operator, but `setresuid` sits in the engine's syscall table, so
the mutator does assemble "drop to uid 1000, then act".

**One methodological limit on all of the above.** The engine is deterministic
under the default `-seed 0`, and `run_real` and `ctl_blind` share a trajectory:
all four of their first-appearance points are identical (boots 13, 21, 25, 26).
They are one data point, not two, and `run_cov` is a single second trajectory.
So the counts above describe one deterministic path each, not a distribution.

### The rest of the finding set is not classified

A run reports ~48 distinct signatures. Five are the audited ones above. The
remainder is a mix, and saying which is which needs Linux ground truth per
signature — the model cannot be its own judge, because the model is what is
being doubted. Four families are already attributable to the model rather than
to the kernel:

| signature family | why it is the model's fault |
|---|---|
| `close:9:0`, `fsync:9:22`, `flock:9:22` | the model does not truncate an fd to 32 bits, and does not know fd 0 is the serial tty. `close` of a value whose low 32 bits are 0 is `close(0)`, which succeeds; `fsync(0)` on a tty answers `EINVAL`. Both guests are right and the model is wrong. |
| `statx:0:14`, `listxattr:0:14`, `openat:0:14` | the argument is a literal pointer such as `-7`; `EFAULT` is correct and the model predicted success. |
| `openat:9:2`, `openat:9:20`, `faccessat2:9:20` | a bad *dirfd* is being reported as `EBADF` by the guest while the model predicts a path error, i.e. the model does not validate `dirfd`. |
| `utimensat:0:1`, `setresuid:1:0` | the two known model defects, recorded in §2 and above. |

`hang:timeout` is a false positive with its own entry in §2 (a blocking read on
stdin).

**When coverage is available, corrected.** This file and the executor's own
comment both said a boot that does not reach system exit has no coverage blob.
Measured against the panic path, that is wrong. A 216-byte `ops.img` drives the
block layer past the end of `/dev/vdb` during device setup and panics `parse_gpt`
at `partition.rs:214`; in that boot the panic is at console line 12 and
`#### Coverage: 0xffff800024000000 14207272` is at line 111, printed afterwards
by the shutdown path. The monitor dumps it fine: a parseable profile, 23,877
functions non-zero and 1,604 of them in `aster_core::fs`, against 35,667 and
4,654 for a full boot. A `[X1] MOUNT_FAIL` boot prints it too.

So crashing inputs are not blind to the fuzzer, and the coverage they do carry
is the relevant kind — the path into the crash. A hang is the case that stays
blind: a guest wedged inside a syscall never reaches the shutdown path, so no
marker and no blob, which is also what a timeout kill produces. The narrower
statement is the correct one: a kill or a hang has no blob, a panic does.

**Two entries in the same run are not yet clean**, and the caveat is not
optional:

- `setresuid:1:0` — model and guest disagree about `setresuid` itself (model
  `EPERM`, guest 0). A guest that lets an unprivileged process set arbitrary
  uids is itself worth an issue. Until it is settled, every finding *after* a
  role switch in the same program rests on a diverged model, which is why those
  rows carry `[model state differs from here on]`.
- `utimensat:0:1` — §2 already recorded that the model answers `EPERM` where
  Linux answers `EACCES` for the `times=NULL` shape. `sc_utimensat` still
  returns `E_PERM` from the owner path where it needs the write-permission
  path.

So the harness reaches these three on its own, but the run's finding set is
not a clean result: the judgment layer has two known-wrong answers in it.

## 2. Withdrawn

| claim | why it is gone |
|---|---|
| `removexattr` answers `EPERM` (1) | The guest answers `EINVAL` (22). The issue document said 1; it was corrected after measuring both sides. The bug is real, the number was not. |
| `lgetxattr` as the reporting call | The divergence is in all six path-taking `*xattr` calls. `lgetxattr` was only the one that happened to be reduced. |
| "Coverage 44/44, zero missing" | That counted entries in the syscall registry. Seven model handlers — `chown`, `lchown`, `chownat`, `lchownat`, `renameat`, `fchmodat2`, `syncfs` — were not in it, so a program calling `chown` came back off the wire as `syscall92`, the model had no handler under that name, and the oracle skipped the op. The number was right and the conclusion was wrong. |
| "The operator knowledge base lifts coverage 13% → 96%" | Circular. The top entries encode the failure modes already known, so they help most on the inputs that were already understood. It is not evidence the operators generalise. |
| "A 1-hour KVM run found 25 distinct L3 integrity divergences" | One bug, counted 25 times. The run used a stale boot ISO whose init fed the binary workload to `sh` as a shell script; `sh` failed immediately and the workload never ran. The oracle read "guest did nothing" as "the whole tree vanished" and hashed the mismatch *count* into the dedup key, so one failure became 25 signatures. Evidence: `[SXEND]`/`[LS_START]` absent from every console, `ops.img` left all zeroes, and `dd` reporting `No space left on device` three times. The environment is fixed and §1a replaces the number. What this withdraws is the claim, not the throughput — the boot timing and function-coverage figures were measured independently of the workload and still hold. |
| `hang:timeout` on `int248.prog` | A blocking read on stdin, not a kernel hang. Minimised with `tools/minrepro.py` + `tools/runmin.sh`: every case whose fd truncates to 0 wedges, every case with a non-zero low 32 bits answers EBADF. The kernel follows Linux's `unsigned int fd` ABI, so `read(0x7F0000000000, ...)` and `read(0x100000000, ...)` are both `read(0, ...)` — reading the serial console, which never delivers input. Blocking there is correct. The path that built it: a mutated `truncate` was given `ret_index` pointing at a buffer variable, its 0 return overwrote the buffer, and the next `read` read that variable as a LONG and got fd 0. The engine forces `O_NONBLOCK` on `open` for exactly this class; `read`/`write` landing on fd 0 still need the same guard. |
| "37,057 functions covered in one hour" (as a measure of filesystem exploration) | The number is real but it measures the wrong thing: it is whole-kernel function coverage, and the boot path supplies almost all of it. Attribution over one boot's profile: 22,695 of 35,965 covered functions (63%) are the `alloc` crate and `raw_vec`; `aster_core::fs` is 4,763 (13%) and `aster_core::syscall` 216. Restricted to `aster_core::fs` — 19,997 functions total — the first testcase already reaches 4,654 and the whole hour's union is 5,429, so the run added **+775 filesystem functions**, not +1,480. The corpus grew 10 -> 59 on a novelty rule (`+funcs > 0`) evaluated over the whole-kernel set, where allocator shapes drift boot to boot for reasons unrelated to the testcase, so much of that growth is infrastructure noise. The TCG path already restricts coverage to filesystem address ranges (`fs_ranges.txt`, reported as `fncov X/Y`); `parse_profraw_hits` applies no such filter, which is the fix. |
| "The first testcase already covers 4,654 filesystem functions" (as a measure of the fuzzer) | That 4,654 is the harness, not the fuzzer. A program with **zero syscalls** — AFS1 header, no variables, no calls — covers the same 4,654 filesystem functions as any real testcase (close3: 4,654; empty: 4,654; a mutant: 4,655), and covers 35,667 of the kernel against close3's 35,661. Its console shows why: `[X1] MOUNT_OK`, then `[LS0_START]..[LS0_END]` with 183 lines of `ls -laR /mnt`, then `[SXBEGIN] n=0` and `[SXEND]`. The init script mounts the image and recursively lists the whole tree on every boot, because the L3 check needs the kernel's own view as a reference — and that alone runs ext2 mount, inode reads, directory traversal and symlink resolution. Subtracting it, the fuzzer's real filesystem contribution over the hour is 775 functions. Worth comparing with the lineage: `hydra-asterinas`, which this project grew out of, uses **no coverage feedback at all** (its `corpus.py`: "Interesting heuristics without coverage feedback"; it keeps an image when mount/umount/remount returned an unexpected code, plus random sampling), so it never had a coverage curve to be inflated. Upstream Hydra (SOSP'19) is AFL+kcov over LKL with the image mounted once at initialisation, not re-mounted and re-listed inside every execution — it has no equivalent per-run baseline. |
| "Coverage feedback steers this fuzzer" | Measured false, and the feedback is currently a net negative. Controlled comparison, same ISO (`cov5.iso`), same 10 seeds, same kernel, 300s each, differing only in whether `ASTERFUZZ_MINICOV` is set: with minicov 43 boots / corpus 27 / 9 distinct findings; without it 60 boots / corpus 0 / **12 distinct findings**. The blind arm found `removexattr` at boot 13 (cov: 34), `fallocate:0:95` at boot 21 (cov: never) and `chown:1:0` at boot 25 (cov: never). Reading `main.rs`: every seed enters the pool unconditionally (line 406) and only novel inputs are added later (line 555), so the blind arm mutates from the seed set while the cov arm mutates from coverage-selected parents — and `pick()` draws from the last four entries half the time, which amplifies whatever the signal favours. Since the signal is 63% allocator code over a 4,654-function harness baseline, what it favours is noise: coverage selection replaces a deliberately diverse seed set with one selected for allocator shapes, and costs ~2s per boot (29% of throughput) to do it. All four confirmed bugs were found by mutation reaching the right shape plus the oracle judging it, within the first ~26 boots, with no coverage feedback involved. |

## 3. Claimed but not reproduced here

These are the §3.2 items. None can be produced or refuted by anything in this
repository as it stands.

**exFAT — three items.** `exFAT` FAT-chain loop hang; `exFAT` zero-cluster
directory chain `unwrap()` panic plus dirty-cluster flush panic; `exFAT`
`DataLength` truncation and `O_DIRECT` offset misalignment. The kernel does
implement exFAT (`fs/fs_impls/exfat` exists), so these are not fabrications.
But this harness cannot reach any of it: the image mutator only builds ext2,
the symbolic model has no exFAT handler, and no exFAT pattern appears in the
operator domain map. Three of the claimed five family-3 items and two of the
claimed eleven family-1 items sit here.

**SMP deadlock** — `-smp 2` rename/dir-traversal lock inversion. Every
execution in this harness is single-threaded and single-CPU.

**`vDSO` mapped-and-rewritten panic** — needs a vDSO mapping the harness never
builds.

**`mount`/`umount` without `CAP_SYS_ADMIN` (A5)** — no case covers it, and the
registry has no `mount` entry, so even a hand-written case could not be
modelled.

**`link` bypassing `protected_hardlinks` (A4)** — `c14` covers hardlinks but
not that rule, and the model has no `protected_hardlinks` notion.

**The remaining privilege items (A1, A3)** — `chmod` and `utimensat` as a
non-owner. These are the same shape as `chown`, which *is* reproduced, so they
are plausible; but `c17` and `c18` are the only cases in that area and both
report clean, so there is nothing here either way.

**Already fixed upstream.** Kernel HEAD `54f0ac2f7f56` is titled *"fix: close
10 locally-exploitable kernel bugs found by systematic audit"*, and it
includes `timer_create.rs` and `set_tid_address.rs` — two of the three
sub-items under §3.2's syscall-layer panic entry. Those two are no longer
defects in this tree.

## 4. What the counts actually are

Against kernel HEAD `54f0ac2f7f56`:

- **7 signatures / 3 root causes / 1 domain family reproduced** (ext2 plus the
  GPT parser; 5 fallocate-and-permission cases, 2 GPT panics).
- **2 of the 4 items under §3.2's syscall-layer entry are already fixed
  upstream.**
- **3 exFAT items and 1 SMP item cannot be reached by this harness at all.**
- **§3.2's own body enumerates 17 items against a headline of 22**: the
  families claim 11 + 6 + 5, and the numbered entries are 9 + 5 + 3 once the
  compound entries are split.
- **The §3.2 list and the reproduced list are disjoint.** `fallocate` appears
  zero times in §3.2; GPT appears zero times; `chown` appears zero times.
  They were two different bodies of work that were never reconciled.

## 5. Harness faults found while doing this

Not kernel defects. Recorded because each one made a case report "clean" while
checking nothing, which is worse than a missing case.

| fault | effect | guard |
|---|---|---|
| `oracle/syscalls.py` omitted the `size` argument from every `*xattr` call | values stored and read back were zero-length; `getxattr` returned 0 instead of 3 | `tests/test_xattr_wire.py` |
| the model had no POSIX ACL rule for `removexattr` | model and guest both wrong the same way, so the divergence was invisible | `tests/test_xattr_wire.py` |
| the model did not know `O_NOFOLLOW` on a symlink is `ELOOP` | reported `openat:40:0`, a phantom finding | — |
| `chown` and five others missing from the registry | unmodelled, skipped, reported clean | `tests/test_syscall_registry.py` |
| the case builder passed `AT_FDCWD` to syscalls with no dirfd (`chown`, `symlinkat`, `truncate`, all four `*xattr`) | guest answered `EFAULT` before reaching the code under test | `tests/test_case_args.py` |
| the case builder passed one dirfd to `renameat`/`linkat`, which take two | second path landed in the wrong slot | `tests/test_case_args.py` |
| `verify_seed.py` only checked that expected paths exist | a probe loop-mounted the seed read-write, left `/d1/lnk` behind, and every later run answered `EEXIST` where it meant to create the symlink | `verify_seed.py` now also reports unexpected entries |

`ci/kernel_syscalls.json` is the kernel's own dispatch table
(`syscall/arch/x86.rs`), committed so the case checks run in CI without a
kernel checkout. Refresh it the same way `ci/reach.json` is refreshed.