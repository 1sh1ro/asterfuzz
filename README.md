# asterfuzz

Coverage-guided syscall-sequence fuzzing for the [Asterinas](https://github.com/asterinas/asterinas) kernel.

A test case here is **a syscall sequence, not a byte blob**. A complete seed is an ext2
image, mounted, then a sequence of raw syscalls executed against it. The fuzzer
mutates both dimensions and judges the result on a real QEMU boot.

> 中文版见 [README.zh-CN.md](README.zh-CN.md)

```
engine/   Rust fuzzing engine (LibAFL 0.13). Mutations, corpus, coverage.
oracle/   Python model + three-layer differential oracle. Also a standalone
          two-dimension test driver of its own.
tools/    Seed image construction and a standalone ext2 structural dumper.
docs/     Design rationale, test results, and the evolution roadmap.
          FINDINGS_LEDGER.md is the one to read for "what has actually been
          found" — it is the accounting the other documents point at.
```

## The two dimensions

**Dimension A — the image.** Bit flips plus checksum repair, weighted by which
on-disk structure the target byte belongs to. The mutator aims its pokes:
a flipped `i_mode` is worth far more than a flipped data byte, because 96% of
a sparse image is data.

**Dimension B — the syscall program.** A mounted image plus an ordered list of
calls, each with named arguments. Because it is a parsed list rather than bytes,
it can be edited structurally: calls added, deleted, split, reordered, spliced
from another corpus entry, or have a single argument redrawn. These classes are
weighted separately.

The image is chosen first and frozen for the round; syscall mutation then runs
on top of it.

## The input program

The design starts from cross-call data flow. Filesystem bugs live in multi-step
state transitions, where one call's return value decides whether the next call
can reach the target state, and a byte blob cannot say "this argument is the
descriptor returned three steps ago". So the input is a variable table plus an
ordered list of calls, and it exists in that parsed form on both sides.

`oracle/program.py` (a port of Hydra's `src/combined/Program`) is the
host-side definition; `oracle/sysexec.c` parses the same wire format in the
guest. `AFS1` carries it between them and nothing else: the variable table and
the call list each carry their own count, so a reader needs no total length and
a writer needs no agreement with the reader.

| Part | What it holds |
|---|---|
| `variables` | named storage: integers, path strings, buffers |
| `syscalls` | nr, arguments, and which variable the return value lands in |
| `file_objects` | what the image held going in, and whether each object came from the image or from an earlier call |
| `active_fds` | descriptors the generator believes are live, as (variable index, path, kind) |

**An argument is a union: a literal, or an index into `variables`.** The whole
design turns on this. `openat` writes its return value into `v14` and the next
`close` refers to `v14`, so "the descriptor returned three steps ago" is an
index. link then unlink, create then fchown the handle, write then truncate then
read -- those dependencies are what a program can express and a byte stream
cannot.

**Where the return value lands is first class.** `Syscall.ret_index` names the
variable that receives it, and later calls use it as an argument. It is also the
source of a measured false positive in the ledger: a mutated `truncate` wrote 0
into a buffer variable, the next `read` read that variable as a `LONG` and got
fd 0, and reading the serial console never returns -- it looks like a kernel
hang. The harness forces `O_NONBLOCK` on `open` for exactly this class.

**The generator's belief and the judge's belief are kept apart.**
`Program.active_fds` is maintained by `Generator.track()`; the judge replays the
same program independently in the symbolic model. A generator that knows the
answer cannot report a divergence, and every confirmed finding in this project
came from the two disagreeing.

**File objects carry an origin tag.** `origin` separates objects the image
already had from objects the sequence is believed to have created. `show()`
prints them differently: printing both the same way makes a program look like it
starts from a tree it does not.

**Argument positions are gated by type.** A path position is filled only from
paths that actually exist in the image; a variable position accepts only the
types that position can take. A flags word pointing at a string is ASCII read as
a bitmask, which is `EINVAL`, which is a dead end.

**It is not executed as a shell script.** An earlier version wrote the workload
to `/tmp/w.sh` and ran it with `sh`, so what was under test was whatever the
shell parsed out of the bytes. The guest's `sysexec` now reads `AFS1` off
`/dev/vdb` and issues each call as a raw syscall from inline assembly (`sc6`),
with paths resolved relative to `/mnt`. Every call corresponds to the
`[SX n] name r=... e=...` line it prints, so reproduction and audit read the
same text.

**It prints.** `Program.show()` lays the program out as a list of
`[i] syscall(args)`, and that listing is the run's own log format. A test case
that cannot be printed is not inspectable, and an un-inspectable fuzzer is how a
week gets spent guessing.

## Judgement

Coverage comes from guest-internal source-based instrumentation (`minicov`):
the kernel is built with `--coverage` and prints the coverage buffer pointer
on normal exit or panic; the engine exports the raw profile via QEMU HMP
Monitor `memsave` and extracts function and region features using
`llvm-profdata` (replacing the earlier TCG plugin that never fired under KVM).
On top of that, three oracles judge what the kernel *did*, not just
which branches it took:

| Layer | Question | Signal |
|---|---|---|
| L1 | Did it crash or hang? | console markers, wall-clock ceiling |
| L2 | Did each call return the errno it should? | per-op comparison against a symbolic ext2 model |
| L3 | Did the filesystem survive the round? | re-mount, re-stat, compare the tree |

L2 is what makes this more than a crash hunt. A kernel that returns success
where Linux returns `EPERM` is caught even though nothing crashes and coverage
is identical.

Findings are deduplicated on a stable SHA1 key, so the same bug is reported
once no matter which mutation reached it.

## The path pool: following Hydra

Every path argument the mutator emits is drawn from a path that **actually exists
in the image**, rather than invented as a random name. This is Hydra's
`src/istat/istat` step: mount the image, walk it, export it as a list of
(path, type), and let the mutator fill path arguments from that list.

`engine/src/image.rs` is the Rust version. It parses the seed image once at
startup and hands back a pool partitioned by type — `dirs` / `non_dirs`,
matching Hydra's `avail_dirs` / `avail_non_dirs`. `want_for` picks the partition
per syscall the same way Hydra's mutator does: `getdents64` and `rmdir` draw a
directory, `unlink` draws a non-directory, the creating calls alternate between
an already-taken name and a fresh leaf under a real directory (Hydra's
`rand_path()`).

Why this matters is measured, not argued. Before the fix there were two
independent defects stacked:

The engine had **no path pool at all**. `pick_ref` filled a path position with a
random integer 30% of the time and a random variable 70% of the time, so every
newly inserted call hit whatever happened to be lying around. Real paths showed
up in the corpus only because the 12 seed programs carried them and mutation
happened to keep them.

Worse, **the corpus and the image disagreed**. The programs in `-seeds` had been
generated against `seed_ext2.img` while the run mounted a different image.
The two share only `d1` and `lost+found`, so 66% of path arguments were stale
names that exist only in the old image, 20% were invented, and only 12% were
real.

With both fixed, the same corpus is **76% real paths, 0% stale**.

What says it best is the guest's errno distribution, counted straight out of the
serial logs (`[SX n] <syscall> r=… e=…`):

| errno | before the path pool (random paths, 15115 ops) | after the path pool (real paths, 6517 ops) |
|---|---|---|
| `0` success | 12.8% | **57.2%** |
| `ENOENT` | **42.0%** | not in the top seven |
| `EINVAL` | 13.8% | 23.2% |
| `EACCES` | 7.7% | 2.6% |
| `EBADF` | 6.7% | 6.0% |
| `EEXIST` | 5.0% | not in the top seven |
| `EOPNOTSUPP` | 3.0% | 2.3% |
| `EFAULT` | not in the top seven | not in the top seven |

Two fifths of the before-column calls were looking for a path that was never
there; that is gone, and the success rate went from one call in eight to better
than one in two. The syscalls that dominate the log change with it: before, the
top three are `getxattr` (2270), `mkdirat` (1693) and `unlinkat` (1674), a wall
of calls doomed to fail; after, they are `openat` (1078), `fsync` (572),
`fchmodat` (416) and `utimensat` (413), which are actually touching the
filesystem.

The remaining 23% of `EINVAL` is the next thing to clean up. Matching every
EINVAL-returning call back to the arguments it was actually given names three
specific defects, rather than one vague "the arguments are garbage":

**`Flags` positions were being re-pointed at an arbitrary variable.** The
"point this argument at a different variable" operator did not distinguish
argument kinds, so a flag word ended up holding the address of a path string
and the kernel read ASCII as a bitmask — `renameat2` was called with flags =
0x35, which is the character `'5'`, and `statx` with 0x0d00. That is EINVAL,
and EINVAL is a dead end: the call never reaches the syscall body.

**`Buf` positions had the same problem**, path strings included, so
`readv(fd, <address of "d1/a_rw">, 64)` made the kernel read
`{iov_base = "d1/a_rw", iov_len = 8}`.

**`pick_flags` kept each gate bit independently with probability 1/2.** That
makes the empty set a 1-in-2^n outcome and every other outcome a combination
the table never promised was valid. `renameat2`'s gate is
`NOREPLACE|EXCHANGE|WHITEOUT`, and 5 of its 7 subsets are combinations Linux
rejects outright (`WHITEOUT` may not be combined with anything else). A gate is
an OR of legal bits; it is not a claim that their subsets are legal.

All three are fixed: `Flags` and `Const` positions no longer participate in the
re-point operator, `Buf` positions only draw non-string variables, and the empty
set is now the modal outcome of `pick_flags` rather than the rarest.

`oracle/mkseeds.py` generates the corpus from the image's own tree, which makes
that directory a function of the image rather than an artefact that has to be
kept in sync by hand.

## Running it

The engine needs a coverage-instrumented Asterinas image (`--coverage`), an initramfs carrying `sysexec`, and host `llvm-profdata`:

```sh
cd engine
cargo build --release
./target/release/asterafl -seedimg /path/to/seed.img -seeds /path/to/corpus -oracle oracle_bridge.py
```

`-seedimg` is worth its own note. It used to be a compile-time default, and the
only symptom of it pointing at the wrong image was that the fixtures were built
from the wrong one and the programs were judged against it too. The startup log
now prints which file it read and how large a path pool came out of it.

The oracle package runs standalone too, and can drive both dimensions without
the Rust engine at all:

```sh
python -m oracle.main --help
```

See `engine/README.md` for the full invocation, the throughput ceiling, and how
to reproduce a finding.

## The operator knowledge base

The generator's out-of-range havoc used to draw from five fixed literals and
two random numbers. That is not bad luck, it is arithmetic: out of the whole
64-bit space, the values worth trying are the ones sitting next to a boundary
somebody else wrote down — `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` will
essentially never come out of `randrange(0, 1 << 64)`.

`ci/operators.json` is a table of those values, each tied to the code that makes
it interesting. It is read once when a `Generator` is constructed, and after
that it costs one dict lookup per havoc. **With no knowledge base the generator
behaves exactly as it did before**, which is what makes the file safe to grow.

Measured over 4000 out-of-range draws for `fallocate`'s mode argument: without
it, the four modes worth testing account for 13% of draws (and that is `0`
falling out of the generic pool by luck). With it, 96% — while the generic pool
still keeps its share, because a knowledge base that could only emit its own
values would make the run narrower than the one it replaced.

```sh
# what a Rust function is made of, as a digest
python tools/operators.py extract /home/ubuntu/asterinas/kernel/core/src/syscall/fallocate.rs

# a skeleton entry, anchored and pre-filled, waiting for a value and a reason
python tools/operators.py draft <file> --symbol try_from \
    --syscall fallocate --arg 1

# does every anchor still mean what it said it meant?
python tools/operators.py validate

# a diff, turned into the operators worth running now
python tools/operators.py plan --changed kernel/core/src/syscall/fallocate.rs
```

Anchors are `{file, symbol, sha256}` — a symbol name and the hash of *that
function's body*, never a line number. Upstream moved `parse_gpt` down a few
lines without fixing any of its three bugs, which turned a line-keyed baseline
into four phantom fixes and four phantom regressions on the same kernel.
`validate` reports that as `edited` (the entry needs re-reading), `moved` (the
symbol changed file), `ambiguous` (the name was never specific enough) or
`gone`; the last three fail CI. The same check covers `ci/domain-map.json`,
whose patterns had rotted into 29 rules that could not match a real file.

`l0.yml` runs the tree-bound half on the fuzzing host, and the rest on a stock
runner.

## Building a seed image

`tools/mkseed2.sh` builds an 8 MB ext2 image tuned for mutation rather than for
realism — 8 block groups, 116 inodes at 83% block occupancy, a full permission
ladder (0000 through 0755 plus setuid and setgid), a sticky directory, a
root-only subtree, a 5-name hardlink set, real xattrs, a FIFO, a socket, and
seven symlinks covering resolving, dangling, self-looping and long targets.

That last property is the one that matters. A realistic-but-sparse image sends
almost every random bit flip into free space or file data. This one was measured:
the same 35-syscall program reaches **2152 edges (plugin-era
measurement) against this seed versus 1755 against a conventional 12-inode
image**, and the guest's errno distribution goes
from "almost all `ENODATA`" to a spread across `ENOENT`, `OK`, `EINVAL`,
`EEXIST`, `EOPNOTSUPP`, `EISDIR`.

Inspect any image with:

```sh
python tools/seedan.py seed_ext2_v2.img
```

**Check the image against its intent, not against its build log.** The four
`debugfs` passes each report success on their own and `e2fsck` reports the
filesystem clean, and the image can still come out with modes nothing asked for.
That happened: the deployed image carried `/d1` and `/d1/a_ro` at mode 0 instead
of 0755 and 0444, and `/d1/a_rw` at 0666 instead of 0644. Every permission
comparison made against it was quietly distorted, and nothing noticed, because a
wrong mode prints exactly like a right one. `tools/verify_seed.py` reads the
finished image back through `debugfs` and compares 51 paths — modes, types,
ownership, all seven symlink targets, and the hardlink set's link count —
against the table `mkseed2.sh` declares:

```sh
python3 tools/verify_seed.py /path/to/seed.img   # exits 1 on any mismatch
```

It is called at the end of every build by `mkseed2.sh`, so the failure lands on
the build that caused it rather than on some later run.

## Status

### The 400-iteration run

A full 400-iteration run on the path-aware corpus: **394 boots, 33 corpus
entries, a 3538-edge union (plugin-era measurement), zero hangs, zero launch
failures, 21.9 s/exec** —
the first complete run where both failure columns stayed at zero throughout.
(An earlier full run on the previous, random-path corpus had reached 3493 edges,
plugin-era, with 27 entries, so the path-aware corpus passes it at equal iteration count.)

Six findings came out of that run. Two are the confirmed `fallocate`
divergence. Two were defects of our own model, one fixed and one documented. The
two L3 growth records could not be reproduced when re-checked and are retracted
(below). Every finding that survived had to reduce against a control: take the
call the finding named, recover the arguments it actually received, and run the
same call on the server's own Linux against the same image and the same uid.

Those six are only what *this* run happened to reach. `docs/FINDINGS_LEDGER.md`
is the accounting that supersedes them: it lists every signature the canary
pins today, separates the ones that reproduce from the ones that were merely
claimed, and records what was withdrawn and why. Read that, not a count in a
status section, when you want to know what has actually been found.

Getting to a run that runs clean at all cost three harness defects,
described next — two of which had been silently corrupting every earlier run.

### Three harness defects between the first attempt and a clean run

The first full attempt aborted after 25 boots. The cause was not a fuzzer bug,
and it took three separate experiments to pin down.

**1. The workload image could be one sector long.** The engine writes the
mutated program to `ops.img`, which is a second virtio block device. Sector
alignment is not enough: Asterinas parses a GPT header at LBA 1 *before* the
device is handed to the rootfs, and `parse_gpt` unwraps the result of that read
(`kernel/core/comps/block/src/partition.rs:214`). A mutator that drops ops can
strip a program down to 512 bytes, so that read lands past the end of the device,
returns `InvalidArgs`, and the guest panics during device init — before
`sysexec` runs at all. Since no `[SXBOOT]` is ever printed, such a boot scored as
a 0-feature success and quietly diluted the corpus.

Varying only the workload length, on one image:

| `ops.img` | exit | console | panic | `[SXBOOT]` |
|---|---|---|---|---|
| 4874 B (a real program) | 33 Success | 33 KB | no | yes |
| **512 B** | **65 Failure** | 8.6 KB | **yes** | no |
| 4096 B | 33 Success | 32 KB | no | yes |

The payload is now padded to 4 KiB — the smallest size that is both a sector
multiple and comfortably past the two-sector minimum.

**2. A panic before `[SXBOOT]` was reported as a run, not a failure.** Padding
closes the hole we hit, but the class of bug is real and could recur. Any
`Uncaught panic` before the boot marker is now returned as a launch error rather
than a result, so the run aborts loudly instead of scoring a boot that never
executed a syscall.

**3. Every "kernel hang" in the diagnostic run was the fuzzer blocking on a
FIFO, and it was costing a third of the run.** That run recorded 5 hangs
in 17 iterations at 63 s/exec against the usual 22 s. Every one was the same
call:

```
openat(AT_FDCWD, "d2/sub/fifo2", O_RDONLY|O_LARGEFILE, 0o41750)
```

`O_RDONLY` is flags `0` and `32768 & 3 == 0`, so this is a blocking read-only
open of the FIFO the seed image carries. POSIX says a FIFO opened `O_RDONLY`
with no peer blocks until someone opens the other end, and nothing ever does.
Linux blocks identically on the same image, as the same uid — so Asterinas was
correct and the fuzzer was wrong. It was not a hang; it was a 150-second sleep
charged to the kernel.

The fix is one bit in both generators (`mutator.rs` and `generator.py`): force
`O_NONBLOCK` onto every `open`, the same way `O_CREAT`/`O_EXCL` were already
reconciled against the path it was handed. It costs nothing on a regular file or
a directory, and the finished run recorded **0 hangs** across all 400
iterations.

### A kernel bug with no syscall in it

The padding fix was the wrong place to stop. Chasing it produced something
cleaner: `parse_gpt` validates nothing, and four different malformed headers each
panic the guest. Linux attaches all four images and reports "failed to read
partition table" for every one.

| case | trigger | Asterinas | Linux |
|---|---|---|---|
| D (control) | valid signature, in-range fields, **zero CRC** | boots clean | fails to read partition table |
| A | `size_of_partition_entry = 0` | **panic: divide by zero, partition.rs:223** | fails to read partition table |
| B | `size_of_partition_entry = 1024` | **panic: divide by zero, partition.rs:224** | fails to read partition table |
| C | `partition_entry_lba = 0x00FFFFF0` | **panic: `InvalidArgs` unwrap, partition.rs:228** | fails to read partition table |
| E | device is 1 sector | **panic: `InvalidArgs` unwrap, partition.rs:214** | n/a |

The control row is the informative one. Linux *also* rejects the well-formed
header, because its CRC is zero — so Linux's validation is stricter than
Asterinas's. But that is the wrong way round to be wrong. A missing CRC check
produces a rejected disk; a missing length check produces a guest that panics
before it runs a single syscall, on any untrusted block device.

Full write-up, verbatim panics, and a three-line fix:
`docs/github_issue_gpt_partition_parse_panics.md`.

### The confirmed divergence: `fallocate`

Loop-mounting `seed_ext2_v2.img` and calling it on real Linux as root, then
issuing the same calls in the guest against the same ext2 image on the same
one descriptor:

| mode | Asterinas | Linux |
|---|---|---|
| `0` (plain allocate) | **`0`, success** | `EOPNOTSUPP` (95) |
| `1` `KEEP_SIZE` | `EOPNOTSUPP` | `EOPNOTSUPP` |
| `2` `PUNCH_HOLE` | `EOPNOTSUPP` | `EOPNOTSUPP` |
| `3` `PUNCH_HOLE｜KEEP_SIZE` | **`EOPNOTSUPP`** | **`0`, success** |
| `5`, `64`, and every other mode tried | `EOPNOTSUPP` | `EOPNOTSUPP` |

ext2 does not implement `fallocate`. Linux answers `EOPNOTSUPP` for every mode
**except one** — `PUNCH_HOLE|KEEP_SIZE`, which the generic path can carry out by
punching holes in blocks that are already allocated, so it needs no allocate
operation of its own. That is the whole shape of the bug: Asterinas has the
answer right way round for the only two modes anyone calls, reporting success
where Linux refuses and refusing where Linux succeeds.

Reporting success without reserving anything is the serious half. A program
that relies on preallocation to guarantee later writes cannot hit `ENOSPC` is
silently misled; the file size is unchanged afterwards, so nothing was
reserved.

**This corrects a misdiagnosis that survived a long way into the run.** An
earlier version of this section reported a wider bug: `EINVAL` for mode 0, and
success for modes 5 and 64. All three were artefacts of *our own* model, which
had the arguments of `fallocate` in the wrong order — it read `mode` out of the
fourth slot instead of the second. Every "mode N returns X" claim was really
"some other argument happened to contain N". The `EINVAL` attributed to mode 0
was the offset/length range check firing on a shuffled call; the successes for
modes 5 and 64 were calls where the kernel read an *offset* as the mode. With
the order fixed, modes 5 and 64 turn out to agree with Linux at `EOPNOTSUPP`,
and mode 0 does not return `EINVAL` at all.

The lesson generalises past this syscall: **a differential finding is only as
good as the reference, and a reference that is itself a model needs its own
control run.** The first evidence for the bug — `EINVAL` at `offset=2147483648`
against `EOPNOTSUPP` at `offset=2769` — looked exactly like `off_t` being
handled as 32 bits, and the offset sweep that ruled that out was itself run
through the wrong-order model. The small C control compiled and run on the
server's own Linux is what settled it.

The run reached the same bug from two directions, and the findings around
it are worth writing down together because they disagree about *which* thing is
wrong:

| dedup key | model said | guest said | what it is |
|---|---|---|---|
| `fallocate:0:95` | `EOPNOTSUPP` (95) | `0` | the confirmed divergence |
| `fallocate:95:0` | `0` | `EOPNOTSUPP` (95) | the confirmed divergence, other mode |
| `fallocate:13:22` | `EACCES` (13) | `EINVAL` (22) | **our** model, fixed |
| `integrity:…` (L3) ×2 | size 100 | 16384 / 11219 | **retracted on re-verification** |
| `fsetxattr:9:95` | `EBADF` (9) | `EOPNOTSUPP` (95) | **our** model (stdio fd), guest matches Linux |

Both confirmed signatures are pinned in `canary/known-divergences.json` with the
cases that reproduce them, so a future build that stops producing either one is
reported rather than ignored.

The second is entirely ours and is now fixed. `sc_fallocate` used to answer
`EACCES` for a descriptor that is not open for writing; Linux checks the
descriptor first and answers `EBADF`. Getting this right turned out to need
more than swapping one constant, so it was measured rather than reasoned about.
Sweeping modes 0–63 against both an `O_RDONLY` and an `O_RDWR` descriptor on the
seed image, as uid 1000:

- **`0x04` is not a flag.** It is a reserved codepoint in this kernel's
  `uapi/linux/falloc.h`, outside `FALLOC_FL_SUPPORTED_MASK`, so any mode
  carrying it is rejected outright. The old model treated it as
  `NO_MODIFY_SIZE`, and separately mistook `0x40` (`UNSHARE_RANGE`) for
  `INSERT_RANGE`.
- **The order of the checks is most of the behaviour.** Flag validation runs
  *before* the `FMODE_WRITE` test, so a bad mode reports `EOPNOTSUPP` or
  `EINVAL` even on a descriptor that was never opened for writing. 30 of the
  64 measured modes answer `EOPNOTSUPP` purely because of which check fires
  first.
- **ext2 is not unimplemented.** Of modes 0–63 on a writable descriptor exactly
  one — mode 3, `PUNCH_HOLE|KEEP_SIZE` — succeeds. Punch hole keeps the size, so
  no `fallocate` on ext2 ever moves it.
- **A descriptor's access rights are fixed at open.** The run constantly
  opens a file as root, then `setresuid(1000)`, then calls on the descriptor it
  already holds. The model used to re-check the mode bits with the *current*
  uid and answer `EACCES`; the control kernel does no such revalidation — on a
  held `O_RDWR` fd of a 0444 file, `fallocate`/`ftruncate`/`write`/`read`/`readdir`
  all kept succeeding through `chmod 0000`, through `setresuid(1000)`, and
  through both at once, while a fresh `open` in the dropped state was refused.
  `vfs_fallocate` revalidates through `f_cred`, the credentials captured at
  open, which runs no DAC mode-bit check. The same wrong re-check sat in
  `ftruncate`, `read`/`write`, and `getdents64`; all five are gone, and the
  open-path checks — which correctly use the current uid — are untouched and
  still covered by the check.

The fixed model reproduces all 128 measured combinations exactly, plus the
held-fd cases; `oracle/_fallocate_check.py` runs both families and fails loudly
if any of them regresses. The fix was held back until the run finished —
the oracle calls `model.py` on every run, and an edit mid-run would have
made the findings incomparable across rounds — and is now deployed.

The `fsetxattr:9:95` finding reduced to a model defect too, and the kernel is
right in an instructive way. The program called
`fsetxattr(0, "d1/a_priv", …, 4)`: fd 0 is stdin, which is open, so the call is
not `EBADF` — and the name has no xattr namespace prefix, and namespace
validation answers `EOPNOTSUPP` before permission is ever consulted. Measured
on Linux: `fsetxattr(0, "d1/a_priv")` → `EOPNOTSUPP`; `fsetxattr(999, …)` →
`EBADF`; `fsetxattr(0, "user.a_priv")` → `EPERM`. Exactly the guest's split.
Our model does not track the stdio descriptors, so it answered `EBADF`. That
limitation is documented rather than papered over: descriptors the program
never opened but that happen to be valid (0/1/2) are outside its fd table.

Re-replaying a frozen snapshot of 138 recorded programs against the live and the
fixed model measures what the defect had been costing: **99 manufactured
findings removed** (58 `fallocate:0:22`, 40 `fallocate:13:22`, 1
`ftruncate:13:0`), all of them attributable to the wrong argument order and the
EACCES-instead-of-EBADF rule. That re-run also *inverted* the surviving
signature, which is the clearest evidence that the old reading was wrong: what
had been recorded as "Linux answers `EOPNOTSUPP` where the guest answers
`EINVAL`" is, with the order fixed, "the guest answers `0` where Linux answers
`EOPNOTSUPP`", on a second case that the old order could not even express.

### Guest errno distribution, random-path seeds against path-aware seeds

Counted from the `[SX n] <name> r=<ret> e=<errno>` lines the guest prints. This
is model-independent — it records what the kernel said, not what we predicted.

| | random-path corpus | path-aware corpus |
|---|---|---|
| boots with a workload | 377 | 366 |
| calls | 10423 | 10653 |
| success | 60.0% | 32.8% |
| `EINVAL` | 22.6% | 18.8% |
| `EBADF` | 5.8% | 14.3% |
| `EACCES` | 1.7% | 10.8% |
| `EPERM` | 3.0% | 6.2% |
| `EISDIR` | 0.6% | 1.1% |
| `EOPNOTSUPP` | 1.7% | 6.9% |
| `ENOTDIR` | 0.8% | 3.0% |
| `ENOSPC` | 1.2% | <0.1% |

The two runs differ only in their seed corpus — the path-aware one reads real
paths out of the image, the earlier one generated random path bytes — so this
is a fair A/B of the generator, not of anything else. The call samples are the
same size (10,653 vs 10,423). What it shows is breadth: the random-path corpus
spent 60% of its calls on calls that simply succeeded, which gives the oracle
almost nothing to discriminate on; the path-aware corpus leaves two thirds of
its calls on error paths that have to be modelled correctly or they become
findings.

### Where the kernel is right

The same probe cleared up several things that looked like candidate privilege
bugs. The kernel gets them right:

- `truncate("d1/a_ro", 8192)`, where `d1/a_ro` is owned by uid 1000 with mode
  0444 and the caller is euid 1000 with an empty capability set → guest
  `EACCES`, Linux `EACCES`.
- `setresuid(0,0,0)` after `setresuid(1000,1000,1000)` → guest `EPERM`, Linux
  `EPERM` (`CapEff` falls from `000001ffffffffff` to `0`, so it cannot climb
  back). **Capabilities really are dropped**; this is not a privilege escalation.
- `fchmodat` on a file the caller owns, euid 1000 → guest `0`, Linux `0` (an
  owner may chmod regardless of the current mode).

So `fchmodat:1:0`, `setresgid:1:0` and `openat:13:0` — the "kernel allowed it,
the model predicted EPERM/EACCES" findings — are **model defects**. The guest
runs as root (`/bin/sysexec 0`), and the model had already gone astray earlier in
the same run; all three carry `[model state differs from here on]` in the detail.

### A three-way divergence on `removexattr`

`removexattr:61:1` has all three disagreeing: the model expected `ENODATA` (61),
the guest returned `EPERM` (1), and Linux returns **`0`**. The Linux answer comes
from a measurement: ACL names are intercepted before namespace dispatch
(`getxattr` on the same names still returns ENODATA), so removing an ACL that was
never set is defined to succeed. On the same image `user.foo` → `ENODATA`,
`system.foo` → `ENOTSUP` and `trusted.foo`/`security.foo` → `EPERM` all behave as
expected; only the ACL names miss. The model applied `getxattr` semantics to
`removexattr`, which is half a model defect.

### Model defects already fixed

`mknodat` did not validate the `S_IFMT` field and created a node for any mode.
Linux accepts only `S_IFREG`, `S_IFIFO`, `S_IFSOCK` and the two device types,
treats an absent type as `S_IFREG`, and answers `EINVAL` for `S_IFLNK` and for
`0o110000`. The run reaches `0o110000` by mutating the mode word, so the
model built a file the kernel never created and L3 reported it as a missing
path. Fixed.

`readv:0:22` was an engine defect: a buffer argument was re-pointed at a string
variable, turning the call into `readv(fd, <address of "d1/a_rw">, 64)`. Buffer
indices now filter out `T_STRING`. Fixed in the engine, confirmed gone, and
not seen in any run since.

The known next bottleneck is documented rather than hidden: every execution is a
full QEMU boot, ~22 seconds, with no snapshot restore. See the throughput ceiling
section of `engine/README.md`.

`docs/DESIGN_AND_ROADMAP.md` covers the technical lineage from Hydra and LFUZZ,
the full run data, and the planned diff-aware routing and snapshot work.
`docs/ORACLE_DESIGN.md` (Chinese) is the design answer to what an oracle for a
*Rust* kernel should look like. Its flagship proposal targets the one promise a
C kernel cannot even make: Asterinas ships a complete per-thread panic-recovery
machine (`catch_panics_as_oops` around every user task, `oops.rs`) whose switch
is hard-wired off — flipping it turns a panic from a run-ending abort into an
observation point, with survival, on-disk-aftermath, leak and oops-storm
verdicts on what the panic leaves behind. Supporting proposals cover
panic-site inventory as a second coverage metric, failure atomicity, the
errno-mapping matrix, resource census and hang triage.
`docs/PILOT_PROPOSAL.md` (Chinese) is the full proposal written for the
Asterinas pilot program: the filesystem-fuzzing background with readings of
Janus (S&P '19) and Hydra (SOSP '19), the migration engineering inventory with
an honest comparison against both, the measured bugs and coverage, and a
tiered CI/CD design (differential canary + known-divergence registry +
incremental corpus) that never runs a full run on the per-commit path.
`docs/` also carries four written-up kernel bugs with reproducers, plus the patch
for one of them: the GPT partition parser panics, `fallocate` returning success
on ext2, `removexattr` mishandling POSIX ACL names, and the xattr name-before-path
ordering bug.

`oracle/_fallocate_check.py` is the pattern worth copying for any syscall the
model gets wrong: measure the control kernel across the full input space rather
than across the cases you happened to think of, transcribe the answers into the
check, and make the check part of the tree.

## Note on configuration

`oracle/config.py` defaults to paths on the machine this was developed on
(`/home/ubuntu/...`), and every one of them is overridable: `ASTERFUZZ_WORKDIR`,
`_QEMU`, `_CPU`, `_ACCEL`, `_ISO`, `_SEED_IMAGE`, `_OVMF`, `_ASTERINAS`, `_MINICOV`,
`_MON_SOCK`, `_LLVM_PROFDATA`, `_KERNEL_ELF`, `_LD_LIBRARY_PATH`, `_HYDRA_CORPUS`,
`_HYDRA_MUTATOR`. `ASTERFUZZ_SKIP_BUILD=1` makes the oracle use a prebuilt ISO,
so a box without a kernel source tree can still run campaigns.
