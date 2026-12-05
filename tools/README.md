# tools

Index of the tooling, grouped by what it is for. The CI workflows call ten of
these directly (`canary.py`, `cmin.py`, `reach.py`, `select_cases.py`,
`operators.py`, `verify_seed.py`, `draft_issues.py`, `mkseed2.sh`,
`mkcanary.py`, `smoke.sh`); the rest are for a human at a shell.

## The judging path — what CI runs

| Tool | What it does |
|---|---|
| `canary.py` | Replay selected cases from the canary manifest and any retained cases, then compare their signatures with the committed baseline |
| `cmin.py` | Distill a grown corpus by set cover (`--apply` copies the kept seeds with their sidecar files) |
| `draft_issues.py` | One Markdown issue draft per new signature — drafts only, opening is a human decision |
| `select_cases.py` | Which canary cases replay for a set of changed kernel paths |
| `reach.py` | Which syscalls can reach which kernel functions (generates `ci/reach.json`) |
| `operators.py` | The operator knowledge base: extract / draft / validate / plan against kernel sources |

## Routing a diff

| Tool | What it does |
|---|---|
| `diff_router.py` | Turn a kernel diff into a mutation budget: line ranges per file → domain rules (`ci/domain-map.json`) → reachable syscalls (`ci/reach.json`) → image/program weights. Files that reach no syscall push the weight to the image dimension; `--changed` routes paths without line ranges, `--json` for a machine-readable plan |

## Seeds and images

| Tool | What it does |
|---|---|
| `build-kernel.sh` | Clone and build the Asterinas kernel with `cargo osdk` (coverage-instrumented by default), producing the ELF the engine boots with `-kernel`, plus a `<kernel>.elf.toolchain` record the engine reads to pick matching coverage tools |
| `build-initramfs.sh` | Pack busybox, a static `sysexec` and an init that mounts nothing, leaving the disk mount to the program itself. Second argument is the filesystem (`ext2` default, `exfat`, `ramfs`): the init's before/after snapshot mounts use it, and the ramfs variant has no snapshot at all |
| `build-exfat-seed.sh` | Build the exFAT seed the engine takes with `-fs exfat`: `mkfs.exfat` plus the mkseed2 path table (minus symlinks/FIFOs/sockets) copied in through a loop mount, every name UPPERCASE because Asterinas' exFAT name hash rejects lowercase entries. Probes for a free loop device; `ASTERFUZZ_EXFAT_SEED=` reuses a prebuilt image |
| `mkiso.py` | Splice an initramfs into an existing coverage ISO at the ISO9660 level, under the size constraint grub imposes — only the Python runner still boots an ISO |
| `mkseed2.sh` | Build the 8 MB mutation-tuned ext2 image (permission ladder, sticky dir, xattrs, link sets) |
| `verify_seed.py` | Check the built image against the modes/types/owners its builder declares — the check that caught a delivered image with three inodes at mode 0 |
| `mkcanary.py` | (Re)generate the canary case programs |
| `seedan.py` | Standalone ext2 structural dumper: walk and print any image |
| `mkgeom.py` | Build geometry-variant seed images (the sweep that showed geometry is not a coverage lever) |
| `mkbatch.py` | Build the batch workload image (sysexec's `AFBATCH1` TOC) for the single-boot corpus replay |
| `mkiso.py` | Splice an initramfs into an existing coverage ISO at the ISO9660 level, under the size constraint grub imposes |
| `dumpsys.py` | Emit the engine's syscall table and operator values from `oracle/syscalls.py` and `ci/operators.json`, and a seed corpus from a directory of `.prog` files |
| `exfat_poke.py` | Structural exFAT pokes with checksum recompute (the same code the `--fs exfat` mutator uses; the hand-run entry point) |

## Coverage and blobs

| Tool | What it does |
|---|---|
| `blobfeatures.py` | Turn a raw profraw blob into a feature set (the engine's own novelty unit) |
| `blobnames.py` | Function names covered by a blob |
| `linecov.py` / `depthcov.py` | Line- and depth-level coverage reports |
| `exec_decomp.py` | Decompose a boot into its parts (cold boot, teardown, memsave) |
| `fsreplay.py` | Replay a recorded round through the model without booting |

## Reproduction and minimisation

| Tool | What it does |
|---|---|
| `minimize.py` | Shrink one finding's program in two phases, split the way syz-repro splits them: syntactic (drop unreferenced variables, no boot) then semantic (halving-granularity chunk deletion, then single-op passes in both directions, one boot per candidate). 40 → 3 ops and 49 → 3 variables on a real fchmodat case in 49 boots, then re-read from disk and booted once more |
| `repro.sh` | Boot a single program and keep the console |
| `smoke.sh` / `mksmoke.py` | Smoke tests: does a guest boot, does the oracle still agree with itself |
| `build_lkl.sh` | Fetch and build the pinned Linux reference library for the fixed ext2 regression. Run `LKL_LIB="$(bash tools/build_lkl.sh)"` at the repository root. |
| `lkl_regression.py` | Compare Asterinas and LKL errno for three fixed ext2 cases (open/close, truncate, mkdir/remove). [Build LKL and run the regression](../README.md#fixed-ext2-regression-with-lkl). |
| `linux_crosscheck.py` | Compare the model, guest and Linux or LKL errno for a supported finding. Agreement between the reference and the model corroborates the reported difference in guest behavior. Agreement between the reference and guest indicates a model artifact. A third answer is inconclusive. A failed fixture or replay-prefix evidence check yields no verdict. [Implementation](linux_crosscheck.py) |
| `reference_kernel.py` | The shared machinery of the differential: the Linux syscall numbers, which argument of which call is a path, and the two backends a replay runs against -- the host's own kernel, and LKL. The two differential tools used to carry their own copies of the syscall tables and the replay machinery; two copies drift, and the drift shows up as a divergence that is not one |
| `probe_model_vs_linux.py` | Ask Linux the questions the oracle's model answers, and put the model's answer next to it. A row that disagrees is a rule the model has wrong. `--kernel lkl` asks the second kernel instead, which says whether a disagreement is a rule the model got wrong or a kernel the model was never calibrated against |

### The two reference kernels

The differential asks a kernel what it would answer. It can ask the host's
own Linux, or LKL.

**LKL** (github.com/lkl/linux) is the Linux kernel built as an object file
that links into a userspace program. It runs the kernel's own VFS, its own
ext2 driver and its own permission checks, with the host supplying the I/O.
So it answers a syscall the way a real kernel does, on a real filesystem
image, without a virtual machine.

It is worth having here for two reasons: it is a kernel the project does not
otherwise test against, so it is a third opinion; and it is a *fixed* kernel,
so its answers do not move when the host is updated.

Follow the [LKL setup instructions](../README.md#fixed-ext2-regression-with-lkl)
to build the pinned library and set `LKL_LIB`. The other reference tools accept
the same shared library.

```sh
python3 tools/probe_model_vs_linux.py --kernel lkl \
    --lkl-lib "$LKL_LIB" --lkl-image fixtures/fix0.img

python3 tools/linux_crosscheck.py --kernel lkl \
    --lkl-lib "$LKL_LIB" --lkl-image fixtures/fix0.img \
    findings.json progdir
```

Five things differ from the host kernel, and each one is a way to get a
wrong answer rather than an error:

- **The syscall numbers.** LKL is numbered the asm-generic way, so
  `openat` is 56 there and 257 on x86-64, and `read` is 63 and 0. A call
  issued under the wrong number reaches a *different* call.
- **The calls it does not have.** The asm-generic table folded `chown` into
  `fchownat`, and LKL's kernel is old enough not to have the vector forms
  and the inotify calls. Those are aliased onto the calls it does have.
- **Its errno convention.** LKL returns the errno as a raw 64-bit word, not
  as a negative number: `ENOENT` comes back as `0xfffffffffffffffe`. Read as
  an unsigned number it is a huge positive value, and a check for "is it
  negative" would miss every error and treat it as a successful call.
- **Its descriptor table.** LKL's kernel starts with none, so the first file
  a program opens gets descriptor 0. The guest has the three standard
  descriptors, so its first open gets 3 -- and the number is what the
  program's own variables hold afterwards.
- **Its privileges.** LKL's kernel has credentials of its own, so the drop
  is a syscall into the library rather than a call on the host process.

And one thing that is not about LKL at all: a process that has dropped its
privileges cannot get them back, because the saved uid is what makes the
drop irreversible. So every replay runs in a child process, and every
program is answered as root -- which is who the guest's program is.

### What the two kernels say

On the 33 findings of a real run (`tune_c_combo/w0`):

```
                  the host's Linux        LKL
  true positives              16             16
  model artifacts            16              9
  inconclusive                2              2
  skipped                    27             34
```

and 15 of the 16 true positives are the *same* findings. The two that
differ are both about the machine rather than about the filesystem:

- `renameat2` with `RENAME_NOREPLACE` is `EINVAL` on the host, because the
  host's `/tmp` is an **overlayfs**, and overlayfs does not have that flag.
  LKL mounts an ext2 and answers it. The host's answer here is a fact about
  the host's filesystem, not about Linux.
- one `write` to a descriptor that was closed is `EBADF` on LKL and
  `EFAULT` on the host, because the two kernels have different things in
  their descriptor tables.

Both are the reason a second kernel is worth having: the host's answers
move with the host's filesystem, and a *fixed* kernel does not.

The model's own calibration table is answered the same by the model, the
host's kernel and LKL: 11 of 11 rules agree under both backends.

## Deployment — is this copy older than the code?

A workspace copy is deployed by copying files, not by `git clone`, so a data
file can be older than the code that reads it and nothing notices until a test
fails with a message about the data rather than the deployment.

| Tool | What it does |
|---|---|
| `checkdata.py` | Verify the data files against the code: every `confirmed` operator names a canary case the baseline carries, every `program` case has its file, and the engine's two committed tables match what the generator emits now. `--json` for a machine-readable report; exits 1 on a gap |

Run it after deploying to a box that has no git history:

```sh
python3 tools/checkdata.py
```

## Acceptance — the harnesses behind a layer's claim

| Tool | What it does |
|---|---|
| `priv_acceptance.py` | Write-side privilege invariant: legitimate write silent, escalation caught |
| `privread_acceptance.py` | Read-side privilege invariant: same, for bytes that leave the kernel |
| `crashcheck.sh` | Cut power mid-program, classify the resulting image against SymC3's case matrix |
| `checkboot.sh` | The guest-recovery half: mount a cut image and see what the kernel serves |
| `snapshot_isolation.py` | The snapshot isolation check: one boot, N restores, and every round must see a pristine filesystem and a pristine RAM. This is the property the oracle's contract rests on — a restored round that inherited the previous round's directory would be judged against debris |
| `mkisolation.py` | The workload for the isolation check: one program that probes the RAM for the previous round's marker, probes the filesystem for the previous round's directory, and leaves both traces behind |
