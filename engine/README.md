# asterafl

The Rust engine runs ext2 test cases and manages program mutation, coverage
feedback and the corpus. The [Python oracle](../docs/ORACLE.md) uses the
same rules for the engine and the reference runner.

[简体中文](README.zh-CN.md) · [Architecture](../docs/ARCHITECTURE.md)

## Quick start

```sh
# 1. Build the engine (inside engine/)
cargo build --release

# 2. Build the kernel and the initramfs (first run clones Asterinas, a few minutes; rebuilds take about one)
bash tools/build-kernel.sh        # produces engine/target/asterinas.elf, coverage-instrumented by default
bash tools/build-initramfs.sh     # produces engine/target/initramfs.cpio.gz

# 3. Prepare the run directory and the seed image
bash tools/mkseed2.sh ~/af-run/seed_ext2.img

# 4. Run
engine/target/release/asterafl -workdir ~/af-run \
    -kernel engine/target/asterinas.elf -initrd engine/target/initramfs.cpio.gz \
    -coverage
```

Without `-t` the run goes until you press Ctrl+C. The engine prints its
summary and exits; press Ctrl+C twice to end it at once. To bound the run,
pass `-t 1800` (seconds). Results land under `~/af-run/out/`.

### Requirements

| | |
|---|---|
| Packages | `qemu-system-x86`, `e2fsprogs` (provides `mke2fs` and `debugfs`); the kernel build also needs `gcc`, `make`, `flex`, `bison`, `bc`, `git` |
| Python | 3.10 or newer. Standard library only, nothing to install |
| Rust | rustup; the toolchain follows Asterinas' `rust-toolchain.toml` |
| Acceleration | KVM by default, which needs read/write access to `/dev/kvm`. Without it, pass `-accel tcg`; measured here at about 11 seconds per boot against about 3 with KVM |

No OVMF, GRUB, xorriso or Nix anywhere. QEMU boots with `-kernel` directly;
there is no firmware and no image layer.

### The three artifacts

The **kernel ELF** (`-kernel`) is built by `tools/build-kernel.sh`: it clones
Asterinas to `/root/asterinas` (a second argument points at an existing
checkout) and runs `cargo osdk build`, instrumented by default (`COVERAGE=1`).
The script records the toolchain that compiled the kernel beside it, as
`engine/target/asterinas.elf.toolchain`; the engine reads that record to pick
`llvm-profdata` — only the LLVM that compiled the kernel parses its profraw,
so the match is automatic. Build with `COVERAGE=0` and `-coverage` fails.

The **initramfs** (`-initrd`) is packed by `tools/build-initramfs.sh`: busybox,
a statically linked `sysexec`, and an init that leaves the mount to the
program — **the program's first call is
`mount("/dev/vda","/mnt","<filesystem>",...)`; init mounts nothing before it**.
Init takes a filesystem snapshot before and after the program (mounting the
same disk), which the L3 judgement compares. The second argument picks the
filesystem: `bash tools/build-initramfs.sh engine/target/initramfs-exfat.cpio.gz exfat`;
the artifacts are kept per filesystem.

The **seed image** (`-seedimg`, default `seed_<fs>.img` in the run directory)
is built once per filesystem:

| `-fs` | Seed image | How | Path names |
|---|---|---|---|
| `ext2` (default) | `seed_ext2.img` | `bash tools/mkseed2.sh ~/af-run/seed_ext2.img`, no root | lowercase |
| `exfat` | `seed_exfat.img` | `bash tools/build-exfat-seed.sh engine/target/seed_exfat.img`; needs root and a free loop device (the script probes for one; `ASTERFUZZ_EXFAT_SEED=` points at a prebuilt image instead) | **UPPERCASE** |
| `ramfs` | none | A memory filesystem. The engine lays a blank placeholder disk so vda exists; the program mounts it and starts from an empty root | lowercase |

The uppercase exFAT names are not a style choice: Asterinas' exFAT driver
hashes the stream name from the case it sees while the on-disk hash covers the
uppercased name, so a lowercase entry fails the hash and the directory listing
truncates to an empty root at the first failure
([FINDINGS_LEDGER §3](../docs/FINDINGS_LEDGER.md#3-claimed-but-not-reproduced-here)).
The seed, the path pool and every corpus program's path variables are all
uppercased; miss one and every call answers ENOENT.

### How a program executes

Every round is a cold boot: the kernel, the initramfs and two virtio disks (the
seed image on `/dev/vda`, the program image on `/dev/vdb`). Init starts
devtmpfs and calls `sysexec`, which reads the AFS1 program from `/dev/vdb` and
issues its calls one by one starting at `mount`. Each call prints one serial
line, `[SX n] name r=<ret> e=<errno>`. When the guest exits, the kernel prints
`#### Coverage: <address> <length>` and the engine saves that memory as a
profraw file through the QEMU monitor.

### What the first run looks like

Startup builds the fixture pool, then runs every seed in the corpus once, and
only then starts mutating. A round with evidence collection is about 7 seconds
under KVM, so the 37 committed seeds take several minutes before any mutation
happens. A `-t 60` run therefore ends during the seed pass. That is expected.
Give the run real time to see mutation: `-t 600` or more.

The `[afl] done:` line is the summary. `boots` is how many virtual machines
were started and `distinct_findings` is the number of findings. Replayable
cases for any finding are under `out/queue/`.

### Common combinations

```sh
# Coverage feedback, 4 workers in parallel, 2 hours
asterafl -workdir ~/af-run -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs.cpio.gz -t 7200 -coverage -workers 4

# exFAT: the initramfs and the seed image are both built for exfat
bash tools/build-initramfs.sh engine/target/initramfs-exfat.cpio.gz exfat
bash tools/build-exfat-seed.sh engine/target/seed_exfat.img
asterafl -workdir ~/af-run -fs exfat -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs-exfat.cpio.gz -seedimg engine/target/seed_exfat.img -t 600

# ramfs: only the initramfs; there is no seed image. The corpus defaults to
# engine/ramfs-seeds/ -- ramfs mounts empty, so the canary corpus answers
# ENOENT on its first path call; its own seeds build first (mkdir, open
# O_CREAT, write) and then exercise what they built.
bash tools/build-initramfs.sh engine/target/initramfs-ramfs.cpio.gz ramfs
asterafl -workdir ~/af-run -fs ramfs -kernel engine/target/asterinas.elf \
    -initrd engine/target/initramfs-ramfs.cpio.gz -t 600

# Reproducible with a fixed seed
... -t 600 -seed 12345
```

Turning on `-coverage` is recommended. Without it the engine judges only by
crashes and errno and keeps no input that reached new code; the log says `BLIND`.
Instrumentation is a build-time choice: `build-kernel.sh` has it on by default,
`COVERAGE=0 bash tools/build-kernel.sh` turns it off.

## Options

16 run options. `-kernel` and `-initrd` are required, the rest are optional.
`asterafl --help` is the authoritative list.

| Option | Meaning |
|---|---|
| `-kernel FILE` | Asterinas kernel ELF, built by `tools/build-kernel.sh`. Required to run. |
| `-initrd FILE` | initramfs, packed by `tools/build-initramfs.sh`; its filesystem must match `-fs`. Required to run. |
| `-fs NAME` | Filesystem under test: `ext2` (default), `exfat` or `ramfs`. Sets the mount type, the default seed name, the path pool and the judging surface. |
| `-t SECONDS` | Wall-clock budget for the whole run, including setup. Without it the run is unbounded. |
| `-workdir DIR` | Run directory, default the current directory. Reports and queues go under `out/`. |
| `-seedimg PATH` | Seed image. Default is `seed_<fs>.img` in the run directory. `ramfs` needs none; the engine lays a blank placeholder. |
| `-seeds DIR` | Program corpus, default the repository's `canary/cases`. |
| `-repo DIR` | Checkout supplying both tables and the Python bridge under `engine/`. Defaults to the build checkout. |
| `-seed N` | Random seed, default 0. |
| `-workers N` | Workers in parallel, default 1. |
| `-snapshot` | Restore a virtual machine snapshot between executions instead of a cold boot. |
| `-accel kvm\|tcg` | Virtualisation, default `kvm`. |
| `-fixtures DIR` | Reuse a prebuilt fixture pool and skip building one at startup. |
| `-fixture INDEX` | Run every round against one fixture. 0 is the pristine seed. |
| `-coverage[=SUBSTRING]` | Coverage feedback, with raw profiles under `mc/`. The optional substring filters function names. |
| `-toolchain DIR` | rustup toolchain holding the LLVM tools. Without it, the engine reads the `.toolchain` record next to the kernel. |
| `-lkl LIB` | Use this LKL shared library for the L2 errno comparison. Without it the built-in model is used. |
| `-checkcov FILE` | Inspect an existing coverage profile offline. No virtual machine is started and neither required option above is needed. |
| `-lsseed FILE` | Print a seed image's path tree with the engine's exFAT reader, then exit. No virtual machine. `build-exfat-seed.sh` uses it to accept the seed it just built. |

## Where the old boot fits in

Before `fcd8791` the engine booted an ISO (OVMF + GRUB); the init script
pre-mounted the image, so the mount path itself went untested. That path is
gone: the kernel and the initramfs are separate files now, each rebuilt by its
own script, and the program does the mount. The standalone Python runner still
boots an ISO; see [its README](../runner/README.md).

## Oracle

Seed and mutation cases that reach judgement go through
[`oracle_bridge.py`](oracle_bridge.py) independently of new coverage, with
`-fs` passed along. The bridge returns versioned JSON. The engine treats an
unknown schema as a bridge failure. `distinct_findings` counts unique
signatures, including resource observations and unresolved semantic
differences. [Oracle evidence](../docs/ORACLE.md)

The judging surface follows `-fs`, because the symbolic model is calibrated
per filesystem:

| `-fs` | L1 crash/hang | L2 errno matrix | L3 byte facts (content/preserved/metadata/privilege/read-consistency) | L3 model-derived (integrity/inode-accounting) |
|---|---|---|---|---|
| `ext2` | judged | judged | judged | judged |
| `exfat` | judged | judged (tree from the engine's reader; capability set measured) | judged | judged |
| `ramfs` | judged | judged (empty tree; full POSIX capability set) | judged | skipped: no post-state snapshot |

A model is only as good as its calibration, and the two non-ext2 ones are
younger. On exFAT it knows that symlinks, hard links and FIFOs answer
EINVAL, xattrs EOPNOTSUPP, `chmod`/`chown` succeed with no effect, a
non-root `unlink` is EPERM, and an `MS_RDONLY` mount answers EROFS for every
write. On ramfs it knows the mount point cannot be removed (EBUSY), a second
plain mount is allowed, and `RENAME_WHITEOUT` is EINVAL. A finding on
either is worth a replay before it is believed; the ledger records which
signatures reproduced and which did not. L3 `preserved` and `content` need
no model -- they compare the kernel's own two listings and the bytes it
wrote -- and that is where the confirmed exFAT readdir finding came from.

Two things an exFAT round needs to reach code at all: every name is
**uppercase** (the driver hashes the name in its original case while the
on-disk hash covers the uppercased form, so a lowercase entry fails the hash
and the listing truncates), and every path is **absolute** -- the init does
`cd /mnt` before the program mounts over `/mnt`, so a relative path resolves
against the covered layer and is ENOENT. That second rule holds on every
filesystem, which is why the engine prefixes path positions for all three.

### The image dimension

| `-fs` | Image mutation | Where |
|---|---|---|
| `ext2` | 4 fixtures frozen at startup through `oracle.fixtures` (the Python mutator under its `mountable()` gate); the pool does not change afterwards | `oracle/fs/ext2/` |
| `exfat` | 4 fixtures built at startup, in Rust: structural pokes (a FAT chain pointing at itself, a first cluster of 0 or 1, a valid size past its chain), havoc inside the metadata map, cluster-aligned splice; gated on `usable()`, on the tree having changed, and on being distinct from the pool. **The pool grows during the run** (below) | `engine/src/exfat.rs` |
| `ramfs` | none (a memory filesystem) | — |

exFAT's image dimension has the same feedback loop as the program dimension. Every corpus entry remembers the image it reached new code on (`SysInput.fixture`): a round's image is its parent's by default, and 25% of rounds derive further from the parent's image (`exfat::mutate`), written to `<runtime>/images/it<N>.img` and admitted to the pool only if it mounts. When a deriving round is kept for reaching new code, that entry is bound to the new image and every program later mutated from it replays against the same bytes. In the log, `it<N>: fix<K>` is the pool index actually mounted, `on it2.img` is the parent's bound image, and `img=K` with `K >= 5` on a `kept=true` line means a derived image was kept.

A derivation stacks 1-4 operator layers (`1 + UR(3)`, the way AFL's havoc stacks): each layer draws its own operator (structural poke, metadata-map havoc, cluster-aligned splice) and re-reads the volume first, so layer N aims at what the earlier layers left behind; a layer that makes the volume unparseable stops the stack. One layer moves 3 bytes, a stacked image can move tens -- the shapes no single operator reaches, such as a FAT entry and the directory entry that points at it changing together.
The Python exFAT driver is gone; `engine/src/exfat.rs` is the repository's one exFAT reader, and its tests carry a real `newfs_exfat` volume's boot-region checksum (`0x4127441f`) so it cannot merely agree with itself.

### Known divergences

`distinct_findings` counts the findings this run found that nobody had
recorded before. The divergences already on record are counted separately,
as `known_divergences`, and are not announced as findings:

```
[afl] known divergences on record: 9 (from .../canary/known-divergences.json)
[afl] done: boots=45 corpus=0 distinct_findings=0 known_divergences=12
```

`canary/known-divergences.json` is the repository's record of where the
guest answers differently from Linux — `chown:0:1` is a chown the guest
accepts where Linux says EPERM, `setxattr:95:2` is an xattr call that
judges the name before the path. They are real, and they are *known*: a
fuzzer that reports them as fresh findings on every run has nothing to say
about what changed since last time. They go to `known_divergences.json` in
the output directory.

The signatures in that file are written the way the canary writes them,
`name:kernel_got:model_wants`, while the engine's own L2 dedup key is the
other way round, `name:model_wants:kernel_got`. The engine reverses the
baseline's entries before comparing them, so a change to either side's
ordering cannot silently turn every known divergence into a new finding.

With no baseline file present the run says so and reports everything as
new, rather than refusing to run: reporting a known divergence as new is
better than not running.

## Workers and the corpus

A single worker keeps runtime disks in the run directory. With multiple workers, worker N uses `wN/` for runtime files, `out/wN/` for results, and `mc/wN/` for raw profiles. Workers exchange corpus entries through `out/shared/`.
Each worker tracks its own coverage.
[Scheduler](src/main.rs) · [Shared data](src/shared.rs)

The `queue/` directory contains `<tag>.prog` and `<tag>.feats` for
retained inputs. Distillation uses these per-input feature sets.
With multiple workers, each queue is in `out/wN/queue/`.
In run logs, `boots` counts execution attempts, including snapshot
rounds. [Run logs](../docs/LONGRUN.md)

## Further reading

- [Program format and mutation](../docs/PROGRAM_FORMAT.md)
- [Snapshot isolation and historical timings](../docs/SNAPSHOT.md)
- [Experiments and finding adjudication](../docs/FINDINGS_LEDGER.md)
- [Original engine experiments and offline build notes](https://github.com/1sh1ro/asterfuzz/blob/ad05e945bc53a45ac4f15e33fa0d1b15996da863/engine/README.md)
