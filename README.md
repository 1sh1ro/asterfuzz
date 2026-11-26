# asterfuzz

Coverage-guided syscall-sequence fuzzing for the [Asterinas](https://github.com/asterinas/asterinas) kernel.

A test case here is **a syscall sequence, not a byte blob**. A complete seed is a
filesystem image (ext2 by default; `--fs` selects another type), mounted, then a
sequence of raw syscalls executed against it. The fuzzer mutates both dimensions
and judges the result on a real QEMU boot.

> 中文版见 [README.zh-CN.md](README.zh-CN.md)

[![L0](https://github.com/1sh1ro/asterfuzz/actions/workflows/l0.yml/badge.svg)](https://github.com/1sh1ro/asterfuzz/actions/workflows/l0.yml)
[![oracle](https://img.shields.io/badge/oracle-5%20layers-blue)](#judgement)
[![license](https://img.shields.io/badge/license-MIT-black)](#license)

```
engine/   Rust fuzzing engine (LibAFL 0.13). Mutations, corpus, coverage.
oracle/   Python: the Linux semantic model, the per-defect-class oracle
          registry (five layers), the program/syscall contract, and the guest
          executor's source (sysexec.c). No search.
runner/   Python reference/control driver: harness, corpus, generator. Not
          the product search path; still the driver for non-ext2 types.
tools/    Seed image construction and verification, corpus minimisation, diff
          routing, canary replay, crash-consistency tooling.
canary/   40 frozen regression cases and the known-divergence baseline.
ci/       Machine-readable tables: syscall reachability, operator knowledge,
          domain map.
docs/     Design: architecture, input program, the five layers, CI, long runs.
tests/    The pytest suite CI runs on every pull request.
```

## Documentation

[`docs/README.md`](docs/README.md) is the index. The design documents under
`docs/` are written in Chinese; this README and `engine/README.md` have an
English and a Chinese version.

| Document | Language | What it answers |
|---|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Chinese | components, one round's lifecycle, the coverage pipeline, corpus and scheduling, the image dimension |
| [docs/PROGRAM_FORMAT.md](docs/PROGRAM_FORMAT.md) | Chinese | the program's data model, the `AFS1` wire format, guest execution, mutation operators and type gates |
| [docs/ORACLE.md](docs/ORACLE.md) | Chinese | judgement: one oracle per defect class, its evidence, gate and dedup key, and how to add one |
| [docs/CI.md](docs/CI.md) | Chinese | L0–L3, the canary's three-way verdict, the issue-draft flow |
| [docs/LONGRUN.md](docs/LONGRUN.md) | Chinese | campaigns: per-instance workdirs, the sbatch template, launch-failure handling |
| [docs/SNAPSHOT.md](docs/SNAPSHOT.md) | Chinese | snapshot mode: many programs per boot, what a restore rolls back, and the isolation check |
| [runner/README.md](runner/README.md) | English | the Python reference/control driver: why it is kept, what it contains, when it can go |
| [engine/README.md](engine/README.md) | English | the Rust engine: invocation, coverage signal, throughput ceiling, reproducing a finding |
| [engine/README.zh-CN.md](engine/README.zh-CN.md) | Chinese | the same, in Chinese |
| [tools/README.md](tools/README.md) | English | the tool index: seeds, distillation, diff routing, canary |

## What it found

Not a demonstration. Every row is a measured comparison against Linux (same
image, same uid) or a panic the guest printed itself:

| Finding | Nature | Status |
|---|---|---|
| `chown` succeeds for an unprivileged user | privilege bypass | fixed upstream (PR #4003) |
| sticky-directory `unlink`/`rmdir` protection not enforced | any local user can delete another's file | fixed upstream (PR #4031) |
| `setxattr` judges the name before the path | errno order | issue filed |
| `removexattr` removes a POSIX ACL that was never set | wrong errno | issue filed |
| `fallocate`, both directions | success reported for an unsupported operation | issue filed |
| GPT entry size 0 / 1024, table out of range | panic (divide by zero, unwrap) | issue filed |
| root inode deleted when mounting | panic | issue filed (#3866) |
| uid 1000 `fchmodat` on another user's file | privilege bypass | confirmed 2026-10-25, not yet upstream |
| torn write that `e2fsck` accepts | crash-consistency | caught by L5, mechanism verified |

Five of them were found by **blind runs** — no canary input, the shape assembled
by mutation and judged by the model-versus-guest errno comparison.

## The two dimensions

**Dimension A — the image.** syzkaller-style byte operators: bit flips, byte
arithmetic, block-range splicing. The guard is derived from the superblock, so
every flip lands outside the boot sector and the group descriptors — a flip
there only makes the mount fail and burns a boot that observes nothing.
Dropping field-level pokes came from measurement: four perturbed fixtures
changed no function the guest executes (two changed the `ls -laR` listing, the
coverage was identical), and ten hand-built geometry candidates added zero
functions. The image's real use is to be *read*: its content only pays for
itself when a program consumes it, and two syscalls unlocked 104 xattr
functions.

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
starts from a directory tree it does not own.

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

The data model, the wire format byte by byte, the guest executor and every
mutation operator are in [docs/PROGRAM_FORMAT.md](docs/PROGRAM_FORMAT.md).

## Judgement

Coverage comes from guest-internal source-based instrumentation (`minicov`):
the kernel is built with `--coverage` and prints the coverage buffer pointer
on normal exit or panic; the engine exports the raw profile via QEMU HMP
Monitor `memsave` and extracts function and region features using
`llvm-profdata` (replacing the earlier TCG plugin that never fired under KVM).
On top of that, five layers judge what the kernel *did*, not just which
branches it took. One defect class, one oracle: the checks live in
`oracle/checks/`, each declaring its own layer, finding kind and gate,
and `oracle.py` only parses the console once, dispatches the registry and
enforces one finding per dedup key. Adding a check is a module plus two
lines of registration; `oracle.py` does not change.

| Layer | Question | Evidence |
|---|---|---|
| L1 | Did it crash or hang? | panic signature in the console; timeout flag with a wall-clock fallback |
| L2 | Did each call return the errno Linux would? | per-op comparison against a symbolic model of the whole filesystem state |
| L3 | Did the filesystem survive the round? | after remount: the tree, file *contents*, inode backing, mode/uid/gid on untouched paths, and horizontal/vertical privilege escalation |
| L4 | Does the filesystem's own accounting balance? | superblock free counts against a bit-by-bit walk of the bitmap |
| L5 | Is the state after a power cut legal? | power-cut injection, classified against Hydra/SymC3's four cases |

L2 is what makes this more than a crash hunt. A kernel that returns success
where Linux returns `EPERM` is caught even though nothing crashes and coverage
is identical.

Two of the five do not trust the model. L2 predicts errno, so it inherits every
mistake in the hand-transcribed rules — one wrong capability rule produced
fourteen false signatures in a single round. The write-side and read-side
privilege checks are therefore built on bytes: md5s the guest prints for a
content fixture, ownership parsed out of the image, and an euid timeline that is
plain arithmetic over the `setresuid` calls.

Findings are deduplicated on a key derived from the finding itself, so the same
bug is reported once no matter which mutation reached it.

Every layer's gate, evidence and dedup key, and the two-line recipe for a new
one, are in [docs/ORACLE.md](docs/ORACLE.md).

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

`runner/mkseeds.py` generates the corpus from the image's own tree, which makes
that directory a function of the image rather than an artefact that has to be
kept in sync by hand.

## Running it

The engine needs a coverage-instrumented Asterinas image (`--coverage`), an
initramfs carrying `sysexec`, and host `llvm-profdata`:

```sh
python3 tools/dumpsys.py table > engine/syscalls.txt   # a copy is committed
python3 tools/dumpsys.py operators ci/operators.json > engine/operators.txt
python3 tools/dumpsys.py seeds canary/cases seeds
cd engine
cargo build --release
./target/release/asterafl -seedimg /path/to/seed.img -seeds ../seeds \
    -table syscalls.txt -operators operators.txt \
    -oracle oracle_bridge.py -out ../out -n 400
```

`-seedimg` is worth its own note. It used to be a compile-time default, and the
only symptom of it pointing at the wrong image was that the fixtures were built
from the wrong one and the programs were judged against it too. The startup log
now prints which file it read and how large a path pool came out of it.

The reference runner (`runner/`) runs standalone too, and can drive both
dimensions without the Rust engine at all:

```sh
python -m runner.main --help
```

Each execution is a full QEMU boot with no snapshot restore: 22 s on the `14`
host, 40 s on HPCCUBE, 15 s on `122` (see
[docs/LONGRUN.md](docs/LONGRUN.md) for the measurements). The engine's own
invocation, coverage variables and throughput ceiling are in
[engine/README.md](engine/README.md).

The engine can also restore a snapshot instead of rebooting, which cuts a
round to about a ninth of a boot:

```sh
cd engine && ./target/release/asterafl ... -snapshot
```

The mechanism, what a restore rolls back, and the isolation check are in
[docs/SNAPSHOT.md](docs/SNAPSHOT.md).

## Filesystems under test

### Supported today

| type | selected with | image dimension | seed construction | symbolic model |
|---|---|---|---|---|
| ext2 | default | havoc/splice inside the metadata map (bitmaps, inode tables, directory blocks) | `mke2fs -d` from a staging tree; no root, no loop device | yes (`MODEL = True`): L2, the model half of L3, L4, L5 |
| exFAT | `--fs exfat` | structural pokes (boot-region and FAT fields) with boot-checksum and backup-region repair, havoc inside the metadata map (FAT, directory clusters, allocation bitmap), block splice | `mkfs.exfat --full-format` plus a loop mount to populate; needs root once, then the image is reused | no (`MODEL = False`): L1 and the model-free checks (`l3.preserved`, `l3.content`, `l3.privilege`, `l3.read-privilege`) |

```sh
python -m runner.main run -n 50 --fs exfat
```

`ext2` keeps the historic flat `WORKDIR/...` layout. Every other type gets
`WORKDIR/fs/<name>/` for its seed, target image, ISO, and console log, so two
types cannot overwrite each other; `ASTERFUZZ_SEED_IMAGE` and `ASTERFUZZ_ISO`
still win when set. `AFASTYPE=<MOUNT_TYPE>` is written into the guest command
line at ISO build time, and the guest mounts `/dev/vda` with it.

### Adding a filesystem

A driver is one package, `oracle/fs/<name>/`, registered with one line in
`oracle/fs/__init__.py`. `runner.main run --fs <name>` then uses it:

| API | meaning |
|---|---|
| `NAME`, `MOUNT_TYPE` | the `--fs` value and the guest's `mount -t` string |
| `MODEL` | whether the symbolic model understands this on-disk format |
| `make_seed(path) -> bytes` | build (or reuse) a populated pristine image |
| `make_image_mutator(seed)` | callable `(base, donor, rng) -> bytes` with `.usable(img)`, the mountability gate |
| `image_kinds(img)` | `{path: FO_*}` vocabulary for the generator |
| `tree(img)` | the starting `Tree` the model replays against |
| `metadata_ranges(img)` | byte ranges the kernel parses as metadata; havoc and splice stay inside them (`[]` falls back to the whole tail) |
| `detect(img)` | magic-based detection, used by `runner.mkseeds` |

What each one has to solve:

1. **Seed.** Prefer a builder that needs no root (ext2's `mke2fs -d`). If the
   format has no populate-from-directory option, loop-mount once, write the
   tree, unmount, keep the finished image; say so when root is required, never
   hand an empty image downstream.
2. **Guard.** Parse the metadata boundary the kernel actually reads; havoc
   below it only makes the mount fail and wastes a boot.
3. **`usable()`.** A candidate that cannot mount teaches nothing: check the
   structures the kernel checks first (magic, boot checksum, root cluster or
   root inode), and repair checksums after every structural poke -- on exFAT
   the main boot checksum *and* the backup boot region.
4. **Tree reader and metadata map.** Names, types and sizes are what the
   generator draws paths from, and they must come from the same parser the
   mutator uses. The same parse also yields the metadata ranges the mutator
   aims at; a flip in file data or free blocks is served back verbatim, so it
   never changes what the kernel does.
5. **Capabilities.** Formats differ in what exists: exFAT has no symlink,
   fifo, hard link, POSIX permission bits or xattrs, and uid/gid come from
   mount options. Filter the seed tree, and expect ENOTSUP on the calls that
   reach those features until a model knows better.

`MODEL = True` also requires on-disk semantics in `oracle/model/`: a tree
builder for the format and the filesystem's errno quirks (the ext2 model
already carries several, e.g. `FA_EXT2_MODES`). Until that exists, leave
`MODEL = False`: `main.py` passes `strict_image=False`, the run prints
`model=off (L1-only)`, and L2, the model half of L3, L4 and L5 stay silent
instead of manufacturing divergences from an empty tree.

`tests/test_fs_registry.py` is the shape to copy: a real boot region as the
checksum oracle, a spec-shaped volume for the reader, mutator length and
`usable()` checks, registry defaults, and per-type artifact directories.

### Candidates, and what each one needs

| candidate | image mutation | what it needs |
|---|---|---|
| ext4 | yes, mostly | extents/64-bit/checksum parsing; the ext2 model is not enough once extents are in play |
| overlayfs | partial (upper layer) | two layers plus mount-option enumeration, and a model with a mount stack |
| procfs / cgroupfs | no | pseudo filesystems: node and control-file templates, not images |
| tmpfs | no | no on-disk format at all; allocator and cgroup semantics |
| btrfs / xfs | yes, expensive | a full format parser and model per filesystem; the parser is the work |
| virtiofs | no | host `virtiofsd` and a second device; deployment, not the fuzzer |

`mount(2)`, inotify and range locks are **syscall vocabulary**, not
filesystems: they need entries in `oracle/syscalls.py` plus model state, and
no image at all. They are tracked separately from the `--fs` dimension.

### Where the code changes

- `oracle/fs/<name>/` -- the driver (seed, mutator, kinds, tree, detect).
- `oracle/fs/__init__.py` -- one line in `PROFILES`.
- `oracle/config.py` -- nothing when the type is not `ext2`: per-type
  directories and the seed/ISO names are derived from `--fs` already.
- `oracle/model/` -- only when switching `MODEL` on: a tree builder for the
  format and the errno quirks in the per-family handlers.
- `engine/src/image.rs` and `engine/src/executor.rs` -- the Rust engine still
  parses ext2 for its path pool and hardcodes `seed_ext2.img`; running the
  engine on another type means feeding it the pool and fixture set from the
  runner driver (planned), or writing a second Rust parser.

See `engine/README.md` for the full invocation, the throughput ceiling, and how
to reproduce a finding.

## The operator knowledge base

The generator's out-of-range havoc used to draw from five fixed literals and
two random numbers. That is not bad luck, it is arithmetic: out of the whole
64-bit space, the values worth trying are the ones sitting next to a boundary
somebody else wrote down — `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` will
essentially never come out of `randrange(0, 1 << 64)`.

`ci/operators.json` is a table of those values, each tied to the code that makes
it interesting. Both drivers read it: the Python generator loads the JSON
directly, and the Rust engine loads `engine/operators.txt`, generated from the
JSON by `tools/dumpsys.py operators` and passed with `-operators`. After that
it costs one lookup per havoc. **With no knowledge base both drivers behave
exactly as they did before**, which is what makes the file safe to grow.

Measured over 4000 out-of-range draws for `fallocate`'s mode argument: without
it, the four modes worth testing account for 13% of draws (and that is `0`
falling out of the generic pool by luck). With it, 96% — while the generic pool
still keeps its share, because a knowledge base that could only emit its own
values would make the run narrower than the one it replaced.

```sh
# the engine's copy of the table (a committed copy lives at engine/operators.txt)
python3 tools/dumpsys.py operators ci/operators.json > engine/operators.txt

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

## Tooling that keeps claims honest

The tools that stop a statement from outliving the thing it describes. The
full index is [tools/README.md](tools/README.md).

**`tools/minimize.py`** — syz-repro's two phases. The syntactic phase deletes
variables nothing refers to and executes nothing; the semantic phase deletes
half the calls at a time, then each call in both directions, one boot per
candidate, keeping only candidates whose signature survives. Measured on a real
`fchmodat` case: 40 calls to 3, 49 variables to 3, in 49 boots, then re-read
from disk and booted again to verify.

**`tools/cmin.py`** — set-cover distillation of a grown corpus. On real data,
12 seeds became 9 kept with `features_lost == 0` (7388 features, none dropped).
`--apply` copies each kept seed with its sidecar files, because a queue entry
without its image is not reproducible.

**`tools/diff_router.py`** — turns a kernel diff into a mutation budget: line
ranges per file → domain rules (`ci/domain-map.json`) → reachable syscalls
(`ci/reach.json`) → image/program weights. Files that reach no syscall push the
weight to the image dimension.

**`tools/canary.py`** — replays the 40 frozen cases against the committed
baseline. The nightly and weekly workflows (`l2-nightly.yml`, `l3-weekly.yml`)
chain it with the engine, cmin and `tools/draft_issues.py`, which writes one
Markdown draft per new signature — drafts only; opening an issue is a human
decision.

**`tools/priv_acceptance.py`**, **`tools/privread_acceptance.py`** and
**`tools/crashcheck.sh`** (with `tools/checkboot.sh` for the guest-recovery
half) — the acceptance scripts for the privilege and crash-consistency layers.
Each drives a real boot and prints its own verdict.

## Added fuzzer and oracle capabilities

The input grammar now reaches cases the audit had marked unreachable:
`uid_t`/`gid_t` values at and above 2^31 (via
`setresuid`/`setresgid`/`setreuid`/`setregid`), `RENAME_EXCHANGE` on
`renameat2`, socket inode paths from a dense seed, and `O_PATH` opens. The
model judges `RENAME_EXCHANGE` against Linux's atomic swap and refuses a
non-`O_PATH` open of a socket inode with `ENXIO`, so the errno matrix can
report those defects. `l3.metadata` compares mode/uid/gid on pre-existing
paths the program did not explicitly chmod/chown, catching metadata rewrites
and missing setgid inheritance without consulting the model.

`O_PATH` is judged from measured Linux behaviour: it never creates a missing
name (ENOENT even with `O_CREAT`), and it opens an existing name regardless of
`O_EXCL`/`O_TRUNC`. Modelling it as an ordinary open manufactured a false
divergence on every such generated open.

A run on 122 (TCG, ext2, prebuilt ISO) confirms the high-gid path is a real
divergence: `fchownat(..., gid=0xffffffff)` is accepted by Linux and rejected
with `EINVAL` by the kernel, which is the same signed-`i32` class as the
`setresuid` defect.

## Where the code is

| Path | What it is |
|---|---|
| `oracle/model/` | the Linux semantic model, split by concern: `errors`, `xattr_rules`, `paths`, `perms`, `tree`, `state`, `image`, `shadow`, and the per-family handlers under `syscalls/` (84 syscalls in the table, 82 handlers), plus the sync-boundary persistence layer |
| `oracle/oracle.py` | `check()` and the per-layer helpers |
| `oracle/checks/` | one module per defect family (a module may register more than one oracle): `l1_crash`, `l2_errno`, `l3_preserved`, `l3_content`, `l3_privilege`, `l3_readback`, `l3_integrity`, `l3_inode_accounting`, `l4_leak`, `l5_crashcase` |
| `oracle/crashcase.py` | SymC3's four-case classifier (pure functions, no I/O) |
| `oracle/sysexec.c` | the guest executor: raw syscalls, batch TOC, per-call md5 digests |
| `engine/src/` | the Rust engine: mutator, corpus, executor, oracle bridge |
| `tests/` | 442 passing tests, 17 skipped when this machine has no fixture, kernel tree, cut image or acceptance programs: model semantics, operator distribution, each checker's gate, the power-cut matrix, the two privilege invariants |

## Note on configuration

`oracle/config.py` defaults to paths on the machine this was developed on
(`/home/ubuntu/...`), and every one of them is overridable: `ASTERFUZZ_WORKDIR`,
`_QEMU`, `_CPU`, `_ACCEL`, `_ISO`, `_SEED_IMAGE`, `_OVMF`, `_ASTERINAS`, `_MINICOV`,
`_MON_SOCK`, `_LLVM_PROFDATA`, `_KERNEL_ELF`, `_LD_LIBRARY_PATH`, `_HYDRA_CORPUS`,
`_HYDRA_MUTATOR`, `_FS`, `_OPERATORS`. `ASTERFUZZ_SKIP_BUILD=1` makes the oracle
use a prebuilt ISO, so a box without a kernel source tree can still run
campaigns. The engine's own variables (`ASTERFUZZ_COV_*`, `_FIXTURE`, `_FIXDIR`,
`_NO_FIXBUILD`, `_SCHEDULE`, `_KEEP_ON_FINDING`) are in
[engine/README.md](engine/README.md#coverage-filtering-when-minicov-is-on).

## Contributing

The contribution path is the canary: a claim becomes a case, the case enters the
frozen set, and `tools/canary.py` replays it on every run. Bring evidence
(console output, a Linux diff, or a reproducer program), not only the claim —
that is the rule every existing entry had to satisfy.

## License

[MIT](LICENSE)
