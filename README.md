# asterfuzz

Coverage-guided syscall-sequence fuzzing for the [Asterinas](https://github.com/asterinas/asterinas) kernel.

A test case here is **a syscall, not a byte blob**. A complete seed is an ext2
image, mounted, then a sequence of raw syscalls executed against it. The fuzzer
mutates both dimensions and judges the result on a real QEMU boot.

> 中文版见 [README.zh-CN.md](README.zh-CN.md)

```
engine/   Rust fuzzing engine (LibAFL 0.13). Mutations, corpus, coverage.
oracle/   Python model + three-layer differential oracle. Also a standalone
          two-dimension campaign driver of its own.
tools/    Seed image construction and a standalone ext2 structural dumper.
docs/     Design rationale, campaign results, and the evolution roadmap.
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

## Judgement

Coverage comes from a QEMU TCG plugin writing a 512 KiB edge bitmap to shared
memory. On top of that, three oracles judge what the kernel *did*, not just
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
generated against `seed_ext2.img` while the campaign mounted a different image.
The two share only `d1` and `lost+found`, so 66% of path arguments were stale
names that exist only in the old image, 20% were invented, and only 12% were
real.

With both fixed, the same corpus is **76% real paths, 0% stale**.

What says it best is the guest's errno distribution, counted straight out of the
serial logs (`[SX n] <syscall> r=… e=…`):

| errno | v4 (old engine + old seed + old corpus, 15115 ops) | v5 (pool + v2 seed + matching corpus, 6517 ops) |
|---|---|---|
| `0` success | 12.8% | **57.2%** |
| `ENOENT` | **42.0%** | not in the top seven |
| `EINVAL` | 13.8% | 23.2% |
| `EACCES` | 7.7% | 2.6% |
| `EBADF` | 6.7% | 6.0% |
| `EEXIST` | 5.0% | not in the top seven |
| `EOPNOTSUPP` | 3.0% | 2.3% |
| `EFAULT` | not in the top seven | not in the top seven |

Two fifths of v4's calls were looking for a path that was never there; that is
gone, and the success rate went from one call in eight to better than one in two.
The syscalls that dominate the log change with it: v4's top three are
`getxattr` (2270), `mkdirat` (1693) and `unlinkat` (1674), a wall of calls
doomed to fail, while v5's are `openat` (1078), `fsync` (572), `fchmodat` (416)
and `utimensat` (413), which are actually touching the filesystem.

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

The engine needs a built Asterinas image, an initramfs carrying `sysexec`, and
the coverage plugin:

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

## Building a seed image

`tools/mkseed2.sh` builds an 8 MB ext2 image tuned for mutation rather than for
realism — 8 block groups, 116 inodes at 83% block occupancy, a full permission
ladder (0000 through 0755 plus setuid and setgid), a sticky directory, a
root-only subtree, a 5-name hardlink set, real xattrs, a FIFO, a socket, and
seven symlinks covering resolving, dangling, self-looping and long targets.

That last property is the one that matters. A realistic-but-sparse image sends
almost every random bit flip into free space or file data. This one was measured:
the same 35-syscall program reaches **2152 edges against this seed versus 1755
against a conventional 12-inode image**, and the guest's errno distribution goes
from "almost all `ENODATA`" to a spread across `ENOENT`, `OK`, `EINVAL`,
`EEXIST`, `EOPNOTSUPP`, `EISDIR`.

Inspect any image with:

```sh
python tools/seedan.py seed_ext2_v2.img
```

## Status

v5 ran to completion at 400 iterations: **398 boots, 27 corpus entries, a union
of 3493 edges, 9 distinct findings, no hangs, 22.3 s/exec**.

All 9 findings have been reduced. The result is **one confirmed kernel
divergence and eight defects on our side**. The reduction method was to take
every call the findings named, recover the arguments it actually received, and
then run the same call on the server's own Linux against the same image and the
same uid as a control.

### The confirmed divergence: `fallocate`

Loop-mounting `seed_ext2_v2.img` and calling it on real Linux as uid 1000, then
issuing the same calls in the guest against the same ext2 image:

| mode | Asterinas | Linux |
|---|---|---|
| `0` (plain allocate) | `EINVAL` (22) | `ENOTSUP` (95) |
| `1` `KEEP_SIZE` | — | `ENOTSUP` |
| `5` `KEEP_SIZE\|NO_MODIFY_SIZE` | **`0`, success** | `ENOTSUP` |
| `2` `PUNCH_HOLE` | — | `ENOTSUP` |
| `64` `UNSHARE_RANGE` | **`0`, success** | `ENOTSUP` |

ext2 does not implement `fallocate` at all. Linux answers `ENOTSUP` for every
mode and the file size stays at 100. Asterinas answers `EINVAL` for mode 0 and
**success** for the modes that carry flag bits. Reporting success without
reserving anything is the serious half of this: a program that relies on
preallocation to guarantee later writes cannot hit `ENOSPC` is silently misled.

This also corrects a mid-investigation misdiagnosis. The first evidence was
`EINVAL` at `offset=2147483648` against `ENOTSUP` at `offset=2769`, which looks
exactly like `off_t` being handled as 32 bits. A probe sweeping the offset from
0 to 2³² showed **`offset=0` reports `EINVAL` too**, so the dividing line is the
mode, not the offset.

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
`0o110000`. The campaign reaches `0o110000` by mutating the mode word, so the
model built a file the kernel never created and L3 reported it as a missing
path. Fixed.

`readv:0:22` was an engine defect: a buffer argument was re-pointed at a string
variable, turning the call into `readv(fd, <address of "d1/a_rw">, 64)`. Buffer
indices now filter out `T_STRING`. This one is fixed in the engine v6 is
running.

The known next bottleneck is documented rather than hidden: every execution is a
full QEMU boot, ~22 seconds, with no snapshot restore. See the throughput ceiling
section of `engine/README.md`.

`docs/DESIGN_AND_ROADMAP.md` covers the technical lineage from Hydra and LFUZZ,
the full campaign data, and the planned diff-aware routing and snapshot work.
`docs/` also carries the written-up xattr ordering bug and its patch.

## Note on configuration

`oracle/config.py` and `engine/src/main.rs` both default to absolute paths for
the machine this was developed on (`/home/ubuntu/...`). Every path can be
overridden by flag or by `ASTERFUZZ_WORKDIR`; expect to adjust them on a
different box.
