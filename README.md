# asterfuzz

Coverage-guided syscall-sequence fuzzing for the [Asterinas](https://github.com/asterinas/asterinas) kernel.

A test case here is **a syscall, not a byte blob**. A complete seed is an ext2
image, mounted, then a sequence of raw syscalls executed against it. The fuzzer
mutates both dimensions and judges the result on a real QEMU boot.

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

## Running it

The engine needs a built Asterinas image, an initramfs carrying `sysexec`, and
the coverage plugin:

```sh
cd engine
cargo build --release
./target/release/asterafl -iso /path/to/asterfuzz.iso -oracle oracle_bridge.py
```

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

A 400-run campaign on the current seed finished with a 29-entry corpus, 8
findings, and 2604 distinct edges, with no hangs.

The known next bottleneck is documented rather than hidden: the syscall
programs use random paths, so 16 of 35 operations return `ENOENT` and the
corpus barely reads the image. Perturbation and program barely overlap, and
across seven distinct fixtures the union gains only ~20 edge slots over the
pristine seed. Closing that means feeding real paths from the seed into the
program generator's path-argument pool.

`docs/DESIGN_AND_ROADMAP.md` covers the technical lineage from Hydra and LFUZZ,
the full campaign data, and the planned diff-aware routing and snapshot work.

## Note on configuration

`oracle/config.py` and `engine/src/main.rs` both default to absolute paths for
the machine this was developed on (`/home/ubuntu/...`). Every path can be
overridden by flag or by `ASTERFUZZ_WORKDIR`; expect to adjust them on a
different box.
