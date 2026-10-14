# `fallocate` on ext2 answers the wrong errno for the two modes that matter

## Summary

Asterinas' ext2 driver does not implement `fallocate`, so on Linux every mode
returns `EOPNOTSUPP` except one. Asterinas instead answers the two interesting
modes the wrong way round:

| call | Linux | Asterinas |
|---|---|---|
| `fallocate(fd, 0, 0, 4096)` — plain preallocation | `EOPNOTSUPP` (95) | **`0` (success)** |
| `fallocate(fd, 3, 0, 4096)` — `PUNCH_HOLE｜KEEP_SIZE` | **`0` (success)** | `EOPNOTSUPP` (95) |

Everything else agrees. This is not an off-by-one in a mode table; the driver
appears to treat mode `0` as supported and mode `3` as not, which is precisely
inverted with respect to what ext2 can do.

The first row is the one with consequences. A program that preallocates before
writing gets no error from the preallocation step, believes the space is
reserved, and can still hit `ENOSPC` at write time — which is exactly the
failure preallocation exists to prevent.

## Reproduction

The same ext2 image, on two kernels. On the host it is loop-mounted; in the
guest Asterinas mounts the identical file. Both open a regular file owned by
`root` and call `fallocate` on that one descriptor.

Host control, Linux 5.15, root, file mode 666, size 100:

```
mode=0x00 -> r=-1 errno=95 (EOPNOTSUPP)
mode=0x01 -> r=-1 errno=95
mode=0x02 -> r=-1 errno=95
mode=0x03 -> r=0  errno=0   size_after=100
mode=0x04 -> r=-1 errno=95
mode=0x12 -> r=-1 errno=95
mode=0x20 -> r=-1 errno=95
mode=0x40 -> r=-1 errno=95
```

Guest, Asterinas, root, `openat("/mnt/d1/a_rw", O_RDWR)` returning `3`:

```
mode 0, offset       0, len 4096 -> 0     (Linux: 95)
mode 0, offset   -4096, len 4096 -> 22    (Linux: 22)
mode 0, offset       0, len    0 -> 22    (Linux: 22)
mode 3, offset       0, len 4096 -> 95    (Linux: 0)
mode 4 / 0x12 / 0x20 / 0x40            -> 95   (Linux: 95, all of them)
```

The negative-offset and zero-length rows are in the table on purpose: they are
**not** divergences. Linux's `vfs_fallocate` rejects a negative offset and a
non-positive length before it ever reaches the filesystem, so `EINVAL` is the
right answer and Asterinas gets it right. That is what narrows the bug down to
the mode dispatch and nothing else — the argument handling is fine.

## The `0` is a real answer, not a descriptor problem

All of the above ran on a single descriptor from a single `openat`. A bad
descriptor cannot produce that pattern, because it would fail every call the
same way. Instead the same fd returns `0`, `22`, `22`, `95`, `95`, `95`, `95`
across seven calls. The file's size is unchanged afterwards (100 before,
100 after), so nothing was reserved — the success is unbacked.

## What Linux does, and why

`fallocate(2)` is a thin wrapper over `vfs_fallocate`, which dispatches to the
filesystem's `->fallocate` operation. ext2 has none, so the generic path runs
and answers `EOPNOTSUPP` for any mode that the generic path cannot carry out.
Exactly one mode is not in that class: `PUNCH_HOLE | KEEP_SIZE` (3), which the
generic path implements by punching holes in already-allocated blocks — work
that is meaningful on ext2 even though it has no allocate operation of its own.
That is why Linux returns `0` for mode 3 and `EOPNOTSUPP` for mode 0, and why
the table above has exactly one `0` in it.

The mode word is validated only after the filesystem has agreed to handle the
call. That ordering is what makes every mode look alike from outside on a
filesystem without `fallocate`.

## Suggested fix

Return `EOPNOTSUPP` from the mode dispatch for every mode except
`PUNCH_HOLE | KEEP_SIZE`, and implement that one mode by punching holes rather
than by rejecting it. Concretely: leave the ext2 `fallocate` operation to the
generic path instead of validating `mode` locally and returning the opposite of
the truth.

If an ext2 `fallocate` implementation is intended, then mode `0` must actually
allocate blocks, and mode `3` must actually punch them.

## How this was found, and a correction

Coverage-guided syscall-sequence fuzzing (LibAFL + guest minicov under KVM) against a
mounted ext2 image, with a Python model predicting each return value and the
image remounted afterwards for an integrity comparison. The finding arrived as
`fallocate:0:22` — the model expected `0` where the guest returned `EINVAL`.

An earlier version of this report described a wider bug: `EINVAL` for mode 0,
and success for modes 5 and 64. **That was wrong, and the reason is worth
recording.** The fuzzer's own model had the arguments of `fallocate` in the
wrong order — it read `mode` out of the fourth slot instead of the second — so
every "mode N returns X" claim was really "some other argument happened to
contain N". The `EINVAL` attributed to mode 0 was the offset/length range check
firing on a call whose arguments had been shuffled, and the successes reported
for modes 5 and 64 were calls where the kernel read an *offset* as the mode.
After correcting the order, modes 5 and 64 turn out to agree with Linux at
`EOPNOTSUPP`, and mode 0 does not return `EINVAL` at all — it returns `0`.

The finding is narrower than first reported and better supported: two modes,
each confirmed twice on two independent kernels, with a host control run rather
than a model as the reference.

See `README.md` for the run and `docs/` for the sibling xattr ordering
report.