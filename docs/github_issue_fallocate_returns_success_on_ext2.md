# `fallocate` reports success on ext2, and answers `EINVAL` where Linux answers `EOPNOTSUPP`

## Summary

`fallocate(2)` is implemented by the filesystem. ext2 has no `fallocate`
operation at all, so on Linux every mode returns `EOPNOTSUPP` and nothing is
allocated. Asterinas instead:

* returns **`EINVAL`** when `mode == 0`, and
* returns **`0` (success)** when `mode` carries flag bits.

Returning success without reserving blocks is the part that matters. A program
that preallocates and then writes gets no error from the preallocation step and
can still hit `ENOSPC` at write time, which is precisely the failure preallocation
exists to prevent.

## Reproduction

The seed image is loop-mounted on the host and called as uid 1000; the guest
mounts the same ext2 image and issues the same calls as root.

```c
int fd = open("/mnt/d1/a_rw", O_RDWR);   /* uid 1000, mode 0644, size 100 */
fallocate(fd, mode, 0, 4096);
```

| mode | Linux | Asterinas |
|---|---|---|
| `0` (plain allocate) | `EOPNOTSUPP` (95) | **`EINVAL` (22)** |
| `1` `KEEP_SIZE` | `EOPNOTSUPP` | — |
| `2` `PUNCH_HOLE` | `EOPNOTSUPP` | — |
| `5` `KEEP_SIZE\|NO_MODIFY_SIZE` | `EOPNOTSUPP` | **`0` success** |
| `64` `UNSHARE_RANGE` | `EOPNOTSUPP` | **`0` success** |

Measured on the same file, with the same uid, against the same image:

```
before: 100
after 5: 100
after 64: 100
```

## The descriptor is valid — that is what makes the `0` mean something

All of the above ran on one descriptor obtained from a single `openat` at the
start of the program, which returned `3`. The three calls on it disagree with
each other:

| call on the same fd | result |
|---|---|
| `fallocate(fd, 0, 0, 4096)` | `EINVAL` |
| `fallocate(fd, 5, 0, 4096)` | `0` |
| `fallocate(fd, 64, 0, 4096)` | `0` |

A bad descriptor cannot produce that: it would fail every one of them the same
way. So the `0` is a real answer to a real call, not a descriptor problem being
reported as success.

## The `EINVAL` is not an offset-range check

This was the first thing suspected and it is worth stating plainly because it
looks right: an early sample showed `EINVAL` at `offset=2147483648` (2^31) and
`ENOTSUP` at `offset=2769`, which is the signature of `off_t` being handled as a
signed 32-bit value. It is not. Sweeping the offset with `mode == 0`:

| offset | Linux | Asterinas |
|---|---|---|
| `0` | `EOPNOTSUPP` | **`EINVAL`** |
| `2147483647` (2^31−1) | `EOPNOTSUPP` | `EINVAL` |
| `2147483648` (2^31) | `EOPNOTSUPP` | `EINVAL` |
| `2147483649` | `EOPNOTSUPP` | `EINVAL` |
| `4294967296` (2^32) | `EOPNOTSUPP` | `EINVAL` |
| `9223372036854775807` (2^63−1) | `EFBIG` (27) | — |

`offset = 0` fails the same way, so the split is on `mode`, not on the offset.
For reference Linux only rejects at the true 64-bit boundary, with `EFBIG`.

## What Linux does, and why

`fallocate` is a thin wrapper over `vfs_fallocate`, which dispatches to the
filesystem's `->fallocate` operation. A filesystem that does not implement it
gets `EOPNOTSUPP` from the generic path — before any argument validation that
depends on the mode, and independently of the offset, which is a signed 64-bit
`loff_t` and legal well past 2^31. `ftruncate` to 2 GiB on the very same file
succeeds on Linux, which shows the offset is not the problem.

The mode itself is validated by `vfs_fallocate_write` only once a filesystem has
agreed to handle the call. That ordering is why ext2 never reaches the mode
check and every mode looks the same from outside.

## Suggested fix

Return `EOPNOTSUPP` when the underlying filesystem does not implement
`fallocate`, and do so before considering `mode`. Concretely: have the ext2
driver leave its `fallocate` operation unimplemented and let the generic path
produce the error, rather than validating `mode` locally and returning `EINVAL`
or `0`.

If a `fallocate` implementation is intended for ext2, then `mode == 0` must
actually allocate, and the unsupported modes must fail rather than succeed.

## How this was found

Coverage-guided syscall-sequence fuzzing (LibAFL + a QEMU TCG plugin) against a
mounted ext2 image, with a Python model predicting each return value and the
image remounted afterwards for an integrity comparison. The finding arrived as
`fallocate:9:22` — the model expected `EBADF` where the guest returned `EINVAL`
— and was reduced by replaying the exact arguments on the server's own Linux
with the seed image loop-mounted.

See `README.md` for the campaign and `docs/` for the sibling xattr ordering
report.