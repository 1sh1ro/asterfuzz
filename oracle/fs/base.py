"""The filesystem-independent half of the image dimension.

Three things are the same for every filesystem and must not be written twice:

  * the tree the pristine fixture holds (`SEED_TREE`),
  * the byte-level operators a dirty fixture is built with (`havoc`,
    `splice`), and
  * the way the staged tree is laid down on the host (`stage_tree`).

What is *not* here is everything that makes a filesystem a filesystem: how
its image is built, where its metadata ends, what names it holds, and whether
the symbolic model can read it. Each of those lives in its own package --
`oracle/fs/ext2`, `oracle/fs/exfat` -- and is selected with `--fs`.
"""
from pathlib import Path

# The tree the pristine fixture holds. A bare mkfs image carries nothing but
# `lost+found`, and a generator whose entire path vocabulary is one directory
# spends its budget re-opening the same entry: the seed's job is to give the
# syscall sequence somewhere to go, the way Hydra's seeds are a populated
# filesystem rather than an empty one. This is deliberately ordinary -- nested
# directories, a few files of differing length, a symlink, a fifo -- because
# the interesting calls (rename across directories, unlink of a deep name,
# chmod of something the caller does not own) need those shapes to exist.
#
# None is a directory, bytes is a regular file. The symlink and the fifo are
# built by the ext2 seed builder out of band (`ln -s`, `mkfifo`): they are
# not expressible in this dict and, more to the point, exFAT cannot represent
# them at all, so a builder that put them here would make the shared tree
# lie about what a filesystem can hold.
SEED_TREE = {
    "d1": None,
    "d1/x": b"x" * 64,
    "d1/sub": None,
    "d1/sub/deep": b"deep" * 200,
    "d1/empty": None,
    "f1": b"hello asterinas\n",
    "f2": b"",
    "top": b"t" * 4096,
}

# Shapes the shared tree contains that a filesystem cannot represent. exFAT
# has no symlink, no fifo, no hard link, no POSIX permission bits: a seed
# builder that stages them anyway fails *after* the image is formatted, which
# reads like a tooling bug rather than the format limit it is.
EXTRA_NODES = ("d1/link", "d1/pipe")


def stage_tree(stage: Path, node_filter=None) -> list[str]:
    """Lay the shared tree down on the host; return the paths written.

    `node_filter(rel, content)` decides whether one entry can be represented.
    A filtered-out entry is not an error: the caller is telling the seed
    builder what the format can hold, and the returned list is what the
    caller then expects to read back from the finished image.
    """
    stage.mkdir(parents=True, exist_ok=True)
    written = []
    for rel, content in SEED_TREE.items():
        if node_filter is not None and not node_filter(rel, content):
            continue
        d = stage / rel
        if content is None:
            d.mkdir(parents=True, exist_ok=True)
        else:
            d.parent.mkdir(parents=True, exist_ok=True)
            d.write_bytes(content)
        written.append(rel)
    return written


def pick_region(regions, rng):
    """A random (start, end) from `regions`, weighted by length.

    Weighting by bytes, not by region: a filesystem with one huge inode table
    and fifty one-block directories should send most flips into the table,
    because that is where most of the metadata bytes are.
    """
    total = sum(b - a for a, b in regions if b > a)
    if total <= 0:
        return None
    n = rng.randrange(total)
    for a, b in regions:
        if b <= a:
            continue
        if n < b - a:
            return (a, b)
        n -= b - a
    return None


def havoc(data, rng, lo, regions=None):
    """2-3 separate runs of 2-12 bytes, inside `regions` when given.

    `regions` is the metadata map from the driver: inode tables, bitmaps,
    directory blocks, FAT and directory clusters. Uniform havoc above the
    guard spends almost every flip in free data blocks or file contents on a
    sparse fixture -- bytes the kernel never parses as structure -- while
    these ranges are the ones a mount, lookup or readdir actually reads.

    Without `regions` the old behaviour is kept (the whole tail above `lo`),
    which is also the fallback for an image the driver could not parse.
    """
    for _ in range(rng.randint(2, 3)):
        if regions:
            span = pick_region(regions, rng)
            if span is None:
                break
            start, end = span
            start = rng.randrange(start, end)
            width = min(4096, end - start)
        else:
            start = rng.randrange(lo, max(lo + 1, len(data) - 4096))
            width = 4096
        for _ in range(rng.randint(2, 12)):
            i = min(len(data) - 1, start + rng.randrange(max(1, width)))
            roll = rng.random()
            if roll < 0.4:
                data[i] ^= 1 << rng.randrange(8)
            elif roll < 0.7:
                data[i] = (data[i] + rng.choice([-1, 1, 16, -16])) & 0xFF
            else:
                data[i] = rng.randrange(256)

# --- Hydra's image havoc: AFL's length-preserving operators -----------------
#
# Hydra mutates the *compressed* metadata buffer (every metadata block
# concatenated) and writes it back through a fixed extent table, so only
# AFL operators that keep the length are usable. Upstream keeps cases 0-11
# of afl-fuzz.c's havoc switch (delete/insert are commented out) and stacks
# 1 << (1 + UR(7)) of them per mutation. The constants and the operator
# order below are afl-fuzz.c's, so a Hydra corpus entry and one made here
# are drawn from the same distribution.
#
# Translated from Hydra's src/afl/afl-fuzz.c and config.h (MIT, SSLab@Gatech).

ARITH_MAX = 35
HAVOC_STACK_POW2 = 7
HAVOC_BLK_SMALL = 32
HAVOC_BLK_MEDIUM = 128
HAVOC_BLK_LARGE = 1500
HAVOC_BLK_XL = 32768

INTERESTING_8 = [-128, -1, 0, 1, 16, 32, 64, 100, 127]
INTERESTING_16 = [-32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767]
INTERESTING_32 = [-2147483648, -100663046, -32769, 32768, 65535, 65536,
                  100663045, 2147483647]


def _ur(rng, limit):
    """AFL's UR(): one uniform value in [0, limit)."""
    return rng.randrange(limit)


def _choose_block_len(rng, limit):
    """AFL's choose_block_len with run_over10m and queue_cycle >= 3: the
    full three-tier distribution over 1..32, 32..128 and 128..32768."""
    rlim = 3
    r = _ur(rng, rlim)
    if r == 0:
        lo, hi = 1, HAVOC_BLK_SMALL
    elif r == 1:
        lo, hi = HAVOC_BLK_SMALL, HAVOC_BLK_MEDIUM
    elif _ur(rng, 10):
        lo, hi = HAVOC_BLK_MEDIUM, HAVOC_BLK_LARGE
    else:
        lo, hi = HAVOC_BLK_LARGE, HAVOC_BLK_XL
    if lo >= limit:
        lo = 1
    return lo + _ur(rng, min(hi, limit) - lo + 1)


def _read_int(buf, pos, width):
    return int.from_bytes(buf[pos:pos + width], "little")


def _write_int(buf, pos, width, value):
    buf[pos:pos + width] = (value & ((1 << (8 * width)) - 1)) \
        .to_bytes(width, "little")


def afl_havoc(buf, rng):
    """AFL havoc cases 0-11 on `buf`, in place; length never changes.

    One call is one AFL havoc iteration: a stacked count of 1 << (1 + UR(7))
    operators drawn uniformly from the twelve cases. Word and dword cases
    pick the endian at random (AFL's SWAP16/SWAP32 branch), arithmetic is
    modulo 2^width like the C unsigned ops.
    """
    n = len(buf)
    if n == 0:
        return
    stacking = 1 << (1 + _ur(rng, HAVOC_STACK_POW2))
    for _ in range(stacking):
        case = _ur(rng, 12)
        if case == 0:
            pos = _ur(rng, n << 3)
            buf[pos >> 3] ^= 1 << (pos & 7)
        elif case == 1:
            buf[_ur(rng, n)] = INTERESTING_8[_ur(rng, len(INTERESTING_8))] & 0xFF
        elif case in (2, 3) and n >= (2 if case == 2 else 4):
            width = 2 if case == 2 else 2 * 2
            table = INTERESTING_16 if case == 2 else INTERESTING_32
            pos = _ur(rng, n - width + 1)
            value = table[_ur(rng, len(table))] & ((1 << (8 * width)) - 1)
            if _ur(rng, 2) == 0:
                value = int.from_bytes(value.to_bytes(width, "little"), "big")
            _write_int(buf, pos, width, value)
        elif case in (4, 5):
            delta = 1 + _ur(rng, ARITH_MAX)
            pos = _ur(rng, n)
            buf[pos] = (buf[pos] - delta if case == 4 else buf[pos] + delta) & 0xFF
        elif case in (6, 7, 8, 9) and n >= (2 if case < 8 else 4):
            width = 2 if case < 8 else 4
            pos = _ur(rng, n - width + 1)
            delta = 1 + _ur(rng, ARITH_MAX)
            value = _read_int(buf, pos, width)
            if _ur(rng, 2) == 0:
                # big-endian branch: byte-swap, add, byte-swap back
                raw = buf[pos:pos + width]
                value = int.from_bytes(raw, "big")
                value = value - delta if case in (6, 8) else value + delta
                buf[pos:pos + width] = (value & ((1 << (8 * width)) - 1)) \
                    .to_bytes(width, "big")
            else:
                value = value - delta if case in (6, 8) else value + delta
                _write_int(buf, pos, width, value)
        elif case == 10:
            pos = _ur(rng, n)
            buf[pos] ^= 1 + _ur(rng, 255)
        elif case == 11 and n >= 2:
            copy_len = _choose_block_len(rng, n - 1)
            copy_from = _ur(rng, n - copy_len + 1)
            copy_to = _ur(rng, n - copy_len + 1)
            if _ur(rng, 4):
                if copy_from != copy_to:
                    buf[copy_to:copy_to + copy_len] = buf[copy_from:copy_from + copy_len]
            else:
                fill = _ur(rng, 256) if _ur(rng, 2) else buf[_ur(rng, n)]
                buf[copy_to:copy_to + copy_len] = bytes([fill]) * copy_len


# --- Where to aim ------------------------------------------------------------
#
# A metadata buffer is mostly filler: free inode slots, bitmap tails, the
# padding between directory entries. The kernel never parses those bytes as
# structure, so a flip there is a boot spent learning nothing. Measured on
# the 8 MiB seed, 97.4% of the compressed metadata buffer is 64-byte chunks
# of a single repeated byte.
#
# syzkaller's heatmap solves the same problem for its disk images
# (`prog/heatmap.go`): view the data as 64-byte chunks, drop the ones that
# are a single repeated byte, and choose mutation sites among what is left.
# The idea transfers; the rest of syzkaller's image mutation does not (see
# docs/IMAGE_MUTATION_SURVEY.md).

HEATMAP_GRANULARITY = 64


def interesting_segments(buf, granularity=HEATMAP_GRANULARITY):
    """`(offset, length)` runs of `buf` that are not a single repeated byte.

    The runs are the chunks of `granularity` bytes that hold more than one
    distinct byte, merged where they are adjacent. An all-constant buffer
    yields no runs: there is nothing worth aiming at.
    """
    runs = []
    off = 0
    cur = 0
    for start in range(0, len(buf), granularity):
        chunk = buf[start:start + granularity]
        first = chunk[0]
        if all(b == first for b in chunk):
            if cur:
                runs.append((off, cur))
                off += cur
                cur = 0
            off += len(chunk)
        else:
            cur += len(chunk)
    if cur:
        runs.append((off, cur))
    return runs


def pick_interesting(runs, total, rng):
    """One offset among the `total` bytes the `runs` cover.

    `runs` is `interesting_segments(buf)` and `total` the sum of its lengths.
    Returns None when there is nothing to pick.
    """
    if not runs or total <= 0:
        return None
    want = rng.randrange(total)
    seen = 0
    for off, length in runs:
        if want < seen + length:
            return off + (want - seen)
        seen += length
    return runs[-1][0]


def afl_havoc_aimed(buf, rng, runs):
    """`afl_havoc` restricted to the offsets `runs` covers.

    Same twelve operators and the same stacking count as `afl_havoc`; the
    only difference is where a case may land. A case that needs a width
    (`INTERESTING_16`, the 16/32-bit arithmetic, the block copy) needs room
    for that width, so it is drawn from the runs long enough to hold it and
    the position is drawn inside the run.

    A run set that cannot hold any width is not a reason to do nothing: the
    byte-sized cases (bit flip, interesting 8-bit, byte arithmetic) still
    apply, so the buffer changes.
    """
    if not runs:
        return
    wide = [(off, length) for off, length in runs if length >= 4]
    narrow = [(off, length) for off, length in runs if length >= 2]
    byte_runs = runs
    for _ in range(1 << (1 + _ur(rng, HAVOC_STACK_POW2))):
        case = _ur(rng, 12)
        if case == 0:
            off, length = byte_runs[_ur(rng, len(byte_runs))]
            # A bit flip picks a byte inside the run and a bit inside it.
            pos = off + _ur(rng, length)
            buf[pos] ^= 1 << _ur(rng, 8)
        elif case == 1:
            off, length = byte_runs[_ur(rng, len(byte_runs))]
            pos = off + _ur(rng, length)
            buf[pos] = INTERESTING_8[_ur(rng, len(INTERESTING_8))] & 0xFF
        elif case in (2, 3) and narrow:
            width = 2 if case == 2 else 4
            pool = narrow if width == 2 else wide
            if pool:
                off, length = pool[_ur(rng, len(pool))]
                pos = off + _ur(rng, length - width + 1)
                table = INTERESTING_16 if width == 2 else INTERESTING_32
                value = table[_ur(rng, len(table))] & ((1 << (8 * width)) - 1)
                if _ur(rng, 2) == 0:
                    value = int.from_bytes(value.to_bytes(width, "little"), "big")
                _write_int(buf, pos, width, value)
        elif case in (4, 5):
            off, length = byte_runs[_ur(rng, len(byte_runs))]
            pos = off + _ur(rng, length)
            delta = 1 + _ur(rng, ARITH_MAX)
            buf[pos] = (buf[pos] - delta if case == 4
                        else buf[pos] + delta) & 0xFF
        elif case in (6, 7, 8, 9) and wide:
            width = 2 if case < 8 else 4
            pool = narrow if width == 2 else wide
            off, length = pool[_ur(rng, len(pool))]
            pos = off + _ur(rng, length - width + 1)
            delta = 1 + _ur(rng, ARITH_MAX)
            value = _read_int(buf, pos, width)
            if _ur(rng, 2) == 0:
                raw = buf[pos:pos + width]
                value = int.from_bytes(raw, "big")
                value = value - delta if case in (6, 8) else value + delta
                buf[pos:pos + width] = (value & ((1 << (8 * width)) - 1)) \
                    .to_bytes(width, "big")
            else:
                value = value - delta if case in (6, 8) else value + delta
                _write_int(buf, pos, width, value)
        elif case == 10:
            off, length = byte_runs[_ur(rng, len(byte_runs))]
            pos = off + _ur(rng, length)
            buf[pos] ^= 1 + _ur(rng, 255)
        elif case == 11 and len(runs) and max(l for _, l in runs) >= 2:
            # A block copy needs both ends inside the aimed runs, so it is
            # drawn from one run and may only land inside that same run.
            off, length = narrow[_ur(rng, len(narrow))]
            copy_len = _choose_block_len(rng, length - 1) if length > 1 else 1
            copy_len = max(1, min(copy_len, length))
            copy_from = off + _ur(rng, length - copy_len + 1)
            copy_to = off + _ur(rng, length - copy_len + 1)
            if _ur(rng, 4):
                if copy_from != copy_to:
                    buf[copy_to:copy_to + copy_len] = \
                        buf[copy_from:copy_from + copy_len]
            else:
                fill = _ur(rng, 256) if _ur(rng, 2) else buf[_ur(rng, len(buf))]
                buf[copy_to:copy_to + copy_len] = bytes([fill]) * copy_len


def splice(data, donor, rng, bs, lo, regions=None):
    """Block-aligned region swap with another corpus image.

    AFL's splice operator, which the op dimension had and the image dimension
    did not. Alignment keeps the result a structurally coherent filesystem
    with one region replaced by another's. With `regions`, the run stays
    inside one metadata range, so a multi-cluster directory or a segment of
    the inode table is replaced by its counterpart rather than by a random
    span that straddles data and metadata.
    """
    if not donor or len(donor) != len(data):
        return False
    nblk = len(data) // bs
    if nblk < 4:
        return False
    if regions:
        spans = []
        for a, b in regions:
            first = (a + bs - 1) // bs
            last = b // bs
            if last - first >= 1:
                spans.append((first, last))
        if not spans:
            return False
        first, last = spans[rng.randrange(len(spans))]
        start = rng.randrange(first, last)
        end = min(start + rng.randint(1, 8), last)
    else:
        start = rng.randrange(lo // bs, nblk - 2)
        end = min(start + rng.randint(1, 8), nblk)
    a, b = start * bs, end * bs
    if bytes(data[a:b]) == bytes(donor[a:b]):
        return False
    data[a:b] = donor[a:b]
    return True
