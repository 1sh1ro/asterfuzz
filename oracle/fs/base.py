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


def havoc(data, rng, lo):
    """2-3 separate regions of 2-12 bytes above `lo`.

    The old version did 1-4 bytes in one region on 55% of rounds -- roughly
    1.2 bytes per mutated image, shallow enough to exhaust almost
    immediately. Overlapping regions are the point: filesystem bugs need
    several fields to disagree.
    """
    for _ in range(rng.randint(2, 3)):
        start = rng.randrange(lo, max(lo + 1, len(data) - 4096))
        for _ in range(rng.randint(2, 12)):
            i = min(len(data) - 1, start + rng.randrange(4096))
            roll = rng.random()
            if roll < 0.4:
                data[i] ^= 1 << rng.randrange(8)
            elif roll < 0.7:
                data[i] = (data[i] + rng.choice([-1, 1, 16, -16])) & 0xFF
            else:
                data[i] = rng.randrange(256)


def splice(data, donor, rng, bs, lo):
    """Block-aligned region swap with another corpus image.

    AFL's splice operator, which the op dimension had and the image dimension
    did not. Alignment keeps the result a structurally coherent filesystem
    with one region replaced by another's.
    """
    if not donor or len(donor) != len(data):
        return False
    nblk = len(data) // bs
    if nblk < 4:
        return False
    start = rng.randrange(lo // bs, nblk - 2)
    end = min(start + rng.randint(1, 8), nblk)
    a, b = start * bs, end * bs
    if bytes(data[a:b]) == bytes(donor[a:b]):
        return False
    data[a:b] = donor[a:b]
    return True
