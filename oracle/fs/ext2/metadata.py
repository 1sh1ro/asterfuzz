"""Byte ranges ext2 parses as metadata: bitmaps, inode tables, directory blocks.

Uniform havoc above the guard spends almost every flip in free data blocks or
file contents -- on a sparse 8 MiB fixture that is ~99% of the image -- and the
kernel never reads those bytes as structure, so the flip teaches nothing. The
ranges below are what a mount, a lookup, a readdir and a stat actually parse.

Not included, deliberately:

  * the superblock and group descriptors (below the mutator's guard: a flip
    there mostly just fails the mount);
  * indirect block pointers' targets and file data blocks (the model does not
    follow indirect blocks either, so mutating them only produces rounds the
    oracle has to decline);
  * free blocks, for the same reason as file data.

The ranges are returned sorted and clamped to the image; `[]` means the image
did not parse, in which case the mutator falls back to its old whole-tail
behaviour.
"""
from ... import ext2fmt

S_IFDIR = 0x4000


def _clamp(off: int, size: int, n: int):
    if off < 0 or off >= n or size <= 0:
        return (0, 0)
    return (off, min(off + size, n))


def metadata_ranges(img: bytes) -> list:
    L = ext2fmt.parse(img)
    if L is None:
        return []
    bs, n = L.bs, len(img)
    out = []

    # Fixing metadata: every group's two bitmaps and its inode table.
    for g in L.groups:
        out.append(_clamp(g["bb"] * bs, bs, n))
        out.append(_clamp(g["ib"] * bs, bs, n))
        it_bytes = L.inodes_per_group * L.inode_size
        it_blocks = (it_bytes + bs - 1) // bs
        out.append(_clamp(g["it"] * bs, it_blocks * bs, n))

    # Directory data blocks, walked from the root inode. Direct pointers only,
    # the same limit the model's tree walk has; deeper trees are left alone
    # rather than mutated into states the model cannot describe.
    seen_ino, seen_blk = set(), set()
    stack = [2]
    while stack:
        ino = stack.pop()
        if ino in seen_ino:
            continue
        seen_ino.add(ino)
        rec = L.inode(ino)
        if rec is None or rec[1] & 0xF000 != S_IFDIR:
            continue
        for blk in L.block_ptrs(ino)[:12]:
            if not blk or blk in seen_blk:
                continue
            ents = L.read_dir_block(blk)
            if ents is None:
                continue
            seen_blk.add(blk)
            out.append(_clamp(blk * bs, bs, n))
            for _cur, child, name in ents:
                if name in (b".", b".."):
                    continue
                crec = L.inode(child)
                if crec is not None and crec[1] & 0xF000 == S_IFDIR:
                    stack.append(child)
    return sorted({r for r in out if r[1] > r[0]})
