"""Hydra's metadata-only image dimension, ported from upstream.

Ported from Hydra's src/fs/ext4/ext4_fuzzer.cc and src/fs/fsfuzzer.hh:
Copyright (c) 2019 SSLab@Gatech https://gts3.org, MIT license
(https://github.com/sslab-gatech/hydra/blob/master/LICENSE.md).

Hydra (SOSP'19, SSLab@Gatech, MIT) does not mutate an ext filesystem image
in place. `src/fs/ext4/ext4_fuzzer.cc` extracts every block the kernel
parses as structure into one contiguous buffer (`compress`), AFL's havoc
mutates that buffer, and `decompress` copies each extent back into the
image by the same offset table. The image's size never changes, and neither
does the extent table, which is what makes the length-preserving subset of
havoc the only one Hydra keeps.

This module is that codec, read through `oracle.ext2fmt` instead of
libext2fs. The block set is upstream's `find_metadata_blocks`:

  * per group: the superblock and group-descriptor backups (including the
    reserved GDT blocks), the block and inode bitmaps, and the whole inode
    table;
  * per inode with a non-zero link count: its ACL block, and what
    `ext2fs_block_iterate3` yields -- for a directory every data block, for
    a regular file only the indirect blocks (`blockcnt < 0`). Symlinks,
    FIFOs, device nodes and sockets are skipped; their "blocks" are the
    target name or nothing at all.

Upstream's `fix_checksum` clears ext4's GDT and metadata checksum
features after the copy-back so a mutated crc does not fail the mount.
ext2 has neither bit; the write is kept so the port is the same on an ext4
image and costs nothing on ext2.

What this is NOT: the extent walk is bounded by the same parser limits as
the model (block pointers, no extent trees), so on an ext4 image with
extents the file blocks upstream would visit are partly absent here. The
Asterinas guest mounts ext2, which is the format this was written for.
"""

from ... import ext2fmt

SB_BASE = 1024
SB_FIRST_META_BG = 0x150
SB_RO_COMPAT = ext2fmt.SB_FEATURE_RO_COMPAT
SB_RESERVED_GDT_COUNT = 0xCC
RO_COMPAT_GDT_CSUM = 0x10
RO_COMPAT_METADATA_CSUM = 0x400
RO_COMPAT_SPARSE_SUPER = 0x0001
INCOMPAT_META_BG = 0x0010

# The i_block[] slot the single indirect pointer lives in.
INDIRECT_SLOT = 12
I_FILE_ACL = 0x64
S_IFMT = 0xF000
S_IFDIR = 0x4000
S_IFREG = 0x8000
_NO_BLOCK_TYPES = (0xA000, 0x1000, 0x2000, 0x6000, 0xC000)


def _total_groups(L):
    return (L.total_blocks - L.first_data_block + L.blocks_per_group - 1) \
        // L.blocks_per_group


def _in_range(L, blk):
    return 0 < blk < L.total_blocks and (blk + 1) * L.bs <= len(L.img)


def _indirect_blocks(L, blk, depth, out, seen):
    """Blocks reachable through an indirect pointer, pointer block included.

    Mirrors what the block iterator reports with `blockcnt < 0` for a
    regular file: the indirect blocks themselves, not the data they map.
    `seen` breaks the loops a corrupted pointer can otherwise form.
    """
    if blk in seen or not _in_range(L, blk):
        return
    seen.add(blk)
    out.add(blk)
    base = blk * L.bs
    for i in range(L.bs // 4):
        p = ext2fmt.u32(L.img, base + i * 4)
        if p and depth > 1:
            _indirect_blocks(L, p, depth - 1, out, seen)


def _inode_blocks(L, ino, out, seen):
    """Upstream's per-inode block set for one linked inode."""
    off = L.inode_off(ino)
    if off is None:
        return
    mode = ext2fmt.u16(L.img, off + ext2fmt.I_MODE)
    typ = mode & S_IFMT
    if typ in _NO_BLOCK_TYPES:
        return                      # symlink, fifo, chr, blk, socket
    if off + I_FILE_ACL + 4 <= len(L.img):
        acl = ext2fmt.u32(L.img, off + I_FILE_ACL)
        if acl and _in_range(L, acl):
            out.add(acl)
    ptrs = L.block_ptrs(ino)
    if typ == S_IFDIR:
        for b in ptrs[:INDIRECT_SLOT]:
            if b and _in_range(L, b):
                out.add(b)
    if typ in (S_IFDIR, S_IFREG):
        for depth, slot in ((1, INDIRECT_SLOT), (2, INDIRECT_SLOT + 1),
                            (3, INDIRECT_SLOT + 2)):
            if ptrs[slot]:
                _indirect_blocks(L, ptrs[slot], depth, out, seen)


def _super_and_bgd_blocks(L, g, incompat, ro_compat, out):
    """Where group `g` keeps its superblock and descriptor backups.

    `ext2fs_super_and_bgd_loc2`: with sparse_super the backups sit in
    groups 0, 1 and the powers and multiples of 3, 5 and 7; without it,
    every group has one. Group 0's superblock is at s_first_data_block
    (block 1 on a 1K filesystem, whose block 0 is the boot block). The
    descriptors follow the superblock for `desc_blocks` blocks, plus the
    reserved GDT blocks; with META_BG only `s_first_meta_bg` of them.
    """
    first = L.first_data_block + g * L.blocks_per_group
    sparse = bool(ro_compat & RO_COMPAT_SPARSE_SUPER)
    if sparse and g != 1 and not any(g == p or g % p == 0 for p in (3, 5, 7)):
        return
    sb = L.first_data_block if g == 0 else first
    if g == 0 and L.first_data_block == 1:
        out.add(0)
    if _in_range(L, sb):
        out.add(sb)
    n_desc = (_total_groups(L) * L.desc_size + L.bs - 1) // L.bs
    if incompat & INCOMPAT_META_BG:
        n_desc = ext2fmt.u32(L.img, SB_BASE + SB_FIRST_META_BG)
    elif ext2fmt.u32(L.img, SB_BASE + ext2fmt.SB_REV_LEVEL) >= 1:
        n_desc += ext2fmt.u16(L.img, SB_BASE + SB_RESERVED_GDT_COUNT)
    for b in range(sb + 1, sb + 1 + n_desc):
        if _in_range(L, b):
            out.add(b)


def _linked_inodes(L):
    """Inode numbers with a non-zero link count, as upstream's scan yields them.

    The link counts of a group's inode table are read in one pass rather
    than through `Layout.inode()`: that is three struct reads per inode,
    and a 4096-inode group pays it 4096 times on every call.
    """
    img, bs, stride = L.img, L.bs, L.inode_size
    for g, grp in enumerate(L.groups):
        n = min(L.inodes_per_group, L.n_inodes_usable - g * L.inodes_per_group)
        if n <= 0:
            continue
        first = grp["it"] * bs + ext2fmt.I_LINKS
        if first + (n - 1) * stride + 2 > len(img):
            n = (len(img) - first - 2) // stride + 1
        for idx in range(n):
            o = first + idx * stride
            if img[o] | img[o + 1]:
                yield g * L.inodes_per_group + idx + 1


def metadata_blocks(img: bytes) -> list:
    """Sorted block numbers Hydra's compress() would extract from `img`."""
    L = ext2fmt.parse(img)
    if L is None:
        return []
    blocks = set()
    incompat = ext2fmt.u32(img, L.sb + ext2fmt.SB_FEATURE_INCOMPAT)
    ro_compat = ext2fmt.u32(img, L.sb + ext2fmt.SB_FEATURE_RO_COMPAT)
    # The parser stops at 64 groups or at the image's end; walk the groups
    # it resolved -- their bitmaps and inode tables are where the bytes are.
    for g, grp in enumerate(L.groups):
        _super_and_bgd_blocks(L, g, incompat, ro_compat, blocks)
        for key in ("bb", "ib"):
            if _in_range(L, grp[key]):
                blocks.add(grp[key])
        it_blocks = (L.inodes_per_group * L.inode_size + L.bs - 1) // L.bs
        for b in range(grp["it"], grp["it"] + it_blocks):
            if _in_range(L, b):
                blocks.add(b)

    seen = set()
    for ino in _linked_inodes(L):
        _inode_blocks(L, ino, blocks, seen)
    return sorted(blocks)


def metadata_extents(img: bytes) -> list:
    """`(offset, length)` runs of consecutive metadata blocks: upstream's
    `release_metadata` output, adjacent blocks merged into one extent."""
    L = ext2fmt.parse(img)
    if L is None:
        return []
    out = []
    for b in metadata_blocks(img):
        off = b * L.bs
        if out and out[-1][0] + out[-1][1] == off:
            out[-1] = (out[-1][0], out[-1][1] + L.bs)
        else:
            out.append((off, L.bs))
    return out


def compress(img: bytes, extents=None) -> bytes:
    """The concatenated metadata extents of `img`, in offset order."""
    if extents is None:
        extents = metadata_extents(img)
    return b"".join(img[a:a + n] for a, n in extents)


def decompress(img: bytes, meta: bytes, extents=None) -> bytes:
    """Write `meta` back into a copy of `img` through the extent table.

    Same contract as upstream, except that a buffer whose length does not
    match the table raises here instead of running past the last extent.
    """
    if extents is None:
        extents = metadata_extents(img)
    out = bytearray(img)
    pos = 0
    for a, n in extents:
        if pos + n > len(meta):
            raise ValueError("metadata buffer shorter than the extent table")
        out[a:a + n] = meta[pos:pos + n]
        pos += n
    if pos != len(meta):
        raise ValueError("metadata buffer longer than the extent table")
    return bytes(out)


def fix_checksum(img: bytearray) -> None:
    """Upstream's fix_checksum: drop GDT and metadata checksum features."""
    o = SB_BASE + SB_RO_COMPAT
    v = ext2fmt.u32(img, o) & ~(RO_COMPAT_GDT_CSUM | RO_COMPAT_METADATA_CSUM)
    img[o:o + 4] = v.to_bytes(4, "little")
