"""Dump the whole seed filesystem as a tree, to judge it as a mutation base.

The question this answers is not "does the image mount" -- it does. It is
whether perturbing this image can *reach* new kernel behaviour, which depends
on what variety the image contains: file types the VFS has branches for,
ownership that does not wall every path behind EACCES, permission modes with
setuid/sticky bits, hardlinks, symlinks, deep directories, and free space to
create into. An image that is uniform reads as uniform no matter how it is
flipped, so this prints the histogram that decides it.
"""
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from oracle.analyze_img import Ext2, u16, u32, S_IFMT

S_IFSOCK, S_IFLNK, S_IFREG, S_IFBLK, S_IFDIR, S_IFCHR, S_IFIFO = (
    0xC000, 0xA000, 0x8000, 0x6000, 0x4000, 0x2000, 0x1000)


def i_mode(x):
    r = []
    for c, ch in ((0o400, "r"), (0o200, "w"), (0o100, "x")):
        if x & c:
            r.append(ch)
    if x & 0o4000:
        r.append("s")
    if x & 0o2000:
        r.append("g")
    if x & 0o1000:
        r.append("t")
    return "".join(r) or "-"


def dump(img_path):
    b = Path(img_path).read_bytes()
    fs = Ext2(b)
    print(f"image {img_path}  {len(b)} bytes  superblock parses: {fs.ok}")
    if not fs.ok:
        return
    rev = u32(b, 1024 + 0x4C)
    feat = u32(b, 1024 + 0x5C) if rev >= 1 else 0
    feat_compat = u32(b, 1024 + 0x60) if rev >= 1 else 0
    names = {0x2: "DIR_INDEX", 0x20: "EXT_ATTR", 0x40: "RESIZE_INODE",
             0x80: "DIR_NBLOCKS"}
    have = [v for k, v in names.items() if feat & k]
    comp = {0x1: "HAS_JOURNAL", 0x4: "EXTENTS", 0x20: "FLEX_BG",
            0x200: "HUGE_FILE", 0x400: "DIR_NLINK", 0x800: "CGRP_SEES",
            0x1000: "SAME_MNT", 0x2000: "FLEX_LIST",
            0x4000: "META_BG", 0x8000: "EXTENTS_BG"}
    have_c = [v for k, v in comp.items() if feat_compat & k]
    print(f"  rev={rev} block_size={fs.bs} inode_size={fs.isz} "
          f"inodes_per_group={fs.ipg} groups={len(fs.tables)}")
    print(f"  feature_compat: {' '.join(have_c) or '(none)'}")
    print(f"  feature_incompat: {' '.join(have) or '(none)'}")
    # Group descriptor: 0x00 block_bitmap, 0x04 inode_bitmap,
    # 0x08 inode_table, 0x0C free_blocks_count_lo, 0x0E free_inodes_count,
    # 0x10 used_dirs_count_lo -- all u16 from 0x0C on, not u32 from 0x04.
    def gd16(g, off):
        o = fs.gd + g * fs.desc + off
        return u16(b, o) if o + 2 <= len(b) else 0

    ngroups = len(fs.tables)
    free_blocks = sum(gd16(g, 0x0C) for g in range(ngroups))
    free_inodes = sum(gd16(g, 0x0E) for g in range(ngroups))
    used_dirs = sum(gd16(g, 0x10) for g in range(ngroups))
    print(f"  free blocks={free_blocks} free inodes={free_inodes} "
          f"used_dirs={used_dirs}")
    total_blocks = u32(b, 1024 + 0x04)
    print(f"  total blocks={total_blocks} -> "
          f"{100 * (1 - free_blocks / total_blocks):.1f}% full")

    inodes = list(fs.inodes())
    kinds = Counter(S_IFMT.get(m & 0xF000, hex(m & 0xF000)) for _, _, m in inodes)
    print(f"  {len(inodes)} inodes in use: {dict(kinds)}")

    # uid/gid histogram: the EACCES wall lives here. ext2 inode: i_uid u16 at
    # 0x02, i_dtime u32 at 0x14, i_gid u16 at 0x18, i_links_count u16 at 0x1A.
    uid = Counter()
    gids = Counter()
    special = []
    nlinks = []
    for ino, o, mode in inodes:
        u = u16(b, o + 0x02)
        g = u16(b, o + 0x18)
        nl = u16(b, o + 0x1A)
        uid[u] += 1
        gids[g] += 1
        nlinks.append((ino, nl))
        if mode & 0o4000:
            special.append((ino, "setuid"))
        if mode & 0o2000:
            special.append((ino, "setgid"))
        if mode & 0o1000:
            special.append((ino, "sticky"))
    print(f"  uid histogram: {dict(uid)}   gid histogram: {dict(gids)}")
    print(f"  special bits: {special or '(none)'}")
    print(f"  i_links_count: {nlinks}")

    # xattr presence: one of the never-entered areas. A live inode's
    # i_file_acl is at 0x68 (h_i) or 0x84 (128-byte), l_i at 0xE0/0xFC.
    magic = b.find(b"\xea\x01\x00\x00")
    print(f"  extended-attribute block 0xEA01 present: {magic >= 0} "
          f"(first at byte {magic})")

    print("\n  tree:")
    def name_of(ino):
        return f"({ino})"

    def walk(ino, path, depth):
        for cur, target, nlen in fs.dirents(ino):
            nm = nlen.decode("utf-8", "replace")
            if nm in (".", ".."):
                continue
            child = f"{path.rstrip('/')}/{nm}"
            o = None
            for i, oo, m in inodes:
                if i == target:
                    o, mode = oo, m
                    break
            if o is None:
                print("   " + "  " * depth + f"{nm} -> dangling inode {target}")
                continue
            t = S_IFMT.get(mode & 0xF000, hex(mode & 0xF000))
            size = u32(b, o + 0x04)
            perm = i_mode(mode & 0o7777)
            own = f"{u16(b, o + 0x02)}:{u16(b, o + 0x18)}"
            extra = f" {size}B" if t == "REG" else ""
            tgt = ""
            if t == "LNK":
                blk = u32(b, o + 0x28)
                n = u32(b, o + 0x04)
                if blk:
                    tgt = " -> " + bytes(
                        b[blk * fs.bs:blk * fs.bs + min(n, 120)]
                    ).decode("utf-8", "replace")
            print("   " + "  " * depth +
                  f"{nm:<20} {t:<4} {perm} {own:<8} "
                  f"nlink={u16(b, o+0x1A)}{extra}{tgt}")
            if t == "DIR" and depth < 6:
                walk(target, child, depth + 1)

    walk(2, "", 1)


if __name__ == "__main__":
    dump(sys.argv[1] if len(sys.argv) > 1 else "seed_ext2.img")