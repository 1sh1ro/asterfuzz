"""L4: disk resource leak check (see module docstring in the public API
below for the design). Image-side counters: superblock tally vs bitmap
truth.
"""
import struct

from . import ext2fmt

SB_FREE_BLOCKS = 0x0C
SB_FREE_INODES = 0x10


def sb_counters(img: bytes):
    """(free_blocks, free_inodes) as the superblock states them, or None."""
    if len(img) < 2048 or ext2fmt.u16(img, 1024 + ext2fmt.SB_MAGIC) != 0xEF53:
        return None
    fb = struct.unpack_from("<I", img, 1024 + SB_FREE_BLOCKS)[0]
    fi = struct.unpack_from("<I", img, 1024 + SB_FREE_INODES)[0]
    return fb, fi


def bitmap_counters(img: bytes):
    """(free_blocks, free_inodes) as the bitmaps state them, or None.

    Walks every group's bitmap blocks bit by bit. This is what a future
    mount would actually see, not what anything claims: a kernel that
    allocated without freeing leaves the bit set and only this walk
    notices.
    """
    try:
        L = ext2fmt.parse(img)
    except ValueError:
        return None
    if L is None:
        return None
    bs = L.bs
    fb = fi = 0
    for g, gd in enumerate(L.groups):
        bb = gd["bb"] * bs
        ib = gd["ib"] * bs
        gdict = L.groups[g]
        first = gdict["first_block"]
        nblocks = min(L.blocks_per_group, L.total_blocks - first)
        nbytes = (nblocks + 7) // 8
        if bb + nbytes > len(img) or ib + (L.inodes_per_group + 7) // 8 > len(img):
            return None
        for i in range(nblocks):
            if not (img[bb + (i >> 3)] >> (i & 7)) & 1:
                fb += 1
        nino = min(L.inodes_per_group,
                   L.inodes_count - g * L.inodes_per_group)
        for i in range(nino):
            if not (img[ib + (i >> 3)] >> (i & 7)) & 1:
                fi += 1
    return fb, fi
