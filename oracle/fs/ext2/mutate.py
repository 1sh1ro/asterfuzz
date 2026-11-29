"""Image-dimension mutator for ext2: syzkaller-style havoc, block splice.

Measured: the structural pokes this function used to carry are decorative
for coverage -- four perturbed fixtures changed no function the guest
executes (two changed the directory listing), ten hand-built geometry
candidates added zero functions, and coverage steps only where the inode
cache's B-tree grows. The only image property worth spending boots on is one
random flips already reach: a byte somewhere in the metadata region that the
kernel parses differently. Field-level aiming adds nothing that random flips
inside the same region do not.

Offsets are still parsed out of the superblock -- for the *guard*, not for
aiming: havoc below the guard would land in the boot sector and the
superblock, where almost every flip just breaks the mount and costs a boot
that observes nothing. The image being mutated is a corpus entry earlier
rounds already modified, so the guard position is no longer guaranteed to be
the seed's and is re-derived each round.

Havoc and splice are confined to `metadata_ranges()` -- the group bitmaps,
inode tables and directory blocks the kernel actually parses -- rather than
to everything above the guard. On a sparse fixture the tail is almost all
free blocks and file data, and a flip there is served back verbatim: the
guest runs no new code. The mountability gate below is what keeps the
metadata-aimed candidates from becoming fixtures when a flip breaks the
volume.

The returned mutator also gates which images may become a parent: a
superblock that no longer parses must not propagate, so main.py consults
`usable()` before inheriting an entry's image. Without that gate a single
wrecked round seeds the next generation. This gate is the fsck step syzkaller
runs before spending a boot; the harness has no separate fsck pass, so
parse() is what stands in for it.
"""
from ... import ext2fmt
from ..base import havoc, splice
from .metadata import metadata_ranges


def make_image_mutator(seed_image):
    def parse(data):
        """Geometry for the guard and the gate. The model reads the same
        fields to learn what the filesystem holds; separate parsers would
        mean a silent disagreement, and every divergence after it is noise.
        """
        return ext2fmt.parse(data)

    def mutate(base, donor, rng):
        """Return mutated bytes. Always differs from `base`.

        Bit-level operators only, in the syzkaller mold: bit flips, byte
        arithmetic, block-region splice. The guard keeps every flip inside
        the region the kernel actually parses (above the group descriptors);
        `mountable()` below is the gate that keeps a wrecked parent from
        seeding the next generation, standing in for the fsck pass syzkaller
        runs before spending an execution.
        """
        data = bytearray(base)
        L = parse(data)
        if L is None:
            # Unparseable parent. Fall back to a single region of havoc so
            # the round still does *something*; main.py's usable() gate is
            # what stops this from becoming the next generation's base.
            lo = 0x2000 if len(data) > 0x4000 else 0
            havoc(data, rng, lo)
            if bytes(data) == base:
                data[min(len(data) - 1, lo)] ^= 0xFF
            return bytes(data)

        regions = metadata_ranges(data)
        if rng.random() < 0.25:
            splice(data, donor, rng, L.bs, L.guard, regions=regions)
        havoc(data, rng, L.guard, regions=regions)
        if bytes(data) == base:
            havoc(data, rng, L.guard, regions=regions)
        if bytes(data) == base:
            data[L.guard] ^= 0xFF
        return bytes(data)

    def mountable(img):
        """True if the guest still has a root directory it could reach.

        A parsing superblock is not enough. Every value p_mode writes --
        0o000, 0o644, 0o777, 0o1777, 0o2755, 0o4755, 0o7777 -- carries no
        S_IFMT bits, so a single hit strips the file type off an inode. Gating
        on parse() alone let such an image become a parent anyway: in a
        measured 20-generation chain every allocated inode had lost its type
        by the end, the filesystem could no longer be mounted, and the rest of
        the chain was spent mutating an image no guest will ever read.
        """
        L = parse(img)
        if L is None:
            return False
        rec = L.inode(2)
        if rec is None or rec[1] & 0xF000 != 0x4000:
            return False
        blk = L.block_ptrs(2)
        # block_ptrs always returns 15 slots, so `bool(blk)` is always true --
        # the test is whether the root's *first* pointer is a real, in-range
        # block. Zero means the root has no data block at all.
        return bool(blk) and blk[0] > 0 and blk[0] * L.bs + L.bs <= len(img)

    mutate.usable = mountable
    return mutate
