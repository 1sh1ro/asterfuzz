"""Image-dimension mutator for ext2: Hydra's metadata havoc, splice.

The image dimension follows Hydra (SOSP'19, `src/fs/ext4/ext4_fuzzer.cc`):
every metadata block is extracted into one contiguous buffer, AFL's havoc
is applied to that buffer, and the result is written back through the same
extent table (`hydra.py`). Nothing else in the image moves, so every byte
the kernel parses as structure is reachable by the mutator, and nothing it
serves back as data is. The donor is Hydra's splice: the tail of the
donor's compressed buffer from a random cut, which puts the donor's
metadata at the same extent positions, never a raw disk span.

Why not field-level aiming: the structural pokes this function used to
carry were decorative for coverage -- four perturbed fixtures changed no
function the guest executes (two changed the directory listing), ten
hand-built geometry candidates added zero functions, and coverage steps
only where the inode cache's B-tree grows. The only image property worth
spending boots on is one random flips already reach: a byte somewhere in
the metadata region that the kernel parses differently. Hydra's result is
the same finding from the other direction: stack enough length-preserving
havoc on the compressed metadata and the aiming takes care of itself.

What Hydra reaches that `metadata_ranges()` did not: the superblock (old
guard excluded it), every inode-table slot including free ones (the old
walk only followed linked inodes), reserved GDT blocks, and indirect
blocks of non-directory files. On the 16 MiB seed that is 140 blocks
against 137; on a multi-group or extent-bearing image the gap is larger.

`base.havoc` -- the old in-place flips aimed by `metadata_ranges()` -- is
kept for a parent the codec cannot read.

`mountable()` is the gate that keeps a wrecked image from becoming a
parent: a superblock that no longer parses must not propagate, so main.py
consults `usable()` before inheriting an entry's image. Without that gate a
single wrecked round seeds the next generation. This gate is the fsck step
syzkaller runs before spending a boot; the harness has no separate fsck
pass, so parse() is what stands in for it.
"""
from ... import ext2fmt
from ..base import afl_havoc, havoc
from . import hydra


class _ExtentCache:
    """Extent tables by image identity, as upstream's fsfuzzer object holds
    one `metadata_` for the image it was built on.

    Keyed on the object, not the content: the engine hands the same
    `bytes` fixture back for every round of a run, so `id()` is both
    cheaper than hashing 16 MiB and exact for the lifetime of that object.
    A cache that outlives the image is prevented by keeping the image alive
    as the value's second half -- the id cannot be reused while we hold it.
    """

    __slots__ = ("_tables",)

    def __init__(self):
        self._tables = {}

    def get(self, img):
        entry = self._tables.get(id(img))
        if entry is not None and entry[0] is img:
            return entry[1]
        table = hydra.metadata_extents(img) if ext2fmt.parse(img) else []
        self._tables[id(img)] = (img, table)
        return table


def make_image_mutator(seed_image):
    cache = _ExtentCache()

    def parse(data):
        """Geometry for the guard and the gate. The model reads the same
        fields to learn what the filesystem holds; separate parsers would
        mean a silent disagreement, and every divergence after it is noise.
        """
        return ext2fmt.parse(data)

    def mutate(base, donor, rng):
        """Return mutated bytes. Always differs from `base`.

        Hydra's path: compress the metadata blocks, stack AFL havoc on the
        buffer, decompress through the extent table, fix checksums.
        """
        extents = cache.get(base)
        if not extents:
            # Unparseable parent. Fall back to a single region of havoc so
            # the round still does *something*; main.py's usable() gate is
            # what stops this from becoming the next generation's base.
            data = bytearray(base)
            lo = 0x2000 if len(data) > 0x4000 else 0
            havoc(data, rng, lo)
            if bytes(data) == base:
                data[min(len(data) - 1, lo)] ^= 0xFF
            return bytes(data)

        meta = bytearray(hydra.compress(base, extents))
        if donor is not None and donor is not base and rng.random() < 0.25:
            # AFL splice on the compressed representation. Only when the
            # donor's extent table is the same shape: otherwise "the tail
            # from the cut" is a different set of blocks on each side.
            dext = cache.get(donor)
            if dext == extents:
                cut = rng.randrange(1, len(meta)) if len(meta) > 1 else 0
                meta[cut:] = hydra.compress(donor, dext)[cut:]
        afl_havoc(meta, rng)
        out = bytearray(hydra.decompress(base, bytes(meta), extents))
        hydra.fix_checksum(out)
        if bytes(out) == base:
            afl_havoc(meta, rng)
            out = bytearray(hydra.decompress(base, bytes(meta), extents))
            hydra.fix_checksum(out)
        if bytes(out) == base:
            out[extents[0][0]] ^= 0xFF
        return bytes(out)

    def mountable(img):
        """True if the guest could mount this image and reach its root.

        Three gates, each one a fact the guest establishes for itself:

        * the Asterinas superblock gate (`ext2/super_block.rs`): 4 KiB
          blocks, `errors=continue`, `creator_os=linux`, incompat only
          `FILETYPE`, ro_compat only `SPARSE_SUPER|LARGE_FILE|BTREE_DIR`.
          A havoc hit on a feature word fails the mount before the guest
          reads a single inode, so such an image can never be a parent.
        * the root inode is a directory. Every value p_mode writes --
          0o000, 0o644, 0o777, 0o1777, 0o2755, 0o4755, 0o7777 -- carries
          no S_IFMT bits, so a single hit strips the file type off an
          inode; a gated-on-parse-only chain lost the type of every
          allocated inode and spent its tail mutating an unmountable image.
        * the root's first block pointer is real and in range. `block_ptrs`
          always returns 15 slots, so the test is on slot 0, not emptiness.

        The feature words are read from the mutated image, not from the
        seed: Hydra's extent table includes the superblock, so a large
        havoc copy can land on them.
        """
        L = parse(img)
        if L is None:
            return False
        if not _asterinas_superblock_ok(img, L):
            return False
        rec = L.inode(2)
        if rec is None or rec[1] & 0xF000 != 0x4000:
            return False
        blk = L.block_ptrs(2)
        return bool(blk) and blk[0] > 0 and blk[0] * L.bs + L.bs <= len(img)

    mutate.usable = mountable
    return mutate


# The feature words Asterinas accepts, from `ext2/super_block.rs`:
# incompat only FILETYPE (0x2); ro_compat only SPARSE_SUPER (0x1),
# LARGE_FILE (0x2) and BTREE_DIR (0x4).
_ASTERINAS_INCOMPAT = 0x2
_ASTERINAS_RO_COMPAT = 0x1 | 0x2 | 0x4      # SPARSE_SUPER|LARGE_FILE|BTREE_DIR


def _asterinas_superblock_ok(img: bytes, L) -> bool:
    """Whether Asterinas' `TryFrom<RawSuperBlock>` would accept this superblock."""
    if len(img) < L.sb + 0x68:
        return False
    return (ext2fmt.u32(img, L.sb + ext2fmt.SB_LOG_BLOCK_SIZE) == 2
            and ext2fmt.u16(img, L.sb + 0x3C) == 1        # s_errors: continue
            and ext2fmt.u32(img, L.sb + 0x48) == 0        # s_creator_os: linux
            and ext2fmt.u32(img, L.sb + ext2fmt.SB_FEATURE_INCOMPAT)
            & ~_ASTERINAS_INCOMPAT == 0
            and ext2fmt.u32(img, L.sb + ext2fmt.SB_FEATURE_RO_COMPAT)
            & ~_ASTERINAS_RO_COMPAT == 0)

