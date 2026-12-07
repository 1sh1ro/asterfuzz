"""ext2 on-disk format: layout parsing shared by the mutator and the model.

The mutator needs offsets to aim at; the model needs the same layout to learn
what the filesystem actually contains. Those two must not parse the format
separately -- when they disagree, the mutator pokes a field the model believes
is something else, and every divergence after it is noise.
"""
import struct

S_IFREG, S_IFDIR, S_IFLNK = 0x8000, 0x4000, 0xA000
S_IFIFO, S_IFCHR, S_IFSOCK = 0x1000, 0x2000, 0xC000

# superblock field offsets
SB_INODES_COUNT = 0x00
SB_BLOCKS_COUNT = 0x04
SB_FIRST_DATA_BLOCK = 0x14
SB_LOG_BLOCK_SIZE = 0x18
SB_BLOCKS_PER_GROUP = 0x20
SB_INODES_PER_GROUP = 0x28
SB_MAGIC = 0x38
SB_REV_LEVEL = 0x4C
SB_INODE_SIZE = 0x58
SB_ERRORS = 0x3C
SB_CREATOR_OS = 0x48
SB_FEATURE_RO_COMPAT = 0x64
SB_FEATURE_INCOMPAT = 0x60
# s_desc_size lives at 0xF0, not 0xFC -- 0xFC is s_default_mount_opts' high
# half. Reading the wrong word made every image report a nonsensical size.
SB_DESC_SIZE = 0xF0
INCOMPAT_64BIT = 0x80

# inode field offsets
I_MODE = 0x00
I_UID = 0x02
I_SIZE = 0x04
I_GID = 0x18
I_DTIME = 0x14
I_LINKS = 0x1A
I_BLOCK = 0x28
I_BLOCKS = 15


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


class Layout:
    """Parsed ext2 geometry, or None when the image is not one."""

    def __init__(self, img):
        self.img = img
        self.sb = 1024
        if len(img) < 2048 or u16(img, self.sb + SB_MAGIC) != 0xEF53:
            raise ValueError("not an ext2 image")
        log_bs = u32(img, self.sb + SB_LOG_BLOCK_SIZE)
        if not 0 <= log_bs <= 6:
            raise ValueError("bad block size")
        self.bs = 1024 << log_bs
        rev = u32(img, self.sb + SB_REV_LEVEL)
        self.inode_size = u16(img, self.sb + SB_INODE_SIZE) if rev >= 1 else 128
        if not 128 <= self.inode_size <= 256 or self.inode_size & (self.inode_size - 1):
            raise ValueError("bad inode size")
        self.first_data_block = u32(img, self.sb + SB_FIRST_DATA_BLOCK)
        if self.first_data_block not in (0, 1):
            raise ValueError("bad first_data_block")
        self.blocks_per_group = u32(img, self.sb + SB_BLOCKS_PER_GROUP)
        self.inodes_per_group = u32(img, self.sb + SB_INODES_PER_GROUP)
        # inodes_per_group's real ceiling is "what one inode-bitmap block can
        # address", i.e. bs*8 -- 16384 on a stock 4K-block fs over 32MB. The
        # old arbitrary cap of 8192 rejected exactly those legitimate images
        # (every 64MB hydra corpus disk), making usable() silently discard
        # mountable fixtures.
        if not 8 <= self.blocks_per_group <= 32768 \
                or not 8 <= self.inodes_per_group <= self.bs * 8:
            raise ValueError("bad group geometry")
        # The descriptor stride is 32 unless the filesystem is 64bit, and it
        # is 32 for 64bit filesystems *too* unless s_desc_size says otherwise
        # -- which is exactly what the kernel does: it consults s_desc_size
        # only when INCOMPAT_64BIT is set, and uses EXT2_MIN_DESC_SIZE (32)
        # otherwise. The old fallback guessed "64 for any block size above
        # 1K", which is wrong for every ordinary ext2/3 image. A one-group
        # filesystem hid it, because the stride only matters from group 1 on:
        # every fixture that parsed was parsed by luck. A multi-group seed
        # reads group 0 correctly at stride 64 and every later group as noise,
        # which makes the mutator aim its pokes at the wrong bytes.
        incompat = u32(img, self.sb + SB_FEATURE_INCOMPAT)
        desc = 32
        if incompat & INCOMPAT_64BIT and rev >= 1:
            raw = u16(img, self.sb + SB_DESC_SIZE)
            if raw >= 32:
                desc = raw
        self.gd_block = self.first_data_block + 1
        self.gd_off = self.gd_block * self.bs
        self.desc_size = desc
        self.total_blocks = u32(img, self.sb + SB_BLOCKS_COUNT)
        self.inodes_count = u32(img, self.sb + SB_INODES_COUNT)
        if self.total_blocks * self.bs > len(img) or self.gd_off + desc > len(img):
            raise ValueError("truncated image")
        n = (self.total_blocks - self.first_data_block +
             self.blocks_per_group - 1) // self.blocks_per_group
        self.groups = []
        for g in range(min(n, 64)):
            o = self.gd_off + g * desc
            if o + desc > len(img):
                break
            it = u32(img, o + 8)
            if not it:
                raise ValueError("group with no inode table")
            self.groups.append({"bb": u32(img, o + 0), "ib": u32(img, o + 4),
                                "it": it,
                                "first_block": self.first_data_block +
                                g * self.blocks_per_group})
        if not self.groups:
            raise ValueError("no groups")
        self.n_inodes_usable = min(self.inodes_per_group * len(self.groups), 4096)
        # First byte a poke may touch: just past the group descriptor table.
        self.guard = (self.gd_block + 1) * self.bs

    def inode_off(self, ino):
        # Inode *numbers* are 1-based: inode 1 is the resize inode and sits at
        # byte 0 of the table, so number n is table index n-1. Dividing `ino`
        # directly addresses the inode after it, which is how the root
        # directory (number 2) came back as an all-zero entry and the whole
        # tree walk collapsed to a bare "/".
        if ino < 1:
            return None
        g, idx = divmod(ino - 1, self.inodes_per_group)
        if g >= len(self.groups):
            return None
        byte = idx * self.inode_size
        off = (self.groups[g]["it"] + byte // self.bs) * self.bs + byte % self.bs
        return off if off + self.inode_size <= len(self.img) else None

    def inode(self, ino):
        """(offset, mode, uid, size, nlink) or None."""
        off = self.inode_off(ino)
        if off is None:
            return None
        return (off, u16(self.img, off + I_MODE), u16(self.img, off + I_UID),
                u32(self.img, off + I_SIZE), u16(self.img, off + I_LINKS))

    def inode_gid(self, ino):
        """The inode's group id, or None.

        The group is a separate word from the owner in the inode, and the
        permission check needs it: a file in a directory the caller does
        not own is removed if the caller's group matches the directory's
        and the directory is group-writable. Reading the owner twice
        would make every group check compare against the wrong number.
        """
        off = self.inode_off(ino)
        if off is None:
            return None
        return u16(self.img, off + I_GID)

    def block_ptrs(self, ino):
        """Direct block numbers of an inode, as the on-disk table has them."""
        off = self.inode_off(ino)
        if off is None:
            return []
        return [u32(self.img, off + I_BLOCK + k * 4) for k in range(I_BLOCKS)]

    def inline_symlink(self, ino):
        """The target of a symlink, as ext2 actually stores it.

        A target that fits in the inode stores itself in i_block -- the bytes
        of the name *are* the block-number array -- and only a longer one is
        allocated and pointed at. Reading i_block[0] as a block number for the
        short case turns the first four characters of the target into a disk
        offset, which is how a link came to look like it pointed at nothing.
        """
        off = self.inode_off(ino)
        if off is None:
            return ""
        (size,) = (u32(self.img, off + I_SIZE),)
        if size == 0:
            return ""
        if size <= I_BLOCKS * 4:
            return bytes(self.img[off + I_BLOCK:off + I_BLOCK + size]) \
                .decode(errors="replace")
        blk = u32(self.img, off + I_BLOCK)
        base = blk * self.bs
        if not blk or base + size > len(self.img):
            return ""
        return bytes(self.img[base:base + size]).decode(errors="replace")

    def read_dir_block(self, blk):
        """Parse one directory block, or None if it is not a valid one.

        Self-validating: rec_len must be 4-aligned, stay inside the block, and
        the walk must land exactly on the end. A block that fails is not a
        directory we understand, and callers must decline rather than write an
        offset they guessed.
        """
        base = blk * self.bs
        if not blk or base + self.bs > len(self.img):
            return None
        out, cur = [], 0
        while cur + 8 <= self.bs:
            rec = u16(self.img, base + cur + 4)
            nlen = self.img[base + cur + 6]
            if rec < 12 or rec & 3 or cur + rec > self.bs or 8 + nlen > rec:
                return None
            ino = u32(self.img, base + cur)
            name = bytes(self.img[base + cur + 8:base + cur + 8 + nlen])
            if ino and nlen:
                out.append((cur, ino, name))
            cur += rec
        return out if cur == self.bs else None


def parse(img):
    """Layout for `img`, or None if it is not a usable ext2 image."""
    try:
        return Layout(img)
    except (ValueError, struct.error, IndexError):
        return None
