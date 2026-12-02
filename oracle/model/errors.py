"""Linux errno numbers, argument flags, and the limits the model enforces."""


# --- errno numbers, Linux's --------------------------------------------------
E_OK = 0
E_PERM, E_NOENT, E_SRCH, E_INTR = 1, 2, 3, 4
E_NXIO, E_BADF, E_CHILD, E_AGAIN = 6, 9, 10, 11
E_ACCES, E_FAULT, E_BUSY = 13, 14, 16
E_EXIST, E_XDEV, E_NODEV, E_NOTDIR = 17, 18, 19, 20
E_ISDIR, E_INVAL, E_NFILE, E_MFILE = 21, 22, 23, 24
E_ESPIPE = 29
E_ROFS, E_TXTBSY, E_FBIG = 30, 26, 27
E_NAMETOOLONG, E_LOOP, E_NODATA = 36, 40, 61
# ERANGE is 34, not ENAMETOOLONG: the xattr name-length rule reports it, and
# confusing the two had the model answer a 300-byte name with the wrong errno.
E_RANGE = 34
E_ERANGE = E_RANGE
E_NOTEMPTY, E_DQUOT, E_NOSYS = 39, 122, 38
E_OPNOTSUPP, E_SPARSE = 95, 93

AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW, AT_REMOVEDIR = 0x100, 0x200
AT_EACCESS = 0x200                        # same value as AT_REMOVEDIR, other meaning
AT_EMPTY_PATH = 0x1000
AT_SYMLINK_FOLLOW = 0x400
# linkat's flag word is a from_bits over two bits; anything else -- the run
# reaches 0x800 by mutation -- is EINVAL before either path is looked at
# (the live run's linkat:0:22 and linkat:2:22 were exactly that).
LINKAT_FLAG_VALUES = frozenset({0, AT_SYMLINK_FOLLOW, AT_EMPTY_PATH})
# The nsec sentinels utimensat recognises in place of a real nanosecond count.
UTIME_NOW, UTIME_OMIT = (1 << 30) - 1, (1 << 30) - 2
AT_NO_AUTOMOUNT = 0x800
# unlinkat accepts a much smaller set of flag words than the bit vocabulary
# suggests. Measured against Linux: 0 and AT_REMOVEDIR are honoured, while
# AT_SYMLINK_NOFOLLOW alone, AT_NO_AUTOMOUNT alone and AT_EMPTY_PATH alone are
# all EINVAL.
UNLINKAT_FLAG_VALUES = frozenset({0, AT_REMOVEDIR})
# fchownat's flag word is a from_bits over exactly two bits. Measured against
# Linux 5.15 on an ext2 tree, as root:
#   0x0000 OK   0x0100 OK   0x0400 EINVAL
#   0x1000 OK   0x1100 OK   0x1400 EINVAL   0x1500 EINVAL
# AT_SYMLINK_FOLLOW (0x400) is a linkat word and fchownat rejects it; so does
# AT_NO_AUTOMOUNT (0x800). AT_EMPTY_PATH (0x1000) is accepted even with a real
# pathname, unlike the fchownat(2) text, which suggests an fd is required.
# The handler ignored the flag word entirely, so the 0x1400 shape that havoc
# produces (NOFOLLOW|EMPTY_PATH) was predicted successful and accounted for
# 121 of 137 divergences in one collected run.
FCHOWNAT_FLAG_VALUES = frozenset({0, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH,
                                  AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH})

# fchmodat2's flag word is a from_bits over exactly two bits:
#     const AT_EMPTY_PATH       = 1 << 12;
#     const AT_SYMLINK_NOFOLLOW = 1 << 8;
# (kernel/core/src/syscall/chmod.rs). AT_REMOVEDIR (1 << 9) is not one of
# them, so a word carrying it is EINVAL -- bitflags::from_bits rejects the
# whole word, it does not mask off the bits it does not know.
#
# fchmodat (268) has no flag word at all: the kernel registers it as
# `sys_fchmodat(args[..3])` and passes ChmodFlags::empty(), so its fourth
# register is whatever the caller left there and is never read.
FCHMODAT2_FLAG_VALUES = frozenset({0, AT_SYMLINK_NOFOLLOW, AT_EMPTY_PATH,
                                   AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH})


def _s64(v):
    """A wire word read as the signed integer the syscall would have seen."""
    return v - (1 << 64) if v >= (1 << 63) else v

def _fd_num(v):
    """A descriptor argument read the way the kernel reads it.

    A descriptor is an `int`, and the kernel truncates it to 32 bits before
    it looks it up. `close(0x100000000)` therefore closes descriptor 0 --
    measured on Linux 5.15:

        close(0x100000000)  ->  0   (the low 32 bits are 0: stdin)
        close(0x100000001)  ->  0   (the low 32 bits are 1: stdout)

    Reading the full 64-bit word instead makes both of those EBADF, and the
    model then reports a divergence on a call the kernel answered exactly
    as the model should have predicted. The truncation is not a corner
    case: argument mutation draws 64-bit words, so a descriptor argument
    lands above 2^32 regularly, and the sign has to go first -- an
    `int` is signed, so 0xffffffff00000000 is 0, not 2^64.
    """
    return _s64(v) & 0xFFFFFFFF

# renameat2's flags. A separate namespace from the AT_* bits above; see
# syscalls.RENAME_FLAGS for why conflating the two is a false-positive
# generator.
RENAME_NOREPLACE, RENAME_EXCHANGE, RENAME_WHITEOUT = 1, 2, 4
RENAME_ALL_FLAGS = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT

O_ACCMODE, O_WRONLY, O_RDWR = 3, 1, 2
O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 0o100, 0o200, 0o1000, 0o2000
O_NONBLOCK = 0o4000
O_DIRECTORY, O_NOFOLLOW = 0o200000, 0o400000

# fallocate's mode bits. Note what is missing: 0x04. In the kernel this is
# measured against (5.15) it is a reserved codepoint in uapi/linux/falloc.h,
# not FALLOC_FL_NO_MODIFY_SIZE, so it is outside FALLOC_FL_SUPPORTED_MASK and
# any mode carrying it is rejected outright. The previous version of this file
# treated 0x04 as a real flag and 0x40 as INSERT_RANGE; 0x40 is UNSHARE_RANGE.
FA_KEEP_SIZE, FA_PUNCH_HOLE = 0x01, 0x02
FA_COLLAPSE_RANGE, FA_ZERO_RANGE = 0x08, 0x10
FA_INSERT_RANGE, FA_UNSHARE_RANGE = 0x20, 0x40
FA_SUPPORTED_MASK = 0x7b          # 1|2|8|16|32|64 -- 0x04 deliberately absent

# What ext2 can actually do: punch hole, and nothing else. Of modes 0..63 on
# an O_RDWR descriptor, exactly mode 3 -- PUNCH_HOLE|KEEP_SIZE -- succeeded;
# every other mode came back EOPNOTSUPP. Punch hole keeps the size, so no
# fallocate on ext2 ever moves it, which is why nothing below touches it.
FA_EXT2_MODES = FA_PUNCH_HOLE | FA_KEEP_SIZE

SEEK_DATA, SEEK_HOLE = 3, 4

# The executor's scratch buffers are PAGE*2 bytes and are mapped with mmap when
# the program carries no inline bytes for them, so a `write` asking for more
# than this transfers exactly this much and returns it. The model has to know
# or it predicts a file size the kernel cannot produce.
BUF_MAX = 8192

NAME_MAX = 255
MAX_SYMLINK_HOPS = 40

# The xattr model. This used to be a single constant saying ext2 has no
# extended attributes, and it was wrong: Asterinas's ext2 keeps them in a block
# pointed at by the on-disk inode's i_file_acl, which is a real
# implementation, not a stub. So every setxattr succeeded where the model
# promised EOPNOTSUPP, and each one was reported as a kernel divergence --
# a manufactured finding on every round that touched an attribute.
#
# The node carries the attributes now, and the handlers do what ext2 actually
# does with them. Getting a corner of xattr semantics wrong is still a false
# positive, so anything not modelled here returns the filesystem's own answer
# rather than a guess.
E_XATTR_NODATA, E_XATTR_E2BIG = 61, 7

