"""Per-filesystem capability profiles.

The errno model in `model.py` is VFS/POSIX rules -- EPERM for a chmod by a
non-owner, EISDIR for a read of a directory -- and those hold on every
filesystem. What differs per target is a short list of capabilities: which
xattr namespaces exist, which fallocate modes are implemented, whether there
is a direct-I/O path and at what alignment.

Those differences used to live as module-level constants in `model.py`
(`FA_EXT2_MODES`, `XATTR_EXT2_PREFIX`, `DIRECT_BLOCK`), which made them ext2
facts wearing generic names. This module turns each of them into a field of
a profile object: ext2 is one instance, a new filesystem supplies another,
and the model handlers read the field instead of the constant. The handler
bodies do not change -- that is the point of keeping one copy of the rules.

Selecting a profile is a start-up decision (`profile_for(fstype)`); handlers
never switch mid-run.
"""
from dataclasses import dataclass, field


@dataclass(frozen=True)
class FsProfile:
    """What one filesystem under test actually implements.

    Field-by-field, with the measured evidence for ext2 (the fields carry the
    numbers the model used to hardcode):

    fstype
        The name used by `--fstype` / `AFASTYPE`. Also what the guest's
        `mount -t` receives.
    xattr_prefixes
        Storable name prefixes, in lookup order. ext2's on-disk name_index
        maps the VFS "system" namespace onto PosixAcl{Access,Default} only
        (fs_impls/ext2/xattr.rs), so "system.foo" reaches the fs under a
        prefix that does not match and comes back EINVAL -- the prefix table,
        not a namespace check, is what decides that.
    xattr_value_max
        Per-fs value cap. ext2 stores a value in a whole number of blocks and
        refuses anything past 65536 with E2BIG; the per-namespace Linux
        limits are not enforced, so guessing them produced findings that were
        really E_OK.
    fallocate_modes
        The mode bits that reach the fs. Of modes 0..63 on an O_RDWR ext2
        descriptor exactly PUNCH_HOLE|KEEP_SIZE (3) succeeded; everything
        else answered EOPNOTSUPP. Punch-hole keeps the size, so no ext2
        fallocate ever moves it.
    direct_io_alignment
        Block alignment the direct path requires of offset and length, or
        None when the fs has no separate direct-I/O implementation. ext2's
        `read_direct_at`/`write_direct_at` reject an unaligned transfer with
        EINVAL *before* the direct path runs -- the model must predict that,
        or a correctly-rejected transfer reads as a divergence.
    has_symlinks, has_fifos
        Object kinds the fs can store at all. exFAT can store neither; a
        program that creates one still gets judged, but the seed builder and
        the generator's file-object pool must not offer them.
    """

    fstype: str
    xattr_prefixes: tuple = (
        "user.", "trusted.", "security.",
        "system.posix_acl_access.", "system.posix_acl_default.",
    )
    xattr_value_max: int = 0x10000
    fallocate_modes: int = 0x03            # PUNCH_HOLE | KEEP_SIZE
    direct_io_alignment: int | None = 4096
    has_symlinks: bool = True
    has_fifos: bool = True


EXT2 = FsProfile(fstype="ext2")

EXFAT = FsProfile(
    fstype="exfat",
    # exFAT has no extended attributes at all: every setxattr reaches the
    # fs and answers EOPNOTSUPP. An empty prefix tuple expresses "no storable
    # name", which xattr_name_errno turns into the fs's own answer.
    xattr_prefixes=(),
    xattr_value_max=0,
    fallocate_modes=0,                     # no fallocate implementation
    direct_io_alignment=None,              # one buffered path only
    has_symlinks=False,                    # the spec has no symlink entry
    has_fifos=False,
)

RAMFS = FsProfile(
    fstype="ramfs",
    xattr_prefixes=("user.", "security.", "trusted."),
    xattr_value_max=0x10000,
    fallocate_modes=0x03,
    direct_io_alignment=None,              # no direct path; page cache only
    has_symlinks=True,
    has_fifos=True,
)

PROFILES = {p.fstype: p for p in (EXT2, EXFAT, RAMFS)}


def profile_for(fstype: str) -> FsProfile:
    """The profile for a target name, defaulting to ext2's.

    Defaulting rather than raising: an unknown name reaches here through
    `--fstype whatever`, and the run still boots -- the guest's `mount -t`
    is what actually decides. What the default loses is the fs-specific errno
    corners, which is the same behaviour an unknown name had before profiles
    existed. A typo therefore degrades to "ext2 rules", visibly, instead of
    aborting a campaign that was already paying for boots.
    """
    return PROFILES.get(fstype, EXT2)
