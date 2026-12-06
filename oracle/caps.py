"""What a filesystem can represent, for the syscall handlers.

The model's handlers encode POSIX-on-ext2 semantics: symlinks exist, modes
and owners exist, xattrs exist. exFAT has none of the three, and a handler
that assumes them predicts success where the guest answers EINVAL -- every
such program becomes a phantom finding, which is exactly the failure mode
`strict_image` was invented to avoid for damaged images.

A capability set is what a driver declares; a handler asks before it
assumes. The default is the full ext2 set, so nothing changes for ext2.
"""

# Bit flags rather than strings: the handler asks `self.caps & SYMLINK`, and
# a set literal in a hot handler would allocate.
SYMLINK = 1 << 0
PERMS = 1 << 1          # mode bits, and a permission check that can deny
OWNERS = 1 << 2         # uid/gid, chown, and the owner half of the check
XATTR = 1 << 3
HARDLINK = 1 << 4
SPECIAL = 1 << 5        # FIFO, socket, character device

EXT2 = SYMLINK | PERMS | OWNERS | XATTR | HARDLINK | SPECIAL
"""What an ext2 volume can hold. The default, so the model is unchanged."""

EXFAT = OWNERS
"""What an exFAT volume can hold.

Measured against the guest (`f8b83bd`), not assumed:

    symlinkat -> EINVAL (22)        mknodat FIFO -> EINVAL (22)
    linkat    -> EINVAL (22)        setxattr     -> EOPNOTSUPP (95)
    chmod     -> 0, no effect       chown        -> 0, no effect
    unlinkat as uid 1000 of a file owned by root -> EPERM (1)
    unlinkat as uid 1000 of a file owned by 1000 -> EPERM (1) [sic]

Hard links are *not* storable: a second directory entry for the same file
is refused, so HARDLINK is off. `setxattr` answers EOPNOTSUPP rather than
EINVAL -- the attribute is a known thing the volume declines to store, not
an operation it cannot represent -- which is why `_no_cap` takes the
errno to answer instead of hardcoding EINVAL.

OWNERS is on, and that is the interesting one. exFAT has no mode bits and
no POSIX owner field, yet the guest refuses a delete by a non-root uid --
both of the files above answered EPERM, including the one whose recorded
uid matched the caller's. So the *rule* is not ext2's permission check; it
is "only root may unlink", which is what a filesystem with no owner model
can enforce. PERMS is off (there are no mode bits to consult) and OWNERS is
on (the owner of everything is the mounter), so `can()` stays permissive
and the unlink path takes the root-only branch.

`chmod` and `chown` succeeding with no effect is not a capability gap the
handler skips: the call really does return 0, so the model returns 0 too.
"""

ALL = EXT2
