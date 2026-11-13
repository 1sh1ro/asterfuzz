"""Which xattr names are legal, and how large their values may be."""

from .errors import E_INVAL, E_OK, E_OPNOTSUPP, E_RANGE


def xattr_ns_ok(name: str) -> bool:
    """Whether the VFS layer recognises `name`'s namespace at all.

    A name with no recognised prefix is EOPNOTSUPP. This is a VFS rule, not an
    ext2 one, and it is checked *after* the length rule -- see
    `xattr_name_errno`, which is the function that has to be right.
    """
    return name.startswith(("trusted.", "security.", "system.", "user."))


# ext2's on-disk name_index prefixes. The VFS "system" namespace maps onto
# PosixAclAccess only (fs_impls/ext2/xattr.rs, XattrNameIndex::from), so
# "system.posix_acl_default" reaches the filesystem under a prefix that does
# not match its own name and comes back EINVAL from strip_prefix.
XATTR_EXT2_PREFIX = {
    "user.": "user.",
    "trusted.": "trusted.",
    "security.": "security.",
    "system.posix_acl_access.": "system.posix_acl_access.",
    "system.posix_acl_default.": "system.posix_acl_default.",
}


POSIX_ACL_NAMES = ("system.posix_acl_access", "system.posix_acl_default")


def xattr_name_errno(name: str) -> int:
    """The errno the kernel produces for `name` before touching the inode.

    The order is load-bearing and was the source of two false findings:

      1. `parse_xattr_name` rejects an empty or over-long name with ERANGE
         *before* it looks at the namespace. Checking the namespace first
         reported EOPNOTSUPP for a 300-byte name.
      2. A name in a namespace the VFS accepts can still miss the ext2
         prefix -- "system.foo" parses as namespace System, maps to
         PosixAclAccess, and then fails strip_prefix with EINVAL. Treating
         "the namespace is known" as "the name is storable" turned that into
         a spurious ENODATA.

    Returns E_OK when the name is well formed.
    """
    if not name or len(name.encode()) > 255:
        return E_RANGE
    if not xattr_ns_ok(name):
        return E_OPNOTSUPP
    if not any(name.startswith(p) for p in XATTR_EXT2_PREFIX):
        return E_INVAL
    return E_OK


def xattr_max_value(ns: str) -> int:
    """Per-namespace value caps. ext2 stores a value in a whole number of
    blocks, and the backend refuses anything past 65536 with E2BIG; the
    per-namespace Linux limits are not enforced here, so guessing them only
    produced findings that were really E_OK."""
    return 0x10000


