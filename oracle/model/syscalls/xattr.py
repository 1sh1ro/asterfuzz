"""Extended attributes, including the wire format."""

from ..errors import (
    E_ACCES, E_BADF, E_EXIST, E_INVAL, E_NODATA, E_OK,
    E_XATTR_E2BIG, E_XATTR_NODATA,
)
from ..paths import canon
from ..perms import can
from ..xattr_rules import POSIX_ACL_NAMES, xattr_max_value, xattr_name_errno


class _XattrOps:
    """SysReplay methods: extended attributes."""

    def sc_setxattr(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, p = self._lookup(path)
        if e:
            return e
        # Read-only first: writing an attribute on a read-only mount is
        # EROFS, not "the volume does not store attributes" -- measured.
        e = self._write_errno()
        if e:
            return e
        from oracle import caps as C
        from oracle.model.errors import E_OPNOTSUPP
        e = self._no_cap(C.XATTR, E_OPNOTSUPP)
        if e:
            return e
        return self._set_xattr(node, sc, 1, 2, flag_i=4, size_i=3, path=p)
    def sc_fsetxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._set_xattr(node, sc, 1, 2, flag_i=4, size_i=3,
                               path=canon(fd.path))
    def _set_xattr(self, node, sc, name_i, val_i, flag_i=None, size_i=None,
                   path=None):
        """setxattr's checks, in the order Linux does them.

        Measured on Linux 5.15, one variable changed at a time:

            missing path, bad flags, bad size, bad name -> ENOENT
            good path,   bad flags, bad size, bad name -> EINVAL
            good path,   good flags, bad size, bad name -> E2BIG
            good path,   good flags, good size, bad name -> EOPNOTSUPP

        So the order is path, then flags, then size, then the name. The
        old code checked size first, then flags, then the name, and it
        answered ERANGE for a negative size.

        The negative size is the interesting one. Linux takes the size as
        an unsigned length at the syscall's entry, so -2 becomes a huge
        positive number and the answer is E2BIG -- the same answer as any
        other size past the limit. The old code answered ERANGE, which no
        Linux version produces here.

        The flags word was checked *after* the size, so a program with a
        mutated flags word and a large size got E2BIG where Linux gives
        EINVAL.
        """
        name = self._str(self._a(sc, name_i))
        val = self._bytes_of(self._a(sc, val_i))
        if size_i is not None:
            size = self._int(self._a(sc, size_i))
        else:
            size = None
        flags = self._int(self._a(sc, flag_i)) if flag_i is not None else 0
        if flags & ~0x3:
            # XATTR_CREATE (1) and XATTR_REPLACE (2) are the whole
            # vocabulary; a word carrying any other bit -- the run draws
            # 8192 and 11 -- is EINVAL before either semantic below applies
            # (the live run's fsetxattr(trusted.*, 4064, flags=11) answered
            # 22 where the model reached the not-in-xattrs branch).
            return E_INVAL
        if size is not None:
            # The size is an unsigned length. A negative one is not
            # ERANGE: it is a huge length, and the answer is E2BIG.
            if size < 0 or size > xattr_max_value(name.split(".", 1)[0]):
                return E_XATTR_E2BIG
            # Linux stores exactly `size` bytes.  Bytes past that were never
            # handed to the kernel and must not reappear in a later read.
            val = val[:size]
        e = xattr_name_errno(name)
        if e:
            return e
        # Writing system.* (the POSIX ACL names) or trusted.* needs
        # CAP_SYS_ADMIN: as a non-root uid the kernel answers EACCES before
        # the attribute is looked up -- the live run's fremovexattr of
        # system.posix_acl_access answered 13 where the model reached the
        # not-in-xattrs branch and answered ENODATA.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if not self.can(node, "w"):
            return E_ACCES
        xa = node.setdefault("xattrs", {})
        # XATTR_CREATE fails if present, XATTR_REPLACE fails if absent.
        if flags & 1 and name in xa:
            return E_EXIST
        if flags & 2 and name not in xa:
            return E_NODATA
        xa[name] = val
        if path is not None:
            self.crash.touch(path)
        return E_OK
    def _bytes_of(self, a):
        """A buffer argument's contents, which for xattr is the value bytes."""
        k, v = self._arg(a)
        if k == "lit":
            return bytes([v & 0xFF])
        if k == "buf":
            return b""
        if k == "path":
            return (v or "").encode()
        # A LONG variable holding a pointer is not something the model can
        # dereference; treating it as empty is the only honest answer.
        return b""
    def sc_getxattr(self, sc):
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        # The path resolves first: the guest answers ENOENT for a missing
        # file and EOPNOTSUPP only once there is a file to ask about
        # (measured on exFAT). A gate before the lookup had the model
        # answer EOPNOTSUPP where the guest answered ENOENT.
        from oracle.caps import XATTR as _XATTR
        from oracle.model.errors import E_OPNOTSUPP
        e = self._no_cap(_XATTR, E_OPNOTSUPP)
        if e:
            return e
        return self._get_xattr(node, sc, 1)
    def sc_fgetxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._get_xattr(node, sc, 1)
    def _get_xattr(self, node, sc, name_i):
        name = self._str(self._a(sc, name_i))
        # Reading user.* requires read permission on the inode, and the
        # kernel answers EACCES before it answers ENODATA: the depth
        # campaign's fgetxattr(user.comment) on an unreadable file answered
        # 13 where the model reached the not-in-xattrs branch.
        if name.startswith("user.") and not can(self.euid, node, "r"):
            return E_ACCES
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            # No such attribute: the kernel answers ENODATA before it copies
            # anything, so an unmapped buffer is never reached.
            return E_XATTR_NODATA
        # The attribute is there, so the kernel copies it out and an
        # unmapped buffer faults.
        e = self._check_buf(sc, name_i + 1)
        if e:
            return e
        return self._ret_bytes(sc, len(xa[name]))
    def _ret_bytes(self, sc, n):
        """A get-style call reports a count on success, not 0.

        The program stores it in a variable and later calls may use it. The
        model only needs to return the count as a non-error, which is what
        distinguishes success from ENODATA in the trace.
        """
        return E_OK
    def sc_listxattr(self, sc):
        # The size is validated before the path is read: measured on exFAT,
        # `listxattr(path, buf, -2)` answers E2BIG (7) for a file that
        # exists, where the capability gate alone answered EOPNOTSUPP. A
        # negative size is not a buffer the kernel can write into.
        size = self._int(self._a(sc, 2))
        if size < 0:
            return 7  # E2BIG
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        # The path resolves first: the guest answers ENOENT for a missing
        # file and EOPNOTSUPP only once there is a file to ask about
        # (measured on exFAT). A gate before the lookup had the model
        # answer EOPNOTSUPP where the guest answered ENOENT.
        from oracle.caps import XATTR as _XATTR
        from oracle.model.errors import E_OPNOTSUPP
        e = self._no_cap(_XATTR, E_OPNOTSUPP)
        if e:
            return e
        return self._list_xattr(node, sc, 1)
    def sc_flistxattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return self._list_xattr(node, sc, 1)
    def _list_xattr(self, node, sc, buf_i):
        n = sum(len(n.encode()) + 1 + len(v)
                for n, v in (node.get("xattrs") or {}).items())
        # The buffer is only written when there is something to write. With
        # no attributes the kernel answers 0 without touching the buffer, so
        # an unmapped pointer is never faulted; with attributes it copies
        # them out and the copy faults.
        if n:
            e = self._check_buf(sc, buf_i)
            if e:
                return e
        return self._ret_bytes(sc, n)
    def sc_removexattr(self, sc):
        e, node, _ = self._lookup(self._path_of(self._a(sc, 0)))
        if e:
            return e
        # A read-only mount answers EROFS, after the name resolved.
        e = self._write_errno()
        if e:
            return e
        # The path resolves first: the guest answers ENOENT for a missing
        # file and EOPNOTSUPP only once there is a file to ask about
        # (measured on exFAT). A gate before the lookup had the model
        # answer EOPNOTSUPP where the guest answered ENOENT.
        from oracle.caps import XATTR as _XATTR
        from oracle.model.errors import E_OPNOTSUPP
        e = self._no_cap(_XATTR, E_OPNOTSUPP)
        if e:
            return e
        name = self._str(self._a(sc, 1))
        # system.* (the POSIX ACL names) and trusted.* need CAP_SYS_ADMIN to
        # modify: as a non-root uid the kernel answers EACCES before the name
        # is parsed. The check has to precede the ACL interception below --
        # removing an ACL that was never set is root's E_OK, not everyone's.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if name in POSIX_ACL_NAMES:
            # Linux intercepts the two ACL names before namespace dispatch.
            # "Make sure no ACL is set here" is already true, so removing one
            # that was never set succeeds.  Without this the model agreed with
            # the guest's EINVAL and the divergence stayed invisible: both
            # sides were wrong in the same direction.
            node.get("xattrs", {}).pop(name, None)
            return E_OK
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            return E_XATTR_NODATA
        del xa[name]
        return E_OK
    def sc_fremovexattr(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        name = self._str(self._a(sc, 1))
        # Same CAP_SYS_ADMIN rule as the path variant, and the same order:
        # the live run's fremovexattr(system.posix_acl_access) as a non-root
        # uid answered EACCES where the model reached the not-in-xattrs
        # branch.
        if name.startswith(("system.", "trusted.")) and self.euid != 0:
            return E_ACCES
        if name in POSIX_ACL_NAMES:
            node.get("xattrs", {}).pop(name, None)
            return E_OK
        e = xattr_name_errno(name)
        if e:
            return e
        xa = node.get("xattrs") or {}
        if name not in xa:
            return E_XATTR_NODATA
        del xa[name]
        return E_OK
    sc_lsetxattr = sc_setxattr
    sc_lgetxattr = sc_getxattr
    sc_llistxattr = sc_listxattr
    sc_lremovexattr = sc_removexattr

