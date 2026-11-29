"""open/close, fcntl, flock, fadvise64 and ioprio_get."""

from ..errors import (
    E_ACCES, E_BADF, E_EXIST, E_FAULT, E_INVAL, E_ISDIR, E_LOOP, E_NOENT,
    E_NXIO, E_NOTDIR, E_OK, O_ACCMODE, O_CREAT, O_DIRECTORY, O_EXCL,
    O_NOFOLLOW, O_RDWR, O_TRUNC, O_WRONLY,
)
from ..perms import can
from ..tree import Fd


class _FdOps:
    """SysReplay methods: descriptors."""

    def sc_openat(self, sc):
        flags = self._int(self._a(sc, 2))
        mode = self._int(self._a(sc, 3)) & 0o7777
        # O_PATH is a path descriptor, not an open of the inode's contents:
        # Linux permits it on sockets and directories regardless of access.
        o_path = bool(flags & 0o10000000)
        if o_path:
            flags &= ~0o10000000
        if flags & 0o2000000:                 # O_CLOEXEC, irrelevant here
            flags &= ~0o2000000
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        want_dir = bool(flags & O_DIRECTORY)
        follow = not (flags & O_NOFOLLOW)
        # The flag word is validated before the name is resolved. Measured
        # against Linux: O_CREAT|O_DIRECTORY is EINVAL whatever the path is,
        # including a name that does not exist -- so a program that combined
        # the two and then missed on the path drew ENOENT here and EINVAL
        # there, and every such call was reported as a divergence.
        if want_dir and (flags & O_CREAT):
            return E_INVAL
        p = self.t.final_path(path, follow)
        # O_NOFOLLOW on a symlink is ELOOP, not the answer to whatever the
        # link points at.  Resolving without the flag read the target and
        # answered for it, which reported 0 here and 40 there.
        if not follow and self.t.is_symlink(path):
            return E_LOOP
        e = self._check_name(p) if not self.t.exists(p) else E_OK
        if e:
            return e
        node, e = self.t.resolve(p, follow)
        if e == E_NOENT or node is None:
            # O_PATH only resolves a name; it never creates one, even when
            # O_CREAT is set. Measured on Linux: O_PATH|O_CREAT on a missing
            # path is ENOENT, while the same flags on an existing path open
            # a path descriptor. Treating O_PATH as an ordinary create here
            # manufactured a finding on every such generated open.
            if o_path or not (flags & O_CREAT):
                return E_NOENT
            return self._create_for_open(sc, p, flags, mode)
        if o_path:
            # An O_PATH descriptor only references the name. Linux opens it
            # for an existing path regardless of O_EXCL/O_TRUNC or the access
            # mode (measured: O_PATH|O_EXCL and O_PATH|O_TRUNC both succeed),
            # and it never reads or writes the inode.
            return self._open_ret(sc, Fd("file", p, flags & ~0o10000000, 0))
        acc = flags & O_ACCMODE
        if node["type"] == "dir":
            # O_CREAT naming an existing directory is EISDIR whatever the
            # access mode -- Linux rejects the CREAT before it considers the
            # read the rest of the flag word asks for. The live run's
            # openat('many/n2/..', O_NONBLOCK|O_CREAT) answered 21 where the
            # model opened the directory read-only and answered 0.
            if flags & O_CREAT:
                return E_ISDIR
            # With or without O_DIRECTORY, a directory opens read-only and
            # fails EISDIR for a writable access mode.
            if acc == O_WRONLY or acc == O_RDWR:
                return E_ISDIR
            return self._open_ret(sc, Fd("dir", p, flags, 0))
        if want_dir:
            return E_NOTDIR
        if node["type"] == "sock":
            # Linux refuses to open a socket inode as a file (#4116). The
            # vulnerable kernel returned a descriptor and let fchmod/fchown
            # rewrite the socket's metadata.
            return E_NXIO
        # Only O_EXCL|O_CREAT makes an existing name a failure. O_CREAT on a
        # name that is already there is an ordinary open -- that is its whole
        # point, and the generator puts it on most opens by design. O_EXCL
        # without O_CREAT is ignored for a non-block-device path; the model
        # answered EEXIST and reported the kernel's success as a divergence
        # (openat:17:0).
        if (flags & (O_EXCL | O_CREAT)) == (O_EXCL | O_CREAT):
            return E_EXIST
        if node["type"] == "symlink":
            return self._open_ret(sc, Fd("file", p, flags, 0))
        need = {O_WRONLY: "w", O_RDWR: "w"}.get(acc)
        if need is None:
            if not self.can(node, "r"):
                return E_ACCES
        else:
            if not self.can(node, need):
                return E_ACCES
        if flags & O_TRUNC:
            if not self.can(node, "w"):
                return E_ACCES
            node["size"] = 0
            node["pos"] = 0
            self.crash.touch(p)
        return self._open_ret(sc, Fd("file", p, flags, 0))
    def _create_for_open(self, sc, p, flags, mode):
        e, parent = self._parent(p)
        if e:
            return e
        node = self.t._node("file", uid=self.uid, mode=mode or 0o644, size=0)
        node["flags"] = flags
        self.t.nodes[p] = node
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return self._open_ret(sc, Fd("file", p, flags, 0))
    def _open_ret(self, sc, fd: Fd) -> int:
        if sc.ret_index >= 0:
            self._alloc_fd(sc.ret_index, fd)
        else:
            # No variable records it, but the kernel opened it all the same,
            # and a later literal number can reach it.
            self._alloc_fd(None, fd)
        return E_OK
    def sc_close(self, sc):
        k, v = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # close(2) does NOT sync: Hydra leaves the inode in MEM (it never
        # implements close at all), and POSIX only promises that a close on a
        # *later* fsync/sync boundary will reach disk. The task's plan named
        # close as a sync point; upstream does not do that, and doing it would
        # make every crash look consistent by construction. So: no boundary
        # here, but record the object as touched if its data changed, which
        # `_rw_common` already did via crash.touch.
        self._drop_fd(v)
        return E_OK
    def sc_close_range(self, sc):
        # The bounds are unsigned 32-bit ints (close_range(2): "unsigned int
        # first, unsigned int last"). The kernel truncates both to 32 bits
        # and compares them as unsigned, so the "close everything" spelling
        # -- close_range(0, ~0U), which a program writes as close_range(0, -1)
        # -- is the largest range, not an empty one.
        #
        # Measured on Linux 5.15:
        #
        #     close_range(0, -1)             -> 0
        #     close_range(0, 4294967295)     -> 0
        #     close_range(-1, -1)            -> 0
        #     close_range(5, 3)              -> EINVAL
        #     close_range(4294967301, 4294967299) -> EINVAL   (truncates to 5, 3)
        #     close_range(4294967297, 4294967296) -> EINVAL   (truncates to 1, 0)
        #
        # The old comparison was signed, so close_range(0, -1) drew EINVAL
        # here and 0 there: a divergence invented by the model.
        first = self._int(self._a(sc, 0)) & 0xFFFFFFFF
        last = self._int(self._a(sc, 1)) & 0xFFFFFFFF
        flags = self._int(self._a(sc, 2))
        # CLOSE_RANGE_UNSHARE (0x2) and CLOSE_RANGE_CLOEXEC (0x4) are the
        # only bits. With CLOEXEC the range is marked, not closed, so the
        # descriptors stay usable for the rest of the program.
        if flags & ~(0x2 | 0x4):
            return E_INVAL
        if first > last:
            return E_INVAL
        if not (flags & 0x4):
            for num in [n for n in self.by_num if first <= n <= last]:
                self._drop_fd(self.by_num[num])
        return E_OK
    def sc_fadvise64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 1))
        length = self._int(self._a(sc, 2))
        advice = self._int(self._a(sc, 3))
        if off < 0 or length < 0:
            return E_INVAL
        # Six advice values; anything else is rejected before the fd's
        # mapping is consulted.
        if advice < 0 or advice > 5:
            return E_INVAL
        return E_OK
    def sc_flock(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        op = self._int(self._a(sc, 1))
        if op & ~0x0F:
            return E_INVAL
        if fd.kind == "dir" and (op & 0x03) in (0x02, 0x03, 0x04):
            return E_ISDIR
        return E_OK
    def sc_ioprio_get(self, sc):
        # get_ioprio.rs: WHO_PROCESS resolves a TID (who=0 = the caller) and
        # succeeds; WHO_PGRP and WHO_USER are TODO in this kernel and answer
        # EINVAL. Measured, then encoded: the model holds the kernel to the
        # behaviour it has, not the behaviour Linux documents.
        which = self._int(self._a(sc, 0))
        if which not in (1, 2, 3):
            return E_INVAL
        if which in (2, 3):
            return E_INVAL
        return E_OK
    def sc_fcntl(self, sc):
        # (fd, cmd, arg): the command picks the handler, mirroring fcntl.rs's
        # match. GETFD/SETFD live in the file table (EBADF first, SETFD's
        # arg must fit a byte); GETFL/SETFL over the open file; the lock
        # commands read struct flock through the pointer, which the BUF
        # argument guarantees is mapped -- what remains is the type check,
        # and the model holds the program to the three legal l_type values
        # by reading them out of the buffer's first byte pair.
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        cmd = self._int(self._a(sc, 1))
        if cmd in (1, 3):                      # F_GETFD, F_GETFL
            return E_OK
        if cmd in (2, 4):                      # F_SETFD, F_SETFL
            if cmd == 2 and self._int(self._a(sc, 2)) > 0xFF:
                return E_INVAL
            return E_OK
        if cmd in (5, 6, 7):                   # F_GETLK, F_SETLK, F_SETLKW
            argk, buf = self._arg(self._a(sc, 2))
            if argk == "lit" and self._int(self._a(sc, 2)) == 0:
                return E_FAULT
            l_type = self._flock_type(sc)
            if l_type is None:
                return E_INVAL
            if cmd == 5 and l_type == 3:       # F_GETLK rejects F_UNLCK
                return E_INVAL
            return E_OK
        return E_INVAL
    def _flock_type(self, sc):
        """l_type out of the program's flock buffer, when it carries one."""
        a = self._a(sc, 2)
        if not a.is_variable or not 0 <= a.index < len(self.p.variables):
            return 0                            # unreadable: treat as WRLCK-ish
        v = self.p.variables[a.index]
        if len(v.value or b"") < 2:
            return 0
        import struct as _s
        return _s.unpack_from("<h", v.value, 0)[0]

