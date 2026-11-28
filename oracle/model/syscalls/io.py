"""Reading, writing, seeking, truncating and listing directories."""

from ...program import PUCHAR, PVOID
from ..errors import (
    BUF_MAX, E_ACCES, E_BADF, E_ESPIPE, E_FAULT, E_INVAL, E_ISDIR, E_NODEV,
    E_NOTDIR, E_NXIO, E_OK, E_OPNOTSUPP, FA_COLLAPSE_RANGE, FA_EXT2_MODES,
    FA_INSERT_RANGE, FA_KEEP_SIZE, FA_PUNCH_HOLE, FA_SUPPORTED_MASK,
    FA_UNSHARE_RANGE, FA_ZERO_RANGE, O_ACCMODE, O_APPEND, O_WRONLY,
    SEEK_DATA, SEEK_HOLE,
)
from ..paths import canon
from ..perms import can


class _IoOps:
    """SysReplay methods: data and directory I/O."""

    def _rw_common(self, sc, wr: bool):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF, fd, 0
        count = self._int(self._a(sc, 2))
        if count < 0:
            return E_INVAL, fd, 0
        if fd.kind == "char":
            # The executor's stdio: a console. Writes go out the serial line
            # and succeed; reads answer EOF; neither touches a tree, and the
            # size arithmetic below must not see a None path.
            return E_OK, fd, 0
        # A buffer argument is mapped for exactly its declared size -- the
        # executor maps each variable separately (a LONG var is 8 bytes, and
        # utimensat reading its 32-byte pair out of one answers EFAULT), with
        # buffer-typed variables rounded up to whole pages. A count past the
        # mapping faults before any byte moves, which is the read:0:14 and
        # write:0:14 family the depth campaign produced.
        mapped = None
        if count > 0 and sc.args[1].is_variable:
            vs = self.p.variables[sc.args[1].index]
            mapped = ((vs.size + 4095) // 4096 * 4096
                      if vs.type in (PUCHAR, PVOID) else vs.size)
        # The scratch buffer is BUF_MAX bytes, so a larger request transfers
        # exactly BUF_MAX and still succeeds.
        eff = min(count, BUF_MAX)
        acc = fd.flags & O_ACCMODE
        if wr:
            if acc == 0:
                return E_BADF, fd, 0
            if fd.kind == "dir":
                return E_BADF, fd, 0
            node = self.t.nodes.get(fd.path)
            if node is None:
                return E_BADF, fd, 0
            # The fault fires only after the descriptor checks: Linux answers
            # EBADF for a bad fd or a read-only descriptor before it touches
            # the buffer at all.
            if mapped is not None and count > mapped:
                return E_FAULT, fd, 0
            # No permission re-check here, and none anywhere a descriptor is
            # used rather than opened: access rights are fixed at open(2).
            # Neither setresuid nor a later chmod revokes them on a held fd.
            # Measured on the control kernel against this image: write on an
            # O_RDWR fd of a 444 file kept succeeding through chmod 0000,
            # setresuid(1000), and both at once, while a fresh open was
            # refused. The old can() here answered EACCES for exactly those
            # runs and manufactured findings.
            if fd.flags & O_APPEND:
                fd.pos = node["size"]
            node["size"] = max(node["size"], fd.pos + eff)
            fd.pos += eff
            self.crash.touch(canon(fd.path))
            return E_OK, fd, eff
        if acc == O_WRONLY:
            return E_BADF, fd, 0
        if fd.kind == "dir":
            return E_ISDIR, fd, 0
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF, fd, 0
        if mapped is not None and count > mapped:
            return E_FAULT, fd, 0
        # Same rule as the write side above: read access was settled at open.
        eff = min(eff, max(0, node["size"] - fd.pos))
        fd.pos += eff
        return E_OK, fd, eff
    def sc_read(self, sc):
        return self._rw_common(sc, False)[0]
    def sc_write(self, sc):
        return self._rw_common(sc, True)[0]
    def sc_readv(self, sc):
        return self._rw_common(sc, False)[0]
    def sc_writev(self, sc):
        return self._rw_common(sc, True)[0]
    def sc_pwrite64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 3))
        if off is not None and off < 0:
            return E_INVAL
        count = self._int(self._a(sc, 2))
        if count is not None and count < 0:
            return E_INVAL
        if fd.kind == "char":
            return E_OK
        acc = fd.flags & O_ACCMODE
        if acc == 0 or fd.kind == "dir":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        eff = min(count if count is not None else 0, BUF_MAX)
        base = off if off is not None else fd.pos
        node["size"] = max(node["size"], base + max(0, eff))
        self.crash.touch(canon(fd.path))
        return E_OK
    def sc_pread64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        off = self._int(self._a(sc, 3))
        if off is not None and off < 0:
            return E_INVAL
        if fd.kind == "char":
            return 0
        acc = fd.flags & O_ACCMODE
        if acc == O_WRONLY or fd.kind == "dir":
            return E_BADF
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        return E_OK
    def sc_lseek(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_ESPIPE
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        # Linux tests FMODE_LSEEK before it reads whence: a fifo, a socket or
        # a directory is ESPIPE whatever the offset is. The fd-variant of this
        # used to be invisible because every fifo fd was booked as "file".
        if node["type"] != "file":
            return E_ESPIPE
        off, whence = self._int(self._a(sc, 1)), self._int(self._a(sc, 2))
        if whence not in (0, 1, 2, SEEK_DATA, SEEK_HOLE):
            # A whence the kernel does not know is EINVAL. Measured on 5.15:
            # whence 5, 6 and -1 are all EINVAL. Whence 4 *is* SEEK_HOLE,
            # so it is handled below rather than refused here.
            return E_INVAL
        if whence in (SEEK_DATA, SEEK_HOLE):
            # Neither is implemented by ext2, but Linux still answers OK for
            # an offset inside the file -- it finds the whole file to be one
            # hole -- and ENXIO only when the offset is past the end of it.
            # Measured on 5.15: lseek(fd, 10, SEEK_DATA) is OK and
            # lseek(fd, 200, SEEK_DATA) on a 100-byte file is ENXIO.
            if off >= node["size"]:
                return E_NXIO
            fd.pos = off
            return E_OK
        size = node["size"]
        if whence == 0:
            pos = off
        elif whence == 1:
            pos = fd.pos + off
        else:
            pos = size + off
        if pos < 0:
            return E_INVAL
        fd.pos = pos
        return E_OK
    def sc_ftruncate(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_INVAL
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        if fd.kind == "dir":
            return E_INVAL
        if not (fd.flags & O_ACCMODE):
            return E_BADF
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
        # No can() here: write access on a descriptor is fixed at open, so
        # ftruncate succeeds where a path-based truncate would say EACCES.
        # Measured on the control kernel; this was the ftruncate:13:0 finding.
        node["size"] = length
        self.crash.touch(canon(fd.path))
        return E_OK
    def sc_truncate(self, sc):
        path = self._path_of(self._a(sc, 0))
        e, node, _ = self._lookup(path)
        if e:
            return e
        if node["type"] == "dir":
            return E_ISDIR
        if not self.can(node, "w"):
            return E_ACCES
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
        node["size"] = length
        self.crash.touch(canon(path))
        return E_OK
    def sc_fallocate(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        # The order of the checks is the substance of the function, and it
        # is the kernel's order, not the model's. Measured on 5.15:
        #
        #   1. the descriptor has to be live         -> EBADF
        #   2. the offset and the length have to be sane -> EINVAL
        #   3. the mode word has to be one the kernel supports -> EOPNOTSUPP
        #   4. the descriptor has to be open for writing -> EBADF
        #   5. the object type                        -> ENODEV / ESPIPE / EBADF
        #
        # Swapping any two of these changes the answer for a large slice of
        # the corpus. The old order put the object type first and the
        # descriptor check in the middle, so a fallocate on a character
        # device answered ENODEV where Linux answers EBADF for a descriptor
        # that was never opened, and EOPNOTSUPP where Linux answers ENODEV.
        #
        # fallocate(fd, mode, offset, len).  The argument order is not a
        # detail: it was wrong here for the whole run, with `mode` read
        # out of the fourth slot, and the guest probe that found it
        # (`fallocate(fd, 0, -4096, 4096)` -> EINVAL) shows the kernel
        # reading slot 1 as the mode and slot 2 as the offset.  Every "mode N
        # returns X" claim that came out of the old order was really "some
        # other slot held N", which is how a report came to say mode 5
        # succeeds when no program ever put 5 in the mode slot.
        if k != "fd":
            return E_BADF
        mode = self._int(self._a(sc, 1))
        off, length = self._int(self._a(sc, 2)), self._int(self._a(sc, 3))

        # The mode word is validated before the descriptor's write access is
        # looked at, and before the object type.  Measured on 5.15 against
        # the seed image loop-mounted as ext2, for every one of the 64
        # modes: a read-only descriptor with mode 0 is EBADF, but with
        # mode 4 it is EOPNOTSUPP, because mode 4 is outside the mask the
        # kernel supports and the kernel refuses the word before it looks
        # at the descriptor at all.
        #
        # The order of these checks is the substance of the function, and it
        # is vfs_fallocate's order (fs/open.c). Flag validation comes first,
        # so a bad mode reports EOPNOTSUPP or EINVAL even on a descriptor that
        # is not open for writing; the FMODE_WRITE test comes next; the object
        # type and the permission bits come after that. Measured on 5.15, 30 of
        # the 64 modes answer EOPNOTSUPP purely because of which check fires
        # first, so swapping any two of these changes the answer for a large
        # slice of the corpus.
        if off < 0 or length <= 0:
            return E_INVAL
        if mode & ~FA_SUPPORTED_MASK:
            return E_OPNOTSUPP
        if (mode & (FA_PUNCH_HOLE | FA_ZERO_RANGE)) == \
                (FA_PUNCH_HOLE | FA_ZERO_RANGE):
            return E_OPNOTSUPP
        if (mode & FA_PUNCH_HOLE) and not (mode & FA_KEEP_SIZE):
            return E_OPNOTSUPP
        if (mode & FA_COLLAPSE_RANGE) and (mode & ~FA_COLLAPSE_RANGE):
            return E_INVAL
        if (mode & FA_INSERT_RANGE) and (mode & ~FA_INSERT_RANGE):
            return E_INVAL
        if (mode & FA_UNSHARE_RANGE) and \
                (mode & ~(FA_UNSHARE_RANGE | FA_KEEP_SIZE)):
            return E_INVAL

        node = self.t.nodes.get(fd.path)
        if node is None:
            # A descriptor that is not open onto anything in the tree: the
            # console, or one the program closed.
            return E_BADF
        # A descriptor that was not opened for writing is EBADF, not EACCES.
        # Linux rejects it before it ever looks at the inode's mode bits, so
        # EACCES is unreachable here; the old code returned it and turned
        # every read-only fallocate in the corpus into a finding.
        #
        # The mode word is checked before this, so a mode the kernel does
        # not support answers EOPNOTSUPP even on a read-only descriptor.
        # Measured on 5.15: fallocate(fd, O_RDONLY, mode 4) is EOPNOTSUPP
        # and fallocate(fd, O_RDONLY, mode 0) is EBADF.
        if not (fd.flags & O_ACCMODE):
            return E_BADF
        # The object type comes last. Measured on 5.15: a directory is
        # EBADF (it is not open for writing), a pipe is ESPIPE, and a
        # character device is ENODEV.
        if node["type"] == "fifo":
            return E_ESPIPE
        if node["type"] == "dir":
            return E_BADF
        if node["type"] != "file":
            return E_NODEV
        # ext2 punches holes and does nothing else.  Every mode that is not
        # exactly PUNCH_HOLE|KEEP_SIZE is unsupported, including the plain
        # allocate that a mode of 0 asks for.
        #
        # The whole 64-mode table is pinned by tests/test_model_fallocate.py
        # against the kernel's own measurements, so the rules above are the
        # specification rather than a summary of it.
        if mode != FA_EXT2_MODES:
            return E_OPNOTSUPP
        return E_OK                           # punch hole; size is unchanged
    def sc_fsync(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        # fsync on the console (or any non-syncable object) is EINVAL, and
        # mutations reach it by literal number: `fsync(0)` answered 22 where
        # the model said EBADF.
        if fd.kind == "char":
            return E_INVAL
        # Hydra's fsync(fd): this one inode, and if it is a directory also
        # its children's names (persist_children). The descriptor's path is
        # the object the kernel would commit, even after a rename, because
        # `_repath_fds` keeps it pointing at the same object.
        if fd.path is not None:
            self.crash.sync_inode(self.t, canon(fd.path))
        return E_OK
    def sc_fdatasync(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_INVAL
        # Hydra's fdatasync: the data block is synced, the size/metadata is
        # not. Modelled as "copy the node but keep the disk's size", so a
        # crash may show the old length with the new bytes behind it.
        if fd.path is not None:
            self.crash.sync_inode(self.t, canon(fd.path), data_only=True)
        return E_OK
    def sc_sendfile(self, sc):
        ko, out = self._arg(self._a(sc, 0), fd=True)
        ki, inp = self._arg(self._a(sc, 1), fd=True)
        if ko != "fd" or ki != "fd":
            return E_BADF
        if inp.kind == "dir":
            return E_ISDIR
        if out.kind == "dir":
            return E_BADF
        inode = self.t.nodes.get(inp.path)
        onode = self.t.nodes.get(out.path)
        if inode is None or onode is None:
            return E_BADF
        if not self.can(inode, "r") or not self.can(onode, "w"):
            return E_ACCES
        count = min(self._int(self._a(sc, 3)), BUF_MAX)
        avail = max(0, inode["size"] - inp.pos)
        n = min(count, avail)
        if n:
            onode["size"] = max(onode["size"], out.pos + n)
            out.pos += n
            inp.pos += n
            self.crash.touch(canon(out.path))
        return E_OK
    def sc_getdents64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        if fd.kind != "dir":
            return E_NOTDIR
        # Same open-time rule as the file side: a held DIR* keeps listing
        # after chmod 0000 and after setresuid; only a fresh opendir is
        # refused. Measured on the control kernel against this image.
        return E_OK
    def sc_getdents(self, sc):
        # The pre-64-bit entry point. The oracle judges the errno and the
        # tree, never the bytes the kernel wrote into the buffer, so the two
        # layouts need no separate model.
        return self.sc_getdents64(sc)

