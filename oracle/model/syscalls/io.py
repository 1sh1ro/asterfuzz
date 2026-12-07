"""Reading, writing, seeking, truncating and listing directories."""

from ...program import PUCHAR, PVOID
from ..errors import (
    BUF_MAX, E_ACCES, E_AGAIN, E_BADF, E_ESPIPE, E_FAULT, E_INVAL, E_ISDIR,
    E_NODEV, E_NOTDIR, E_OK, E_OPNOTSUPP, FA_COLLAPSE_RANGE, FA_EXT2_MODES,
    FA_INSERT_RANGE, FA_KEEP_SIZE, FA_PUNCH_HOLE, FA_SUPPORTED_MASK,
    FA_UNSHARE_RANGE, FA_ZERO_RANGE, O_ACCMODE, O_APPEND, O_NONBLOCK,
    O_WRONLY, _s64,
)
from ..paths import canon
from ..perms import can
from ..tree import (ESTIMATED_SIZE_TOLERANCE, EXACT_SIZE_TOLERANCE,
                    NEAR_EXACT_SIZE_TOLERANCE)


class _IoOps:
    """SysReplay methods: data and directory I/O."""

    def _rw_common(self, sc, wr: bool):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF, fd, 0
        # The buffer is fault-checked before the count is: Linux answers
        # EFAULT for `write(fd, -7, -1)` and for `write(fd, -7, 0)`, and the
        # count's own EINVAL never gets a chance to fire. The descriptor
        # check does come first -- `write(99, -7, 10)` is EBADF.
        e = self._check_buf(sc, 1)
        if e:
            return e, fd, 0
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
            # A write of a known number of bytes at a known offset makes the
            # resulting length near-exact: the file is exactly `pos + eff`
            # bytes long unless a later write extends it.
            node["size_tol"] = NEAR_EXACT_SIZE_TOLERANCE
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
        if node["type"] == "fifo":
            # Nothing ever writes into the model's fifo, so a non-blocking
            # read finds it empty: EAGAIN, not EOF. A blocking one cannot be
            # judged -- the guest would hang and the round has no verdict.
            return (E_AGAIN if fd.flags & O_NONBLOCK else E_OK), fd, 0
        # Only the bytes that actually move are copied. A read at EOF moves
        # none, so count past the buffer is not a fault; checking `count`
        # alone demanded EFAULT for every 12288-byte read of a 0-byte file,
        # which the kernel correctly answered 0.
        eff = min(eff, max(0, node["size"] - fd.pos))
        if mapped is not None and eff > mapped:
            return E_FAULT, fd, 0
        # Same rule as the write side above: read access was settled at open.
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
        e = self._check_buf(sc, 1)
        if e:
            return e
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
        # A pwrite at an explicit offset of a known number of bytes makes
        # the resulting length near-exact.
        node["size_tol"] = NEAR_EXACT_SIZE_TOLERANCE
        self.crash.touch(canon(fd.path))
        return E_OK
    def sc_pread64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        e = self._check_buf(sc, 1)
        if e:
            return e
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
        off, whence = self._int(self._a(sc, 1)), self._int(self._a(sc, 2))
        if whence not in (0, 1, 2):
            # The guest knows only the three classic whences.  SEEK_DATA
            # (3) and SEEK_HOLE (4) are EINVAL, and so are 5, 6 and -1.
            #
            # Measured in the guest, over whence 0..6 and a range of
            # offsets: every cell with a whence of 3 or more answered
            # EINVAL, whatever the offset and whatever the file was.
            # Linux 5.15 answers SEEK_DATA and SEEK_HOLE, so this is a
            # difference between the guest and Linux and not a mistake:
            # the model predicts the guest.
            #
            # The whence is checked *before* the descriptor.  Measured in
            # the guest: a lseek on a descriptor that was never opened is
            # EBADF for whence 0 and EINVAL for whence 4.
            return E_INVAL
        if k != "fd":
            return E_BADF
        if fd.kind == "char":
            return E_ESPIPE
        node = self.t.nodes.get(fd.path)
        if node is None:
            return E_BADF
        # Linux tests FMODE_LSEEK before it reads whence, and only a pipe,
        # a fifo or a socket lack it: a *directory* is seekable, because
        # ext2 gives it an offset too. Measured on Linux 5.15 and 6.8:
        #
        #     lseek(dirfd, 0, SEEK_SET) -> 0
        #     lseek(dirfd, 0, SEEK_CUR) -> 0
        #     lseek(dirfd, 0, SEEK_END) -> LLONG_MAX
        #     lseek(fifo, 0, SEEK_SET)  -> ESPIPE
        #     lseek(socket, 0, SEEK_SET) -> ESPIPE
        #
        # The old rule made a directory ESPIPE as well, so every program
        # that seeked on a directory fd was reported as a divergence.
        if node["type"] in ("fifo", "sock"):
            return E_ESPIPE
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
        # The length is checked BEFORE the descriptor, and both kernels
        # agree on that. Measured on Linux 5.15, raw syscall 77:
        #
        #   ftruncate(999, 100)              -> EBADF (9)
        #   ftruncate(999, -1)               -> EINVAL (22)
        #   ftruncate(999, 0xffffffffffff0000) -> EINVAL (22)
        #
        # Asterinas's sys_ftruncate calls check_length() before it touches
        # the file table, so it answers the same way. The model checked the
        # descriptor first, so a truncate with a negative length on a
        # descriptor that was never opened came back EBADF where both
        # kernels say EINVAL -- the campaign's ftruncate:9:22 finding.
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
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
        # No can() here: write access on a descriptor is fixed at open, so
        # ftruncate succeeds where a path-based truncate would say EACCES.
        # Measured on the control kernel; this was the ftruncate:13:0 finding.
        node["size"] = length
        # A truncate to an explicit length makes the size exact: the file is
        # exactly that many bytes long.
        node["size_tol"] = EXACT_SIZE_TOLERANCE
        self.crash.touch(canon(fd.path))
        return E_OK
    def sc_truncate(self, sc):
        # The length is checked before the path, on both kernels. Measured
        # on Linux 5.15, raw syscall 76:
        #
        #   truncate("/no/such/file", -1)  -> EINVAL (22)
        #   truncate("/no/such/file", 100) -> ENOENT (2)
        #
        # Asterinas's sys_truncate calls check_length() before it resolves
        # the path, so it answers the same way. The model resolved the path
        # first, so a truncate with a negative length on a path that was
        # never created came back ENOENT where both kernels say EINVAL.
        length = self._int(self._a(sc, 1))
        if length < 0:
            return E_INVAL
        path = self._path_of(self._a(sc, 0))
        e, node, _ = self._lookup(path)
        if e:
            return e
        # A read-only mount answers EROFS, after the name resolved.
        e = self._write_errno()
        if e:
            return e
        if node["type"] == "dir":
            return E_ISDIR
        if not self.can(node, "w"):
            return E_ACCES
        node["size"] = length
        node["size_tol"] = EXACT_SIZE_TOLERANCE
        self.crash.touch(canon(path))
        return E_OK
    def sc_fallocate(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        # The order of the checks is the substance of the function, and it
        # is vfs_fallocate's order (fs/open.c).  Flag validation comes first,
        # so a bad mode reports EOPNOTSUPP or EINVAL even on a descriptor
        # that is not open for writing; the FMODE_WRITE test comes next;
        # the object type and the permission bits come after that.
        # Measured on 5.15, 30 of the 64 modes answer EOPNOTSUPP purely
        # because of which check fires first, so swapping any two of these
        # changes the answer for a large slice of the corpus.
        #
        # The old order put the object type first and the descriptor check
        # in the middle, so a fallocate on the console answered ENODEV where
        # Linux answers EBADF for a descriptor that was never opened.
        #
        # fallocate(fd, mode, offset, len).  The argument order is not a
        # detail: it was wrong here for the whole run, with `mode` read out
        # of the fourth slot, and the guest probe that found it
        # (`fallocate(fd, 0, -4096, 4096)` -> EINVAL) shows the kernel
        # reading slot 1 as the mode and slot 2 as the offset.  Every
        # "mode N returns X" claim that came out of the old order was
        # really "some other slot held N", which is how a report came to
        # say mode 5 succeeds when no program ever put 5 in the mode slot.
        mode = self._int(self._a(sc, 1))
        off, length = self._int(self._a(sc, 2)), self._int(self._a(sc, 3))

        # The offset and the length are checked before the descriptor.
        # Measured on the guest: fallocate with a negative offset is EINVAL
        # whatever the mode, and so is a zero length.  And the descriptor is
        # checked after the offset, not before it: with a descriptor that was
        # never opened, a negative offset is still EINVAL, and only an
        # offset that is fine and a length that is fine reach the
        # descriptor at all.
        #
        #     fd 6, mode 0, offset -1   -> EINVAL   (the offset wins)
        #     fd 6, mode 0, offset  0   -> EBADF   (the descriptor)
        #     fd 6, mode 2, offset  0   -> EBADF   (the descriptor beats
        #                                         the mode word)
        #
        # So the guest's order is: the offset and the length, then the
        # descriptor, then the mode word, then the write access.  The
        # descriptor check used to come first, and that turned every
        # fallocate on a descriptor the program never opened into an EBADF
        # the guest did not give -- the finding "fallocate:9:22" was the
        # model answering EBADF where the guest answered EINVAL.
        if off < 0 or length <= 0:
            return E_INVAL
        if k != "fd":
            return E_BADF
        if mode & ~FA_SUPPORTED_MASK:
            return E_OPNOTSUPP
        # The mode word's own rules come next, and their order is the
        # guest's: a punch hole together with a zero range is unsupported,
        # a punch hole without KEEP_SIZE is unsupported, and a collapse or
        # an insert range combined with any other flag is EINVAL.  Every
        # one of these was measured in the guest, over all 64 modes.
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
            #
            # The console is a character device, and a character device is
            # ENODEV -- but the *mode word* is checked before the object
            # type, so a mode the filesystem does not support still
            # answers EOPNOTSUPP first.
            #
            # Measured on the guest:
            #
            #   fallocate(console, mode 0) -> ENODEV (19)
            #   fallocate(console, mode 1) -> ENODEV (19)
            #   fallocate(console, mode 2) -> EOPNOTSUPP (95)
            #   fallocate(console, mode 3) -> ENODEV (19)
            #
            # and on Linux 5.15, on a terminal, the same:
            #
            #   fallocate(console, mode 0) -> ENODEV (19)
            #   fallocate(console, mode 2) -> EOPNOTSUPP (95)
            #
            # A descriptor the program closed is a different thing: there
            # is no object behind it at all, and that is EBADF.
            if fd.kind == "char":
                if mode & ~FA_SUPPORTED_MASK:
                    return E_OPNOTSUPP
                if mode & (FA_PUNCH_HOLE | FA_ZERO_RANGE) == \
                        (FA_PUNCH_HOLE | FA_ZERO_RANGE):
                    return E_OPNOTSUPP
                if (mode & FA_PUNCH_HOLE) and not (mode & FA_KEEP_SIZE):
                    return E_OPNOTSUPP
                return E_NODEV
            return E_BADF
        # A descriptor that was not opened for writing is EBADF, not EACCES.
        # Linux rejects it before it ever looks at the inode's mode bits, so
        # EACCES is unreachable here; the old code returned it and turned
        # every read-only fallocate in the corpus into a finding.
        #
        # The mode word is checked before this, so a mode the filesystem
        # does not support answers EOPNOTSUPP even on a read-only
        # descriptor.  Measured in the guest: fallocate(fd, O_RDONLY,
        # mode 2) is EOPNOTSUPP and fallocate(fd, O_RDONLY, mode 0) is
        # EBADF -- the mode word's own rules first, then the descriptor's
        # write access, then the filesystem's support for the mode.
        if not (fd.flags & O_ACCMODE):
            return E_BADF
        # The object type comes last.  Measured on 5.15: a directory is
        # EBADF (it is not open for writing), a pipe is ESPIPE, and a
        # character device is ENODEV.
        if node["type"] == "fifo":
            return E_ESPIPE
        if node["type"] == "dir":
            return E_BADF
        if node["type"] != "file":
            return E_NODEV

        # The mode table is the *guest's*, not Linux's.  Asterinas' ext2
        # and Linux's ext2 answer three of the sixty-four modes
        # differently, and the differences are exactly the ones a campaign
        # runs into:
        #
        #     mode 0  (the plain allocate)   the guest says OK,
        #                                       Linux's ext2 says EOPNOTSUPP
        #     mode 1  (KEEP_SIZE alone)       the guest says OK,
        #                                       Linux's ext2 says EOPNOTSUPP
        #     mode 3  (PUNCH_HOLE|KEEP_SIZE)  the guest says EOPNOTSUPP,
        #                                       Linux's ext2 says OK
        #
        # The guest implements the plain allocate and does not implement the
        # punch hole; Linux's ext2 is the other way round.  The model
        # predicts the guest, so the guest's table is the one here.
        #
        # No can() here: the FMODE_WRITE test above is the whole permission
        # story for fallocate.  vfs_fallocate revalidates through f_cred,
        # which on this kernel runs no DAC mode-bit check at all -- measured:
        # a root-opened O_RDWR fd of a 444 file kept answering the same way
        # after setresuid(1000), where answering with the caller's current
        # credentials would have said EACCES.
        #
        # The whole 64-mode table was measured in the guest itself: 128
        # programs, one per mode and per descriptor kind, run against
        # Asterinas and read back from the executor's trace.  It is pinned
        # by tests/test_model_fallocate.py.
        if mode & (FA_PUNCH_HOLE | FA_ZERO_RANGE | FA_COLLAPSE_RANGE |
                   FA_INSERT_RANGE | FA_UNSHARE_RANGE):
            return E_OPNOTSUPP
        # The plain allocate reserves blocks and *the file grows*: the
        # guest's `fallocate(fd, 0, 0, 4096)` on a 100-byte file left it
        # 4096 bytes long, and the L3 size check compared the guest's tree
        # against the model's, which still said 100 -- so every plain
        # allocate raised a bogus "size /d1/a_rw: 4096 != 100" integrity
        # finding (dedup integrity:f29bccb07870).
        #
        # The reservation is a hole: the bytes past the old end read as
        # zero, so the *content* does not change, only the length. That is
        # what the guest's md5 walk sees, and it is why the growth is a
        # size change and not a content change.
        node = self.t.nodes.get(fd.path)
        if node is not None:
            end = off + length
            if end > node["size"]:
                node["size"] = end
                # The length is now stated exactly, so the L3 size check
                # compares it exactly rather than with the inherited
                # block of slack.
                node["size_tol"] = EXACT_SIZE_TOLERANCE
            self.crash.touch(canon(fd.path))
        return E_OK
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
        off = self._a(sc, 2)
        # The offset is a user pointer. A literal is never a mapped address
        # here -- buffers are variables -- while NULL means "use the input
        # descriptor's position". The model ignored the argument, expected
        # success, and reported the kernel's correct EFAULT as a divergence
        # (offset=0xffffffff was in every such program).
        if not off.is_variable and _s64(off.value) != 0:
            return E_FAULT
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
            # The transfer length is exact only if the source's length is:
            # `n` is how much of the source was left to read.
            onode["size_tol"] = min(onode.get("size_tol",
                                     ESTIMATED_SIZE_TOLERANCE),
                                  inode.get("size_tol",
                                            ESTIMATED_SIZE_TOLERANCE))
            out.pos += n
            inp.pos += n
            self.crash.touch(canon(out.path))
        return E_OK
    def sc_getdents64(self, sc):
        k, fd = self._arg(self._a(sc, 0), fd=True)
        if k != "fd":
            return E_BADF
        e = self._check_buf(sc, 1)
        if e:
            return e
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

