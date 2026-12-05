"""Creating, removing, renaming and linking names."""

from ..errors import (
    AT_REMOVEDIR, E_ACCES, E_EXIST, E_INVAL, E_ISDIR, E_NOENT, E_NOTDIR,
    E_NOTEMPTY, E_OK, E_PERM, LINKAT_FLAG_VALUES, RENAME_ALL_FLAGS,
    RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT, UNLINKAT_FLAG_VALUES,
)
from ..paths import canon
from ..perms import can, sticky_blocks


class _NamespaceOps:
    """SysReplay methods: namespace mutation."""

    def sc_mkdirat(self, sc):
        # A read-only mount answers EROFS for every write. Measured against
        # the guest on a volume mounted with MS_RDONLY: `unlinkat` of a name
        # that does not exist is EROFS (30), not ENOENT -- the sandbox check
        # runs before the lookup. The earlier version of this gate sat after
        # the parent lookup and got that backwards.
        e = self._write_errno()
        if e:
            return e

        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2)) & 0o7777
        p = self.t.final_path(path)
        e = self._check_name(p)
        if e:
            return e
        e, parent = self._parent(p, check_perm=False)
        if e:
            return e

        # The kernel resolves the name for creation first, so a name that is
        # already taken is EEXIST even when the caller could not have created
        # it anyway. Checking permission first reported EACCES here, which is
        # a divergence manufactured entirely by check order.
        if self.t.exists(p):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        # mkdir -m lands the requested mode verbatim: it is specified to
        # bypass the umask, and the guest confirms it -- `mkdir -m 0644`
        # really produces drw-r--r--.
        self.t.nodes[p] = self.t._node("dir", uid=self.uid, mode=mode, nlink=2)
        parent["nlink"] += 1
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK
    def sc_unlinkat(self, sc):
        # A read-only mount answers EROFS for every write. Measured against
        # the guest on a volume mounted with MS_RDONLY: `unlinkat` of a name
        # that does not exist is EROFS (30), not ENOENT -- the sandbox check
        # runs before the lookup. The earlier version of this gate sat after
        # the parent lookup and got that backwards.
        e = self._write_errno()
        if e:
            return e

        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        flags = self._int(self._a(sc, 2))
        # The kernel validates the flag word before it looks at the path at
        # all, so a bad word is EINVAL whatever the name resolves to. The set
        # of accepted words is not "any subset of these bits" -- measured
        # against Linux, AT_SYMLINK_NOFOLLOW alone and AT_NO_AUTOMOUNT alone
        # are both EINVAL, and only 0 and AT_REMOVEDIR are accepted for the
        # common cases. Enumerated rather than masked because the mask
        # admits words the kernel refuses.
        if flags not in UNLINKAT_FLAG_VALUES:
            return E_INVAL
        rmdir = bool(flags & AT_REMOVEDIR)
        # canon, not norm: every other lookup in this file resolves "." and
        # ".." first, because the tree is keyed by canonical relative path.
        # Leaving it textual here means unlink of "a/../b" reports ENOENT on a
        # file that every neighbouring syscall resolves just fine.
        p = canon(path)
        # The search permission on the directories on the way to the name
        # is checked before the name itself is looked up. The kernel walks
        # the path left to right and checks the execute bit on every
        # directory it reaches, and a missing component does not stop that
        # walk -- so an unsearchable ancestor answers EACCES even when the
        # name below it is not there at all.
        #
        # Measured on Linux 5.15, as a user who does not own the directory
        # ("/tmp/udA" is mode 0750 and owned by root):
        #
        #   unlinkat("/tmp/udA/missing/file") -> EACCES (13)
        #   unlinkat("/tmp/udA/file")         -> EACCES (13)
        #
        # The model resolved the name first and answered ENOENT, where the
        # kernel answers EACCES -- the campaign's unlinkat:2:13 finding.
        e = self._searchable(p)
        if e:
            return e
        node, e = self.t.resolve(p, follow_final=False)
        if e:
            return e
        if rmdir:
            if p == "":
                # The mount point itself. Measured on ramfs: rmdir of the
                # mount point answers EBUSY (16), not EISDIR or EINVAL --
                # there is a filesystem on it.
                from oracle.model.errors import E_BUSY
                return E_BUSY if self.mount_point else E_INVAL
            if node["type"] != "dir":
                return E_NOTDIR
        elif node["type"] == "dir":
            return E_ISDIR
        e, parent = self._parent(p)
        if e:
            return e

        # A volume with no owner model still refuses a delete by a
        # non-root user: measured on exFAT, uid 1000 gets EPERM for a file
        # it "owns" as well as for one it does not, while root succeeds.
        # That is not the POSIX mode check (there are no mode bits); it is
        # the only rule such a filesystem can enforce. `OWNERS` without
        # `PERMS` is what distinguishes it from ext2 here.
        from oracle.caps import PERMS as _PERMS, OWNERS as _OWNERS
        if not self.caps & _PERMS and self.caps & _OWNERS and self.uid != 0:
            return E_PERM
        if sticky_blocks(self.uid, parent, node):
            return E_PERM
        if rmdir:
            if any(k != p and k.startswith(p + "/") for k in self.t.nodes):
                return E_NOTEMPTY
            parent["nlink"] -= 1
        else:
            # With more than one link left the object survives under its other
            # names; only this name goes away, so the node is not freed.
            node["nlink"] -= 1
        del self.t.nodes[p]
        self.crash.note_unlink(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK
    def sc_renameat2(self, sc):
        old = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        new = self._abs(self._a(sc, 2), self._str(self._a(sc, 3)))
        flags = self._int(self._a(sc, 4))
        if flags & ~RENAME_ALL_FLAGS:
            return E_INVAL
        # RENAME_WHITEOUT asks for a whiteout inode, which only a filesystem
        # with that concept can store. Measured on ramfs (and ext2): the
        # guest answers EINVAL, where the model accepted the flag because it
        # is in the kernel's own accepted word.
        if flags & 4:  # RENAME_WHITEOUT
            return E_INVAL
        if flags & RENAME_WHITEOUT and flags & RENAME_EXCHANGE:
            # The kernel rejects this combination outright.
            return E_INVAL
        if flags & RENAME_EXCHANGE:
            # Linux swaps the two names atomically. Asterinas/ext2 answers
            # EINVAL (#4126); predicting that answer here would hide the bug,
            # so model the correct swap and let L2 report the divergence.
            # Both names must exist, and neither may be an ancestor of the
            # other (swapping a directory into its own child is invalid).
            src0 = self.t.final_path(old)
            dst0 = self.t.final_path(new)
            e, snode, src = self._lookup(src0)
            if e:
                return e
            e, dnode, dst = self._lookup(dst0)
            if e:
                return e
            if src == dst:
                return E_OK
            if (snode["type"] == "dir" and dst.startswith(src.rstrip("/") + "/")) or \
               (dnode["type"] == "dir" and src.startswith(dst.rstrip("/") + "/")):
                return E_INVAL
            e, sparent = self._parent(src)
            if e:
                return e
            e, dparent = self._parent(dst)
            if e:
                return e
            if sticky_blocks(self.uid, sparent, snode) or \
               sticky_blocks(self.uid, dparent, dnode):
                return E_PERM
            self.t.nodes[src], self.t.nodes[dst] = dnode, snode
            # Move descendant keys for directories under both names. Do the
            # two swaps through a temporary namespace so source and target
            # subtrees cannot overwrite each other mid-swap.
            spfx, dpfx = src.rstrip("/") + "/", dst.rstrip("/") + "/"
            ssub = {k: self.t.nodes.pop(k) for k in
                    [k for k in list(self.t.nodes) if k.startswith(spfx)]}
            dsub = {k: self.t.nodes.pop(k) for k in
                    [k for k in list(self.t.nodes) if k.startswith(dpfx)]}
            for k, v in ssub.items():
                self.t.nodes[dpfx + k[len(spfx):]] = v
            for k, v in dsub.items():
                self.t.nodes[spfx + k[len(dpfx):]] = v
            self.crash.note_rename(src, dst)
            self.crash.touch(self.t.parent_of(src))
            self.crash.touch(self.t.parent_of(dst))
            return E_OK
        # The *source* is not followed: a rename moves the link itself, not
        # the file it points at. Measured on Linux 5.15, with "link ->
        # target" in the directory:
        #
        #   renameat2(AT_FDCWD, "link", AT_FDCWD, "renamed", 0)
        #
        # leaves "renamed -> target" in place and "target" untouched. The
        # model followed the link, so it renamed the *target* and left
        # the link behind -- and then the listing disagreed with the model
        # about the type of the destination. That was the campaign's
        # integrity:e326cf2b82f0 finding.
        src = self.t.final_path(old, follow_final=False)
        e, snode, src = self._lookup(src, follow_final=False)
        if e:
            return e
        # rename(x, x) is a successful no-op, and POSIX requires it to be
        # checked *before* anything else: without this the code below deletes
        # the source node when the destination resolves to the same object,
        # then deletes it a second time and raises on the missing key.
        if canon(new) == src:
            return E_OK
        e, sparent = self._parent(src)
        if e:
            return e
        if snode["type"] == "dir" and new.startswith(src.rstrip("/") + "/"):
            return E_INVAL
        e, dparent = self._parent(new)
        if e:
            return e
        # The destination is not followed either: a rename replaces the
        # name, so a destination that is a symlink has the link replaced,
        # not the file it points at.
        dnode, e = self.t.resolve(new, follow_final=False)
        if e and e != E_NOENT:
            return e
        if flags & RENAME_NOREPLACE and dnode is not None:
            return E_EXIST
        if dnode is not None:
            if snode["type"] == "dir":
                if dnode["type"] != "dir":
                    return E_NOTDIR
                if any(k.startswith(new.rstrip("/") + "/") for k in self.t.nodes):
                    return E_NOTEMPTY
            elif dnode["type"] == "dir":
                return E_ISDIR
            if sticky_blocks(self.uid, dparent, dnode):
                return E_PERM
            del self.t.nodes[new]
        elif snode["type"] == "dir" and not self.can(dparent, "w"):
            return E_ACCES
        if sticky_blocks(self.uid, sparent, snode):
            return E_PERM
        del self.t.nodes[src]
        self.t.nodes[new] = snode
        for k in [k for k in list(self.t.nodes) if k.startswith(src.rstrip("/") + "/")]:
            self.t.nodes[new + k[len(src):]] = self.t.nodes.pop(k)
        self._repath_fds(src, new)
        self.crash.note_rename(src, new)
        self.crash.touch(self.t.parent_of(src))
        self.crash.touch(self.t.parent_of(new))
        return E_OK
    def sc_linkat(self, sc):
        flags = self._int(self._a(sc, 4))
        if flags not in LINKAT_FLAG_VALUES:
            return E_INVAL
        old = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        new = self._abs(self._a(sc, 2), self._str(self._a(sc, 3)))
        # The search permission on the directories on the way to the name
        # is checked before the name itself is looked up: the kernel walks
        # the path left to right, and a missing component does not stop
        # that walk.
        e = self._searchable(old)
        if e:
            return e
        snode, e = self.t.resolve(old, follow_final=False)
        if e:
            return e
        if snode["type"] == "dir":
            return E_PERM
        if self.uid != 0 and self.uid != snode["uid"]:
            if not (self.can(snode, "r") and self.can(snode, "w")):
                return E_PERM
            if snode["mode"] & 0o4000 or (snode["mode"] & 0o2000
                                          and snode["mode"] & 0o100):
                return E_PERM
        e, dparent = self._parent(new, check_perm=False)
        if e:
            return e
        # EROFS precedes the "can this volume hold a hard link" question:
        # measured, a read-only volume answers EROFS where a writable one
        # answers EINVAL.
        e = self._write_errno()
        if e:
            return e
        # A volume that cannot hold a second name for one object refuses
        # here, once both paths would otherwise be linkable: measured, a
        # missing source answers ENOENT and an existing one answers EINVAL.
        from oracle import caps as C
        e = self._no_cap(C.HARDLINK)
        if e:
            return e
        if self.t.exists(new):
            return E_EXIST
        if not self._parent_writable(dparent):
            return E_ACCES
        # A hard link is another name for the *same* object, so the node is
        # shared rather than copied: copying would let an unlink of one name
        # leave the other with the wrong link count.
        self.t.nodes[new] = snode
        snode["nlink"] += 1
        self.crash.touch(new)
        self.crash.touch(canon(old))
        return E_OK
    def sc_symlinkat(self, sc):
        # A read-only mount answers EROFS for every write. Measured against
        # the guest on a volume mounted with MS_RDONLY: `unlinkat` of a name
        # that does not exist is EROFS (30), not ENOENT -- the sandbox check
        # runs before the lookup. The earlier version of this gate sat after
        # the parent lookup and got that backwards.
        e = self._write_errno()
        if e:
            return e

        # The target is stored verbatim, NOT resolved: `symlink("a/../b", x)`
        # makes a link whose text is "a/../b", and resolving it here would
        # hide exactly the dangling-link case worth finding.
        target = self._str(self._a(sc, 0))
        new = self._abs(self._a(sc, 1), self._str(self._a(sc, 2)))
        e, parent = self._parent(new, check_perm=False)
        if e:
            return e
        e = self._check_name(new)
        if e:
            return e
        # A volume with no symlink representation refuses *here*, after the
        # parent resolved: the guest answers ENOENT for a missing parent and
        # EINVAL only once the path would otherwise be creatable. The gate
        # used to run first, so a program naming a missing directory got
        # ENOENT from the guest against the model's EINVAL.
        from oracle import caps as C
        e = self._no_cap(C.SYMLINK)
        if e:
            return e
        # symlink never replaces. Without this the model happily rebound an
        # existing name and reported success, so the guest's EEXIST read as a
        # divergence on every program that reused a path.
        if self.t.exists(new):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        self.t.nodes[new] = self.t._node("symlink", uid=self.uid, target=target)
        self.crash.touch(new)
        self.crash.touch(self.t.parent_of(new))
        return E_OK
    def sc_mknodat(self, sc):
        from oracle import caps as C
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        mode = self._int(self._a(sc, 2))
        typ = mode & 0o170000
        # A volume that cannot hold a FIFO, socket or device node refuses
        # the creation; S_IFREG and S_IFDIR are representable everywhere and
        # fall through to the ordinary checks.
        if typ in (0o010000, 0o140000, 0o020000, 0o060000):
            e = self._no_cap(C.SPECIAL)
            if e:
                return e
        # The S_IFMT field is validated before the name is resolved, because
        # Linux validates it before it looks at anything else. It accepts a
        # regular file, a fifo, a socket or either device type, and treats an
        # absent type as S_IFREG; every other value in that field is EINVAL.
        # S_IFLNK is one of those even though it names a real kind of inode,
        # because mknod cannot create a symlink. Measured on Linux:
        #
        #   0o100000 0o010000 0o020000 0o060000 0o140000 0o000644  -> 0
        #   0o120000 0o110000 0o030000                               -> EINVAL
        #
        # The run reaches 0o110000 by mutating the mode word, and before
        # this check the model happily created the node -- so the file showed
        # up in the model's final tree, the kernel never made it, and L3
        # reported it as a missing path.
        if typ not in (0, 0o100000, 0o010000, 0o140000, 0o020000, 0o060000):
            return E_INVAL
        p = self.t.final_path(path)
        e = self._check_name(p)
        if e:
            return e
        e, parent = self._parent(p, check_perm=False)
        if e:
            return e

        if self.t.exists(p):
            return E_EXIST
        if not self._parent_writable(parent):
            return E_ACCES
        # The S_IFMT field decides the node's type, and each type the kernel
        # accepts has to land in the model as that type. Collapsing the
        # remaining kinds into "file" is invisible to L2 -- the errno is E_OK
        # either way -- but L3 compares the model's tree against the guest's
        # listing, so a socket booked as a regular file is reported as a type
        # mismatch on every round that creates one. `mode=0xbacccbd4` has
        # S_IFMT 0o140000, and the guest's listing prints it as `s` (sock)
        # while the model said file: l3-integrity-b7a8eeb1574eef12.
        if typ == 0o010000:
            self.t.nodes[p] = self.t._node("fifo", uid=self.uid, mode=mode)
        elif typ == 0o140000:
            self.t.nodes[p] = self.t._node("sock", uid=self.uid, mode=mode)
        elif typ == 0o020000:
            self.t.nodes[p] = self.t._node("chr", uid=self.uid, mode=mode)
        elif typ == 0o060000:
            self.t.nodes[p] = self.t._node("blk", uid=self.uid, mode=mode)
        else:
            self.t.nodes[p] = self.t._node("file", uid=self.uid, mode=mode)
        self.crash.touch(p)
        self.crash.touch(self.t.parent_of(p))
        return E_OK
    def sc_readlinkat(self, sc):
        path = self._abs(self._a(sc, 0), self._str(self._a(sc, 1)))
        # The search permission on the directories on the way to the name
        # is checked before the name itself is looked up.
        e = self._searchable(path)
        if e:
            return e
        node, e = self.t.resolve(path, follow_final=False)
        if e:
            return e
        if node["type"] != "symlink":
            return E_INVAL
        # The buffer is fault-checked only once the kernel has decided to
        # write into it: `readlink` on a regular file is EINVAL (it is not a
        # symlink) and never reaches the copy, while `readlink` on a symlink
        # with an unmapped buffer is EFAULT.
        e = self._check_buf(sc, 2)
        if e:
            return e
        # The bufsiz argument does not change the errno prediction either way:
        # L2 compares errnos only, and the byte count is data the model does
        # not track.
        return E_OK
    def sc_renameat(self, sc):
        # renameat is renameat2 with no flags word; `_a` defaults the missing
        # fifth argument to 0, so the handler is literally the same code.  It
        # was missing, and a syscall the model cannot judge is one the oracle
        # reports as "no model" and skips -- which reads as coverage and is
        # not: the canary's rename-into-a-missing-directory case was silently
        # unjudged until this was noticed.
        return self.sc_renameat2(sc)

