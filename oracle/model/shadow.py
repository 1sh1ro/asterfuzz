"""Rebuilding the tree from the kernel's own answers after a divergence."""

from ..program import Arg, STRING
from .errors import (AT_FDCWD, AT_SYMLINK_FOLLOW, O_APPEND, O_CREAT,
                     O_NOFOLLOW, O_TRUNC, _s64)
from .paths import canon
from .tree import (ESTIMATED_SIZE_TOLERANCE, EXACT_SIZE_TOLERANCE,
                    NEAR_EXACT_SIZE_TOLERANCE)


class ShadowReplay:
    """Rebuilds the filesystem tree from the kernel's own answers.

    After an L2 divergence the model's tree is arithmetic on a fiction: every
    prediction past the divergence describes a state the kernel never had,
    which is why the model-derived L3 went silent there. This replay instead
    consumes what the kernel reported -- errno and return value per op, the
    parse_sx trace -- and applies only the effect each family can have on
    what L3 compares: existence, type and size. Modes, owners, times and
    xattrs are never compared by L3 and so are not tracked.

    An effect is applied iff the kernel answered success. Paths resolve
    lexically: a '..' whose intermediate is missing made the kernel answer an
    error, and an error applies no effect. A descriptor opened with no
    variable to receive it, an op whose path cannot be resolved, or any
    situation where the tree would drift from the kernel marks the whole
    replay unreliable and `shadow_tree` returns None -- the caller then keeps
    L3 silent, exactly as before this existed.
    """

    def __init__(self, prog, base: "Tree", caps=None):
        self.p = prog
        self.t = base.copy()
        # What this filesystem can represent. The handlers below encode
        # POSIX-on-ext2; a handler that assumes a symlink or a mode bit on a
        # volume that has neither predicts success where the guest answers
        # EINVAL, and every such program becomes a phantom finding. The
        # default is ext2's full set, so nothing changes for ext2.
        from oracle import caps as C
        self.caps = C.EXT2 if caps is None else caps
        # var index -> [path, flags, pos, kind]
        self.fds: dict[int, list] = {}

    def _a(self, sc, i):
        """The raw argument at position i, or a benign literal 0 past the end."""
        return sc.args[i] if i < len(sc.args) else Arg.lit(0)

    def _s(self, a):
        """A path-shaped argument's string, or None if it names no string."""
        if a.is_variable and 0 <= a.index < len(self.p.variables):
            v = self.p.variables[a.index]
            if v.type == STRING:
                return v.as_str() or ""
            return None
        return None

    def _n(self, a):
        if a.is_variable:
            i = a.index
            if i in self.fds:
                return None                     # an fd, not a number
            v = self.p.variables[i]
            raw = bytes(v.value or b"")[:8]
            return int.from_bytes(raw, "little", signed=True) if raw else 0
        return _s64(a.value)

    def _abs(self, dirfd_arg, path_arg):
        path = self._s(path_arg)
        if path is None:
            return None
        if path.startswith("/"):
            p = canon(path)
            # The tree is keyed relative to the mount point: `/mnt/d1/x`
            # names the same file as `d1/x`. Without this an absolute path
            # canonicalised to `mnt/d1/x`, which the tree never has, and the
            # model answered ENOENT where the guest opened the file.
            mp = getattr(self, "mount_point", "")
            if mp and (p == mp or p.startswith(mp + "/")):
                p = p[len(mp):].lstrip("/")
            return p
        if dirfd_arg.is_variable and dirfd_arg.index in self.fds:
            base = self.fds[dirfd_arg.index]
            if base[3] != "dir":
                return None
            return canon(base[0] + "/" + path)
        n = self._n(dirfd_arg)
        if n == AT_FDCWD:
            return canon(path)
        return None                             # a descriptor we cannot name

    def _rename_paths(self, sc, name):
        """The (old, new) paths of a rename, whichever syscall it was.

        The three renames take their arguments in different places:
        `rename(old, new)` is two pathnames, `renameat(olddirfd, old,
        newdirfd, new)` and `renameat2(olddirfd, old, newdirfd, new, flags)`
        are four with the descriptors first.

        The shadow tree used to handle only `renameat2`, so a program that
        renamed through `renameat` or `rename` left the shadow tree
        unchanged -- and the L3 comparison then reported the *source* as
        "missing" and the destination's new mode as a mismatch. Neither was
        true: the guest had done exactly what the program asked.
        """
        if name == "rename":
            return (self._plain(self._a(sc, 0)), self._plain(self._a(sc, 1)))
        return (self._abs(self._a(sc, 0), self._a(sc, 1)),
                self._abs(self._a(sc, 2), self._a(sc, 3)))

    def _plain(self, path_arg):
        """Resolve a pathname that has no directory descriptor.

        `rename(old, new)` names its two paths outright: there is no
        dirfd to resolve a relative path against, so a relative one is
        taken against the root, which is where the kernel takes it when
        the process has no directory to change to.
        """
        path = self._s(path_arg)
        if path is None:
            return None
        return canon(path)

    def _follow(self, path):
        """Resolve the final symlink chain through the tree, or None.

        A write through a descriptor opened on a symlink lands on the target;
        recording it against the link leaves the target's size stale and L3
        reports a mismatch the kernel never made. Bounded, and refusing past
        the bound is the same kind of silence as any other unresolvable path.
        """
        hops = 0
        while True:
            node = self.t.nodes.get(path)
            if node is None or node["type"] != "symlink":
                return path
            hops += 1
            if hops > 40:
                return None
            target = node.get("target") or ""
            if not target:
                return None
            if target.startswith("/"):
                path = canon(target)
            else:
                parent = path.rsplit("/", 1)[0] if "/" in path else ""
                path = canon((parent + "/" + target) if parent else target)

    def _fd(self, a):
        """[path, flags, pos, kind] for an fd argument, or None.

        A literal 0-2 is the executor's stdio (a console): writable, but
        with no effect on the tree -- the handlers treat kind "char" as a
        no-op rather than a drift.
        """
        if a.is_variable:
            return self.fds.get(a.index)
        n = _s64(a.value)
        if n in (0, 1, 2):
            return ["console", 0, 0, "char"]
        return None

    def op(self, sc, errno: int, ret: int) -> bool:
        """Apply one observed op. False = this replay is no longer trustworthy."""
        if errno != 0:
            return True                         # a failed call has no effect
        name = sc.name
        if name in ("faccessat2", "statx", "getdents64",
                    "getxattr", "lgetxattr", "fgetxattr", "listxattr",
                    "llistxattr", "flistxattr", "fsync", "fdatasync",
                    "flock", "setxattr", "lsetxattr", "fsetxattr",
                    "removexattr", "lremovexattr", "fremovexattr",
                    "utimensat", "fchmod", "fchmodat", "fchmodat2",
                    "fchown", "fchownat", "chown", "chmod",
                    "setresuid", "setresgid", "close", "lseek"):
            if name == "close":
                self.fds.pop(sc.args[0].index, None) if sc.args[0].is_variable else None
            elif name == "lseek":
                ent = self._fd(self._a(sc, 0))
                if ent is None:
                    return False
                ent[2] = ret if ret >= 0 else ent[2]
            elif name in ("read", "readv"):
                ent = self._fd(self._a(sc, 0))
                if ent is None:
                    return False
                ent[2] += max(0, ret)
            # pread64/preadv read at an explicit offset and leave the file
            # position alone; advancing it here made every later write land at
            # the wrong offset and grow the expected size past the disk's.
            return True
        if name == "openat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None:
                return False
            flags = self._n(self._a(sc, 2)) or 0
            if not (flags & O_NOFOLLOW):
                path = self._follow(path)
                if path is None:
                    return False
            node = self.t.nodes.get(path)
            kind = "dir"
            if node is None:
                if not (flags & O_CREAT):
                    # The kernel created something the base tree cannot name
                    # (a mount-side artefact); the tree is no longer exact.
                    return False
                self.t.nodes[path] = self.t._node("file", size=0)
                node = self.t.nodes[path]
            kind = "dir" if node["type"] == "dir" else "file"
            # O_TRUNC empties the file at open. Without this the expected
            # size stayed at the seed's and L3 reported a size mismatch for
            # a truncation the kernel performed correctly (the 2h run's
            # /d1/sub/deep: 0 != 800 and /d1/x: 8192 != 64 family).
            if node["type"] == "file" and (flags & O_TRUNC):
                node["size"] = 0
            if sc.ret_index >= 0:
                self.fds[sc.ret_index] = [path, flags, 0, kind]
            return True
        if name in ("write", "writev", "pwrite64", "pwritev"):
            ent = self._fd(self._a(sc, 0))
            if ent is None:
                return False
            if ent[3] == "char":
                return True
            node = self.t.nodes.get(ent[0])
            if node is None:
                return False
            if name in ("pwrite64", "pwritev"):
                # pwrite writes at an explicit offset and leaves the file
                # position alone. Crediting the position instead made every
                # later write land at the wrong offset.
                base = self._n(self._a(sc, 3))
                if base is None:
                    return False
            else:
                if ent[1] & O_APPEND:
                    ent[2] = node["size"]
                base = ent[2]
            node["size"] = max(node["size"], base + max(0, ret))
            # A write of a known number of bytes at a known offset makes the
            # resulting length near-exact.
            node["size_tol"] = NEAR_EXACT_SIZE_TOLERANCE
            if name not in ("pwrite64", "pwritev"):
                ent[2] += max(0, ret)
            return True
        if name in ("readv", "pread64", "preadv"):
            ent = self._fd(self._a(sc, 0))
            # A pread reads at an explicit offset and leaves the position
            # alone; only readv moves it.
            if ent is not None and name == "readv":
                ent[2] += max(0, ret)
            return True
        if name == "ftruncate":
            ent = self._fd(self._a(sc, 0))
            length = self._n(self._a(sc, 1))
            if ent is None or length is None:
                return False
            if ent[3] == "char":
                return True
            if ent[3] != "file":
                return False
            node = self.t.nodes.get(ent[0])
            if node is None:
                return False
            node["size"] = length
            node["size_tol"] = EXACT_SIZE_TOLERANCE
            return True
        if name == "truncate":
            path = self._s(self._a(sc, 0))
            length = self._n(self._a(sc, 1))
            if path is None or length is None:
                return False
            # truncate(2) follows a final symlink, so the size belongs to the
            # target. Recording it against the link left the target stale and
            # L3 reported a mismatch the kernel never made: with the seed's
            # d1/link -> ../f1, truncate("d1/link", 3437) grew /f1 on the
            # guest (debugfs confirms 16 -> 3437) while the shadow kept /f1
            # at 16 and the two trees no longer agreed.
            path = self._follow(path)
            if path is None:
                return False
            node = self.t.nodes.get(path)
            if node is None:
                return False
            node["size"] = length
            node["size_tol"] = EXACT_SIZE_TOLERANCE
            return True
        if name == "fallocate":
            ent = self._fd(self._a(sc, 0))
            mode = self._n(self._a(sc, 1))
            off = self._n(self._a(sc, 2))
            length = self._n(self._a(sc, 3))
            if ent is None or mode is None or off is None or length is None:
                return False
            if ent[3] != "file":
                return False
            node = self.t.nodes.get(ent[0])
            if node is None:
                return False
            # Only the plain allocate changes the length, and only when the
            # range reaches past the old end. The guest's
            # `fallocate(fd, 0, 0, 4096)` left a 100-byte file 4096 bytes
            # long; the shadow kept 100, and the L3 size check reported
            # "size /d1/a_rw: 4096 != 100" -- a mismatch the kernel never
            # made.
            if mode != 0 or length <= 0:
                return True
            end = off + length
            if end > node["size"]:
                node["size"] = end
                node["size_tol"] = EXACT_SIZE_TOLERANCE
            return True
        if name == "sendfile":
            out = self._fd(self._a(sc, 0))
            if out is None:
                return False
            if out[3] == "char":
                return True
            if out[3] != "file":
                return False
            node = self.t.nodes.get(out[0])
            if node is None:
                return False
            node["size"] = max(node["size"], out[2] + max(0, ret))
            # The transfer length is exact only if the source's length is:
            # `ret` is how many bytes were left to read from the source.
            src_ent = self._fd(self._a(sc, 1))
            src = self.t.nodes.get(src_ent[0]) if src_ent else None
            if src is not None:
                node["size_tol"] = min(node.get("size_tol",
                                               ESTIMATED_SIZE_TOLERANCE),
                                       src.get("size_tol",
                                               ESTIMATED_SIZE_TOLERANCE))
            out[2] += max(0, ret)
            return True
        if name == "mkdirat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None or path not in ("",) and path in self.t.nodes:
                return False
            self.t.nodes[path] = self.t._node("dir", nlink=2)
            return True
        if name in ("unlinkat", "unlink"):
            if name == "unlink":
                path = self._plain(self._a(sc, 0))
            else:
                path = self._abs(self._a(sc, 0), self._a(sc, 1))
            if path is None or path not in self.t.nodes:
                return False
            del self.t.nodes[path]
            return True
        if name in ("renameat", "renameat2", "rename"):
            old, new = self._rename_paths(sc, name)
            if old is None or new is None or old not in self.t.nodes:
                return False
            # The destination's own inode goes away and the source's takes
            # its place, so the destination's mode, owner and size are the
            # source's. Measured on Linux 5.15: renaming a 0644 file onto a
            # 0000 file leaves the destination with mode 0644.
            self.t.nodes[new] = self.t.nodes.pop(old)
            for k in [k for k in list(self.t.nodes)
                      if k.startswith(old.rstrip("/") + "/")]:
                self.t.nodes[new + k[len(old):]] = self.t.nodes.pop(k)
            return True
        if name == "linkat":
            old = self._abs(self._a(sc, 0), self._a(sc, 1))
            new = self._abs(self._a(sc, 2), self._a(sc, 3))
            if old is None or new is None or old not in self.t.nodes:
                return False
            # AT_SYMLINK_FOLLOW links the target, not the link. Measured on
            # 122: linkat("d1/link", "d1/f2", AT_SYMLINK_FOLLOW) made a hard
            # link to f1 and the shadow recorded a symlink, so the correct
            # file was reported as "type /d1/f2: file != symlink".
            if (self._n(self._a(sc, 4)) or 0) & AT_SYMLINK_FOLLOW:
                old = self._follow(old)
                if old is None or old not in self.t.nodes:
                    return False
            self.t.nodes[new] = self.t.nodes[old]
            return True
        if name == "symlinkat":
            path = self._abs(self._a(sc, 1), self._a(sc, 2))
            if path is None:
                return False
            self.t.nodes[path] = self.t._node("symlink")
            return True
        if name == "mknodat":
            path = self._abs(self._a(sc, 0), self._a(sc, 1))
            mode = self._n(self._a(sc, 2))
            if path is None or mode is None:
                return False
            # The type comes from S_IFMT, not from "whatever mknodat usually
            # creates". Recording every node as a file reported the guest's
            # own fifo/sock/char node as a type mismatch -- the largest
            # integrity class of the 2h run.
            # mode 0 means S_IFMT unspecified, which mknodat creates as a
            # regular file.
            kind = {0: "file", 0o010000: "fifo", 0o020000: "chr",
                    0o060000: "blk", 0o100000: "file",
                    0o140000: "sock"}.get(mode & 0o170000)
            if kind is None:
                return False
            self.t.nodes[path] = self.t._node(kind)
            return True
        # Anything else in the vocabulary is a query with no effect on what
        # L3 compares (stat/meta/xattr calls, role switches); treating it as
        # transparent keeps the replay alive.
        return True


def shadow_tree(prog, base: "Tree", trace) -> "Tree | None":
    """A filesystem tree rebuilt from the kernel's own answers, or None.

    `trace` is parse_sx's output for the same program: one row per op in
    order, each with the errno and return value the kernel actually
    produced. The replay applies each op's effect iff the kernel answered
    success, so the resulting tree tracks the kernel past the point where
    the Linux-semantics replay desynced -- which is what lets the model-
    derived L3 keep judging programs it used to go silent on.
    """
    sh = ShadowReplay(prog, base)
    for i, sc in enumerate(prog.syscalls):
        if i >= len(trace) or trace[i] is None:
            return None          # the executor stopped; the rest is unknown
        if not sh.op(sc, trace[i]["errno"], trace[i]["ret"]):
            return None
    return sh.t


