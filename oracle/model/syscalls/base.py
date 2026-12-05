"""Descriptor table, argument coercion, path resolution, and the driver."""
import copy

from ...program import PUCHAR, PVOID, STRING
from ..errors import (
    AT_FDCWD, E_ACCES, E_BADF, E_FAULT, E_INVAL, E_LOOP, E_NAMETOOLONG,
    E_NOENT, E_NOTDIR, E_OK, MAX_SYMLINK_HOPS, NAME_MAX, _fd_num, _s64,
)
from ..image import Arg_lit
from ..paths import canon, join, norm
from ..perms import can
from ..mutators import is_mutating
from ..state import CrashState, Replay, _FdFault
from ..tree import Fd, Tree


class _BaseOps:
    """The state every handler runs against."""

    def __init__(self, prog, base: "Tree | None" = None, caps=None):
        # The replay writes a call's return value into the variable the call
        # records it in, so it needs a program it may change. The caller's
        # program is not that program: the bridge and the Python runner both
        # hand the same object to the replay and then to the oracle, and a
        # replay that edited it in place left the oracle judging a program
        # whose variables no longer held their initial bytes -- a benign
        # write followed by a call that reuses the buffer variable for its
        # result then read back a mismatch that was never a kernel fact.
        self.p = prog.clone() if hasattr(prog, "clone") \
            else copy.deepcopy(prog)
        # The untouched starting tree. The oracle's shadow replay needs it:
        # after an L2 divergence the replayed tree (.t) is fiction, and the
        # shadow rebuilds from here using the kernel's own answers.
        self.base = base.copy() if base is not None else Tree()
        self.t = base.copy() if base is not None else Tree()
        # Variable index -> Fd. Only variables the program *opened* land here,
        # which is what lets the model say EBADF for a use-after-close.
        self.fds: dict[int, Fd] = {}
        # Descriptor numbers -> Fd, mirroring the kernel's table: the guest
        # inherits 0/1/2 for its console and open(2) allocates the lowest
        # free number. A literal fd argument (`close(0)`, `ftruncate(0,
        # 8192)`) resolves through here; before this table existed the model
        # answered EBADF for every one of them while the kernel answered
        # with the console's own behaviour.
        # Each console descriptor carries its own number: dup2/dup3 compare
        # the source against the requested target, and a -1 placeholder there
        # made dup3(0, 0) look like a valid call.
        self.by_num: dict[int, Fd] = {
            i: Fd("char", None, 0, 0, num=i) for i in range(3)}
        # (real, effective, saved). The guest starts as root, so (0,0,0).
        self.ids = (0, 0, 0)
        self.gids = (0, 0, 0)
        self.uid = 0
        self.notes: list[str] = []
        # The mount point the program mounted at, from the mount call. The
        # tree is keyed relative to it, so `_abs` strips the prefix.
        self.mount_point: str = ""
        # MS_RDONLY on the mount: a write answers EROFS.
        self.read_only: bool = False
        # Whether a mount already happened in this program, so a second
        # mount is not mistaken for the entry mount.
        self.mounted_once: bool = False
        # What this filesystem can represent. A handler that assumes a
        # symlink, a mode bit or an xattr on a volume that has none predicts
        # success where the guest answers EINVAL -- every such program would
        # be a phantom finding. The default is ext2's full set.
        from oracle import caps as _caps
        self.caps = _caps.EXT2 if caps is None else caps
        # The two-state (memory vs disk) view a power cut is judged against.
        # It starts as a copy of the base tree: before the program runs, the
        # disk and memory agree. See CrashState for what is and is not
        # modelled.
        self.crash = CrashState(self.t)
    def _write_errno(self) -> int:
        """EROFS when the volume was mounted read-only, else 0."""
        from oracle.model.errors import E_ROFS
        return E_ROFS if self.read_only else 0

    def _no_cap(self, bit: int, errno: int | None = None) -> int:
        """The errno to answer when this filesystem cannot do the operation.

        0 when it can. The errno is the guest's own, measured: exFAT
        answers EINVAL for a symlink, a FIFO and a hard link, but
        EOPNOTSUPP for an extended attribute -- a known thing the volume
        declines to store rather than an operation it cannot represent --
        which is why the caller names the errno instead of this function
        picking one.
        """
        from oracle.model.errors import E_INVAL
        if self.caps & bit:
            return 0
        return E_INVAL if errno is None else errno

    def _alloc_fd(self, var_index: int | None, fd: Fd,
                  num: int | None = None) -> None:
        """Record a descriptor under the kernel's number.

        The kernel hands out the lowest free number, and the program's later
        literal references have to land on the same descriptor the kernel
        keeps, so the number is allocated here rather than assumed. dup2/dup3
        name the target explicitly, which is what `num` is for; those calls
        replace whatever was there.
        """
        if num is None:
            num = 0
            while num in self.by_num:
                num += 1
        else:
            self.by_num.pop(num, None)
        fd.num = num
        self.by_num[num] = fd
        if var_index is not None:
            self.fds[var_index] = fd
            # The guest's executor writes the returned number into the
            # variable's slot -- that is how the program's later literal
            # references reach the same descriptor. The model mirrors it, or
            # its own literal lookups would see zero forever.
            vs = self.p.variables
            if 0 <= var_index < len(vs):
                self._write_var(vs[var_index],
                                num.to_bytes(8, "little"))
    def _write_var(self, v, raw: bytes) -> None:
        """Write a variable's bytes.

        The guest's executor writes a call's return value into the variable
        the call records it in, so the model writes it there too: a later
        call has to read the *result* of the earlier one rather than the
        program's initial bytes.  The shadow replay keeps its own descriptor
        table and reads the program's bytes for flags and lengths, so the
        write does not change what it sees.
        """
        v.value = raw
    def _drop_fd(self, fd: Fd) -> None:
        for i, f in list(self.fds.items()):
            if f is fd:
                del self.fds[i]
        for n, f in list(self.by_num.items()):
            if f is fd:
                del self.by_num[n]
    @property
    def euid(self):
        return self.ids[1]
    @property
    def egid(self):
        return self.gids[1]
    def _arg(self, a, fd=False):
        """Resolve one argument to (kind, payload).

        kind is "lit", "fd", "path" or "buf". A variable that the program has
        an open descriptor for is a descriptor; a STRING variable is a path;
        a buffer type is a buffer; anything else is the integer it holds. This
        mirrors the generator's convention that descriptor arguments are always
        variable references into the active set.

        A literal is decoded to a signed integer here, once, rather than at
        each call site. It travels as a raw 64-bit word and a negative
        argument -- AT_FDCWD above all -- arrives as its two's complement, so
        a reader that forgets to decode compares it against every errno and
        every sentinel and matches nothing. That failure is quiet: the call
        comes back EBADF and the program looks like it merely used bad
        descriptors.

        `fd=True` marks a descriptor position: a literal there names the
        kernel's descriptor table (stdio is 0-2, opens fill upward) and
        resolves through it. Everywhere else a literal stays a literal --
        `flags=0` is the number zero, not file descriptor zero, and letting
        descriptor numbers answer integer positions is exactly what this
        parameter exists to prevent.
        """
        if fd:
            if not a.is_variable:
                f = self.by_num.get(_fd_num(a.value))
                if f is not None:
                    return ("fd", f)
            else:
                f = self.fds.get(a.index)
                if f is not None:
                    return ("fd", f)
                # A mutated variable the program never opened is still an
                # address: the executor hands the kernel the number in the
                # variable's bytes, and the kernel answers for that
                # descriptor (ftruncate:9:22, fsync:9:22 -- model EBADF,
                # kernel EINVAL on a live descriptor). Resolve the number
                # the same way or every such call is a manufactured EBADF.
                if 0 <= a.index < len(self.p.variables):
                    f = self.by_num.get(_fd_num(self._var_int(self.p.variables[a.index])))
                    if f is not None:
                        return ("fd", f)
        if not a.is_variable:
            return ("lit", _s64(a.value))
        i = a.index
        fd = self.fds.get(i)
        if fd is not None:
            return ("fd", fd)
        vs = self.p.variables
        if 0 <= i < len(vs):
            v = vs[i]
            if v.type == STRING:
                return ("path", v.as_str() or "")
            if v.type in (PUCHAR, PVOID):
                return ("buf", None)
            return ("lit", self._var_int(v))
        return ("lit", 0)

    def _var_bytes(self, a) -> bytes:
        """The raw contents of the variable an argument points at.

        An argument that names a variable is not a value, it is an address:
        the guest passes a pointer into the program's variable area and the
        kernel then reads whatever interpretation the argument's position
        calls for -- an integer, or a C string. The declared type is only a
        hint the generator used when it wrote the variable, and mutation
        rewrites the bytes without updating it, so the bytes are the only
        thing both ends can agree on.
        """
        vs = self.p.variables
        i = a.index
        return bytes(vs[i].value or b"") if 0 <= i < len(vs) else b""
    def _var_int(self, v) -> int:
        """The integer a variable holds, decoded from its bytes.

        `Variable.as_int` decodes only LONG variables and answers 0 for every
        other type, which is defensible for a well-formed program and wrong
        for a mutated one. Argument mutation rewrites a variable's *contents*
        without touching its type tag, so an INT variable ends up holding the
        bytes of a string. The guest does not consult the tag -- it reads the
        register-width integer out of the buffer -- so the model has to read
        the bytes too.

        The difference is not academic. `openat` drew its flags word from such
        a variable holding "user.z61cw3am", which as a little-endian integer is
        0x72657375 after the syscall's int truncation. The model saw flags=0,
        opened "f2" as a plain read and predicted success, while the guest
        opened it as a directory request and answered ENOTDIR. Every such call
        was reported as a filesystem divergence with the model, not the guest,
        at fault.

        Zero-extending a short buffer rather than reading past its end is
        deliberate: the guest would in fact read the following bytes of the
        blob, but those are program layout the model has no business
        depending on, and a variable's declared size is the only honest
        bound available here.
        """
        raw = bytes(v.value or b"")[:8]
        if not raw:
            return 0
        return int.from_bytes(raw, "little", signed=True)
    def _int(self, a):
        # An argument naming a variable carries its value in the bytes, not in
        # the type tag: see `_var_bytes`. Resolving it here rather than in
        # `_arg` keeps `_arg`'s "lit" kind meaning "a literal really was
        # written", which is what `_str` needs in order to tell a bad pointer
        # from a variable holding text.
        if a.is_variable and a.index not in self.fds:
            return self._var_int(self.p.variables[a.index]) \
                if 0 <= a.index < len(self.p.variables) else 0
        k, v = self._arg(a)
        if k == "lit":
            return v
        if k == "fd":
            return -1
        return 0
    def _dirfd_path(self, a):
        """(base directory, errno) for an `*at`-style dirfd argument.

        E_OK means the pair is usable; a base of None then means the mount
        root, i.e. AT_FDCWD. The errno cases are ones the kernel decides
        before it looks at the path at all, so they have to be reported rather
        than folded into a lookup: a dirfd the model has no descriptor for is
        EBADF, and a descriptor onto a regular file is ENOTDIR.
        """
        k, v = self._arg(a, fd=True)
        if k == "fd":
            return (None, E_NOTDIR) if v.kind != "dir" else (v.path, E_OK)
        if k == "lit" and v == AT_FDCWD:
            return None, E_OK
        # A literal descriptor number, or a variable the program never opened.
        # Neither is AT_FDCWD and neither is a directory.
        return None, E_BADF
    def _abs(self, dirfd_arg, path: str) -> str:
        """Absolute form of an `*at`-style path: dirfd supplies the base.

        Only for syscalls that actually take a dirfd. `setxattr(path, ...)`
        has no dirfd and its first argument is the path itself -- resolving it
        through here made the model look up an xattr *name* as a path and
        answer ENOENT for every xattr op on every filesystem, which is
        exactly how the whole xattr vocabulary gets written off as dead.

        Raises `_FdFault` when the dirfd is unusable, which is a far better
        answer than the `"?"` placeholder this used to splice in as a path
        component: "?/d1/sub/c" names a directory that does not exist, so
        every such call came back ENOENT and the operand looked like a dead
        path rather than a stale descriptor.
        """
        err = self._empty_path_errno(path)
        if err:
            raise _FdFault(err)
        err = self._dotdot_errno(path)
        if err:
            raise _FdFault(err)
        if path.startswith("/"):
            # An absolute path is resolved from the mount root and the dirfd
            # is never consulted -- not even for validity.
            p = join(base="", path=path)
            # The tree is keyed relative to the mount point, so `/mnt/d1/x`
            # and `d1/x` name the same node. Without this the absolute form
            # became `mnt/d1/x`, which the tree never has, and the model
            # answered ENOENT where the guest opened the file -- measured on
            # exFAT, whose corpus has to name absolute paths (relative
            # resolution answers ENOENT there, a kernel bug of its own).
            return self._strip_mount(p)
        base, err = self._dirfd_path(dirfd_arg)
        if err:
            raise _FdFault(err)
        if base is None:
            return join(base="", path=path)
        return join(base=base, path=path)

    def _empty_path_errno(self, path: str) -> int:
        """ENOENT for an empty path name.

        An empty name is not the current directory and not the mount root:
        it is no name at all, and the kernel answers ENOENT for it. The
        model used to canonicalise it to the mount root and predict
        success, so `stat("")` came back 0 while the guest answered
        ENOENT.

        Measured on Linux 5.15, across eleven path-taking calls -- stat,
        access, getxattr, mkdirat, unlinkat, readlinkat, utimensat,
        truncate, chdir, statx and symlinkat -- the answer is ENOENT for
        all of them, and it comes *before* the dirfd is consulted:
        `openat(99, "")` is ENOENT, not EBADF.

        Two calls are the exceptions, and both are because they never
        resolve a name at all: `fstatat` and `statx` with AT_EMPTY_PATH
        operate on the descriptor itself and answer 0. The flag is
        handled by the callers, which check it before they get here.
        """
        return E_NOENT if path == "" else E_OK
    def _dotdot_errno(self, path: str) -> int:
        """The errno a left-to-right walk of `path` produces at its '..'.

        canon() collapses '..' lexically, but Linux resolves components in
        order and every name before a '..' must exist and be a directory:
        the depth campaign's live run threw mkdirat('d1/a/../b') at a tree
        with no d1/a and the kernel answered ENOENT while the lexical
        collapse created d1/b. A component that exists but is not a
        directory is ENOTDIR, the same answer the walk itself would give.
        Paths without '..' -- the common case -- are E_OK.

        A symlink in the middle of the walk is followed, as the kernel
        follows it: the `..` applies to the directory the link named, not
        to the link. Measured on Linux 5.15, with `d1/link -> d2/sub`:

            mkdirat(rfd, "d1/link/../b") -> 0, creates d2/b

        The walk stopped at the link and called it ENOTDIR, which is what
        the old code answered.
        """
        if ".." not in path.split("/"):
            return E_OK
        # The components still to walk, and the directory they hang off.
        # A symlink's target goes back on the front of the list, so the walk
        # that follows it is the same walk.
        #
        # A component has to exist only when something follows it: the name
        # being created is allowed to be absent, which is the whole point of
        # mkdirat.
        pending = [c for c in norm(path).split("/") if c and c != "."]
        base = ""
        seen, hops = set(), 0
        while pending:
            part = pending.pop(0)
            is_last = not pending
            if part == "..":
                if not base:
                    continue          # '..' at the mount root stays at the root
                node = self.t.nodes.get(base)
                if node is None:
                    return E_NOENT
                if node["type"] != "dir":
                    return E_NOTDIR
                base = self.t.parent_of(base)
                continue
            cur = f"{base}/{part}" if base else part
            node = self.t.nodes.get(cur)
            if node is None:
                if is_last:
                    break             # the name being created need not exist
                return E_NOENT
            if node["type"] != "symlink":
                base = cur
                continue
            if cur in seen or hops >= MAX_SYMLINK_HOPS:
                return E_LOOP
            seen.add(cur)
            hops += 1
            target = node.get("target") or ""
            if target.startswith("/"):
                base = ""
            tparts = [c for c in norm(target).split("/") if c]
            # The target replaces the components that were pending.
            pending = tparts + pending
        return E_OK
    def _strip_mount(self, p: str) -> str:
        """Drop the mount point from a canonical path.

        The tree is keyed relative to the mount point, so `/mnt/d1/x` and
        `d1/x` name the same node. Every entry point that canonicalises a
        path has to run through here: the `*at` form (`_abs`) and the plain
        form (`_path_of`) both did, or the model answered ENOENT for one
        spelling and found the file for the other.
        """
        mp = self.mount_point
        if mp and (p == mp or p.startswith(mp + "/")):
            return p[len(mp):].lstrip("/")
        return p

    def _path_of(self, arg) -> str:
        """The path a non-`*at` syscall names, as an absolute tree key."""
        path = self._str(arg)
        err = self._empty_path_errno(path)
        if err:
            raise _FdFault(err)
        return self._strip_mount(canon(path))
    def _parent(self, path, check_perm=True):
        """(errno, parent node) for creating/removing an entry at `path`.

        `check_perm=False` stops after the lookup and the type test, which is
        what the kernel does: resolving a name for creation does not consult
        the parent's permission bits, because nothing has been created yet.
        The write check belongs to the create step, and it runs *after* the
        kernel has already established that the name is free. Callers that
        create therefore resolve with `check_perm=False`, test existence, and
        only then call `_parent_writable`.
        """
        # The search permission on the directories on the way here is
        # checked before the parent is even looked up. The kernel walks the
        # path left to right and checks the execute bit on every directory
        # it reaches; a missing parent does not stop that walk, so an
        # unsearchable ancestor answers EACCES even when the name below it
        # is not there at all.
        #
        # Measured on Linux 5.15, as a user who does not own the directory
        # ("/tmp/udA" is mode 0750 and owned by root):
        #
        #   unlinkat("/tmp/udA/missing/file") -> EACCES (13)
        #   unlinkat("/tmp/udA/file")         -> EACCES (13)
        e = self._searchable(path)
        if e:
            return e, None
        par = self.t.parent_of(path)
        node = self.t.nodes.get(par)
        if node is None:
            return E_NOENT, None
        if node["type"] != "dir":
            return E_NOTDIR, None
        if check_perm and not self._parent_writable(node):
            return E_ACCES, None
        return E_OK, node
    def _parent_writable(self, node) -> bool:
        """Whether `node` may be searched and added to by this process."""
        return self.can(node, "x") and self.can(node, "w")

    def can(self, node, bit: str) -> bool:
        """The POSIX mode-bit check for this process's credentials.

        The caller's group is part of the answer, so every check goes
        through here rather than through `perms.can` directly: the group
        class is consulted when the caller is not the owner but is in the
        file's group.

        A filesystem without mode bits (exFAT) allows everything: there is
        nothing to check, and the guest's kernel agrees -- measured, an
        unprivileged `unlinkat` of another user's file on an exFAT volume
        succeeds. This is the single entry point for the check, so one gate
        here covers every handler that asks.
        """
        from oracle import caps as C
        if not self.caps & C.PERMS:
            return True
        return can(self.uid, node, bit, self.egid)
    def _searchable(self, p) -> int:
        """EACCES if any directory on the way to `p` cannot be searched.

        Resolution consumes interior components one at a time, and each one
        needs execute permission on the directory being entered -- not just
        the last. Checking only the final parent made "lost+found/s0" (a
        mode-0700 root directory, reached after setresuid(1000)) resolve
        cleanly to a missing name, so the model answered ENOENT where the
        kernel answers EACCES. Measured against Linux: creating a file inside
        a directory without the x bit fails with EACCES even when the caller
        owns that directory and the leaf does not exist.

        The root is exempt, as it is in the kernel.
        """
        cur = canon(p)
        while cur not in ("", "/"):
            par = self.t.parent_of(cur)
            node = self.t.nodes.get(par)
            if node is not None:
                if node["type"] != "dir":
                    break             # the walk stops at a non-dir
                if not self.can(node, "x"):
                    return E_ACCES
            # A missing component does NOT end the walk. The kernel checks
            # the search permission on every directory it *reaches*, and it
            # reaches the ones above the missing one before it discovers
            # that the missing one is missing.
            #
            # Measured on Linux 5.15, as a user who does not own the
            # directory:
            #
            #   unlinkat("/tmp/udA/missing/file") -> EACCES (13)
            #   unlinkat("/tmp/udA/file")         -> EACCES (13)
            #
            # "/tmp/udA" is mode 0750 and owned by root. The walk stopped
            # at the missing "missing" component and the model answered
            # ENOENT where the kernel answers EACCES -- the campaign's
            # unlinkat:2:13 finding.
            cur = par
        return E_OK
    def _lookup(self, path, follow_final=True):
        """Resolve like the kernel: (errno, node, final path)."""
        p = self.t.final_path(join(base="", path=path), follow_final)
        e = self._searchable(p)
        if e:
            return e, None, p
        node, e = self.t.resolve(p, follow_final)
        if e:
            return e, None, p
        par = self.t.parent_of(p)
        pnode = self.t.nodes.get(par)
        if pnode is None:
            return E_NOENT, None, p
        if pnode["type"] != "dir":
            return E_NOTDIR, None, p
        if not self.can(pnode, "x"):
            return E_ACCES, None, p
        return E_OK, node, p
    def _check_name(self, path) -> int:
        # Only the *final* component is subject to the name limit. Checking
        # every component rejected paths the kernel resolves fine, because
        # resolution consumes interior components before the name check ever
        # runs -- and "d1/<300 chars>/f" is ENAMETOOLONG, not ENOENT.
        name = self.t.name_of(path)
        if name in ("", ".", ".."):
            # canon resolves "." and ".." away, so a name that is still one of
            # them means the path was nothing but dots or ended in a slash:
            # either way there is no name to act on, and that is EINVAL.
            return E_INVAL
        if len(name.encode()) > NAME_MAX:
            return E_NAMETOOLONG
        return E_OK
    def fingerprint(self) -> tuple:
        """Everything about the modelled state that a later call can read.

        Used to tell a state-changing syscall from a pure query. It matters
        because a divergence on a query is a local fact -- report it and keep
        going -- while a divergence on a syscall that moved the tree or the
        descriptor table has desynchronised the model from the kernel, and
        every prediction after it is then arithmetic on a fiction. Reporting
        those as findings is how an oracle manufactures bugs.
        """
        return (tuple(sorted((k, n["type"], n["mode"], n["uid"], n["size"],
                              n.get("nlink", 1))
                             for k, n in self.t.nodes.items())),
                tuple(sorted((i, f.kind, f.path, f.flags, f.pos)
                             for i, f in self.fds.items())),
                self.ids, self.gids)
    def replay(self) -> Replay:
        expects, enabled, stateful, mutating = [], [], [], []
        euids = []          # euid BEFORE each op
        for sc in self.p.syscalls:
            before = self.fingerprint()
            euids.append(self.euid)
            # The call's character, independent of what either side did with
            # it: a `mkdirat` that diverges may have created a directory on
            # one side and not the other, and every later prediction is then
            # arithmetic on a fiction.
            mutating.append(is_mutating(sc.name))
            handler = getattr(self, "sc_" + sc.name, None)
            if handler is None:
                # No semantics encoded. Report success and mark the op
                # unmodelled so the oracle does not judge it.
                expects.append(E_OK)
                enabled.append(False)
                stateful.append(False)
                self.notes.append(f"{sc.name}: no model")
                continue
            try:
                err = int(handler(sc))
                expects.append(err)
                enabled.append(True)
            except _FdFault as fault:
                # The kernel answers EBADF/ENOTDIR on the dirfd before it
                # looks at the path, and so does the model.
                err = fault.errno
                expects.append(err)
                enabled.append(True)
            except Exception as exc:            # a model bug, not a kernel bug
                err = E_OK
                expects.append(E_OK)
                enabled.append(False)
                self.notes.append(f"{sc.name}: model error {exc!r}")
            # The guest's executor writes the raw return value into the
            # variable the call records it in: the descriptor number on
            # success, the negative errno on failure. The model has to
            # mirror that, or a later call reads a stale value out of the
            # variable and the model answers for a descriptor the guest
            # never had. Measured on Linux: a failed openat leaves -14 in
            # the variable, and a fallocate on that variable is EBADF --
            # not ENODEV, which is what the model answered when it read
            # the variable's initial zero instead.
            self._write_ret(sc, err)
            stateful.append(self.fingerprint() != before)
        return Replay(expects=expects, final_tree=self.t.nodes,
                      base=self.base,
                      notes=self.notes, enabled=enabled, stateful=stateful,
                      crash=self.crash, euid_timeline=euids,
                      mutating=mutating)

    def _write_ret(self, sc, err: int) -> None:
        """Write a call's return value into the variable it records it in."""
        idx = sc.ret_index
        if idx is None or idx < 0:
            return
        vs = self.p.variables
        if not (0 <= idx < len(vs)):
            return
        # A successful call that allocated a descriptor has already written
        # the descriptor number into the variable; a failure writes the
        # *negative* errno, which is what the guest's executor leaves
        # behind -- the raw return value of the syscall, -14 for a failed
        # openat.  The sign matters: a later call reads the variable as a
        # descriptor number, and 14 is a valid one while -14 is not.
        if err == E_OK and idx in self.fds:
            return
        self._write_var(vs[idx],
                        (-err).to_bytes(8, "little", signed=True))
    def _args(self, sc):
        return [self._arg(a) for a in sc.args]
    def _a(self, sc, i, default=0):
        return sc.args[i] if i < len(sc.args) else Arg_lit(default)

    def _buf_fault(self, a) -> int:
        """The errno a call that writes into `a` gives for the address.

        A buffer argument is a pointer, and the kernel writes through it. A
        *literal* in that position is an address nothing is mapped at, so
        the write faults and the call answers EFAULT. The model used to
        ignore the pointer entirely and predict success -- `statx` with a
        buffer of -7 came back 0 while the guest answered EFAULT, and the
        oracle filed the difference as a filesystem divergence.

        The rule is not "every literal is a fault". What decides it is
        whether the kernel actually writes to the buffer at all, and the
        measured answers on Linux 5.15 separate the calls cleanly:

        * EFAULT: stat, lstat, fstat, fstatat, statfs, fstatfs, statx,
          read, write, pread64, pwrite64, readv, writev, getdents,
          getdents64, getxattr, fgetxattr, lgetxattr, listxattr,
          llistxattr, flistxattr, readlink (on a symlink).
        * No fault: fcntl (its argument is an int, not a pointer),
          getxattr/listxattr when the attribute does not exist (the
          kernel answers ENODATA before it copies anything), readlink on
          a regular file (EINVAL first -- it is not a symlink).

        So the buffer is only consulted where the kernel writes to it, and
        the two calls whose argument is *not* a pointer are excluded by
        name.
        """
        if a.is_variable:
            return E_OK
        # A literal that is zero is NULL. Linux faults on NULL too.
        return E_FAULT

    def _check_buf(self, sc, i) -> int:
        """EFAULT if the buffer argument at position `i` is an unmapped address."""
        return self._buf_fault(self._a(sc, i))
    def _str(self, a) -> str:
        """A path or name argument, as the string the kernel would read.

        A literal in one of these positions is not a path -- it is an address,
        and one nothing is mapped at, because argument mutation drops integers
        into every slot equally. Linux copies the C string out of user space
        before it resolves anything and faults on the copy, so the answer is
        EFAULT. The model used to stringify the integer instead and look it
        up, which is how `utimensat` with `path = 4` came back ENOENT for `/4`
        and was reported as a filesystem divergence: the guest was right and
        the model was inventing a missing file. Zero was worse still -- it
        stringified to "", which resolved as the cwd, so the model predicted
        *success* for every NULL-path call.

        Measured on the reference host (Linux 5.15, glibc wrappers so the
        syscall numbers cannot be wrong), for a bogus non-NULL address and for
        NULL alike, across fifteen path-taking calls:

            openat  statx  getxattr  lgetxattr  access  truncate  chdir
            mkdirat  unlinkat  symlink  rename  link  linkat  readlinkat
                                            -> EFAULT

        Exactly one call disagrees, and only for NULL: `utimensat` rejects
        the empty name instead of copying it, so it answers EINVAL. An
        earlier reading that made `readlink` the second exception was wrong
        -- `readlink(NULL, buf, 64)` is EFAULT; the EINVAL in the first probe
        came from the NULL *buffer*, a different argument, and the guard it
        prompted would have turned a correct prediction into a false finding.
        That guard lives in `sc_utimensat`, since `_str` cannot see which call
        is asking.

        Raising rather than returning an errno keeps this in one place: all 22
        path/name call sites funnel through here, and the replay driver already
        turns `_FdFault` into a prediction.
        """
        # A variable here is an address, and the guest dereferences it, so the
        # string is whatever the buffer holds -- not "". That distinction was
        # worth a whole finding class: `openat`'s pathname came from an INT
        # variable holding "f2", so it used to resolve as the cwd, the model
        # predicted success on a path the guest opened as a directory request,
        # and the mismatch was filed as a filesystem divergence.
        if a.is_variable and a.index not in self.fds:
            raw = self._var_bytes(a).split(b"\0", 1)[0]
            return raw.decode("utf-8", "replace")
        k, v = self._arg(a)
        if k == "path":
            return v
        if k == "lit":
            raise _FdFault(E_FAULT)
        return ""
    def _repath_fds(self, old, new):
        for fd in self.fds.values():
            if fd.path == old:
                fd.path = new
            elif fd.path.startswith(old.rstrip("/") + "/"):
                fd.path = new + fd.path[len(old):]

