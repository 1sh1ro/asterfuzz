"""Program generation and mutation, Hydra-style.

A test case is a mounted image plus a sequence of syscalls run against it, so
everything here operates on a `Program`: a variable table and a syscall list.
Nothing here knows the expected answer -- that lives in `oracle/model/` and is
computed by replaying the finished program.

Three mutation classes, drawn separately with their own weights, because they
reach genuinely different kernel code:

  SEQUENCE   add / delete / split / duplicate / reorder / truncate
             changes *how far* the program gets and in what order. This is
             the class that reaches stateful bugs: a chmod after a chown, an
             unlink after an open, a write after a truncate.
  ARGUMENT   re-draw one argument from its per-argument model
             changes *what* a syscall operates on while the shape stays put.
  ROLE       insert a setresuid/setresgid
             changes who is asking, which is the precondition for most
             permission bugs and is not reachable by mutating anything else.

Hydra's upstream mutator has only MUTATE (havoc one argument) and GENERATE
(append 2-32 fresh syscalls) -- no delete, no split, no reorder. Those are
the operators that turn a one-op sequence into a stateful one, and they are
cheap here because the seed is already a parsed program rather than a byte
blob.

Weights are deliberately not uniform. See `W_*` for why each is what it is.
"""

import random

from oracle import operators as ops_mod
from oracle import syscalls as S
from oracle.syscalls import EXCLUSIVE_TABLES
from oracle.program import (Arg, Program, Syscall, LONG, STRING, PUCHAR,
                      FD_FILE, FD_DIR, FD_NONE,
                      FO_FILE, FO_DIR, FO_SYMLINK, FO_FIFO)

# --- mutation weights --------------------------------------------------------
# Not tuned by search, argued from what each class is worth:

# Sequence structure. Add reaches deeper -- a program that runs 20 syscalls
# deep reaches far more kernel code than one that runs 8 -- but add and
# delete have to be *balanced per call*, not per operator, or the length
# drifts upward every generation until it pins at MAX_SYSCALLS. Hydra's
# mutator drops each inherited op with 10% probability and appends 2-6, so
# its expected length change is -0.1n + 4 and the lineage settles around
# n ~ 40 without any minimization. We do the same with a smaller target:
# one add appends 1-6 calls, one delete removes 15% of the program (at
# least one), and the two classes have equal weight. Measured with the real
# mutator (#74): a lineage from 8 calls reached the 96 ceiling by
# generation 5 under the old weights; under these it settles around 27
# with p90 ~ 41 and never reaches the ceiling.
W_ADD, W_DELETE, W_SPLIT = 24, 24, 12

# Duplicate and reorder are cheap ways to get a different interleaving of the
# same operations. Reorder in particular is the only operator that can produce
# "chown then chmod" out of "chmod then chown" without changing the op set,
# and the two orders are not equivalent.
W_DUP, W_REORDER = 8, 8

# Argument. One argument per mutation, the Hydra rule: a two-argument havoc
# throws away the first draw and costs reach. Broken into within-range and
# arbitrary draws (see `havoc_arg`) so the caller can bias toward values that
# stay meaningful.
W_ARG = 55
ARG_WITHIN_RANGE_P = 0.75

# Role. Weighted up from Hydra's near-zero because role switching is what
# puts a real process behind a filesystem operation, and the confirmed bugs
# in this run are all permission bugs rather than parsing bugs. Still
# bounded: too much and every program spends its budget as uid 1000
# immediately and never reaches the interesting root-only paths.
W_ROLE = 12

# Bounds on program length. The executor maps buffers per pointer-typed
# variable, so a program with hundreds of distinct path variables costs real
# guest memory; and the wire format is read into a 256 KB buffer.
MAX_SYSCALLS = 48
# Share of the program one delete removes (#74). 0.15 with W_DELETE == W_ADD
# and add batches of 1-6 gives an equilibrium near 27 calls.
DELETE_FRACTION = 0.15
MIN_SYSCALLS = 4

# How often a program that already holds a descriptor opens another one, and
# the ceiling it stops at. Hydra opens once at the head and then reuses that
# single descriptor for the rest of the program; on Asterinas that works
# because ext2 is forgiving, but it makes the errno histogram collapse onto
# EBADF the moment one random `close` lands -- a third of a 40-call program
# then predicts EBADF and executes a no-op. Interleaving opens keeps a live
# descriptor in front of most of the program and, more usefully, gives the
# model a descriptor table with entries to confuse.
P_REOPEN = 0.22
MAX_LIVE_FDS = 6

# O_CREAT / O_EXCL / O_NONBLOCK, needed where the flags word and the path
# have to agree (see Generator._reconcile_openat).
O_CREAT, O_EXCL, O_NONBLOCK = 0o100, 0o200, 0o4000

# Path generation. Hydra's is a flat pool of names under one prefix; the depth
# and the reuse of existing prefixes here mean generated paths land in
# directories earlier ops created, which is what makes an openat deep in a
# program find something.
NAME_POOL = ["a", "b", "c", "d", "e", "f", "g", "h", "x", "y", "z",
             "file", "dir", "root", "tmp", "lost", "deep", "link", "node",
             "f0", "f1", "f2", "s0", "s1", "n" * 40, "n" * 250, "n" * 300,
             ".", "..", ".hidden"]
# Names that are outright illegal or degenerate, kept because they are cheap
# and they exercise the validator: "." and ".." are resolved before the
# filesystem sees them, "" is ENOENT, "//" collapses, an over-long name is
# ENAMETOOLONG and one with a slash is silently two components.
EDGE_NAMES = ["", ".", "..", "/", "//", "a//b", "./a", "../a", "a/../b",
              "n" * 256, "n" * 4096, " ", "\t", "a b", "-", "~", "#x"]
MAX_DEPTH = 6

# Tables whose values are exclusive choices rather than independent flags.
# Drawing a subset of `WHENCE` gives SEEK_SET|SEEK_HOLE = 4, which is not a
# whence at all -- EINVAL in the argument parser, before the filesystem is
# consulted. Same for an access mode and for the xattr flags. Bitwise-or over
# these is a bug that looks like a generator that "isn't finding anything".

# Tables whose entries are complete values. One is drawn verbatim; a subset
# draw over F_GETLK|F_SETLK produces a number that is no fcntl command, and
# a bit-gate would drop every composite value (SEEK_DATA, F_SETLK).
VALUE_TABLES = S.VALUE_TABLES


def _rand_name(rng: random.Random) -> str:
    """One path component: usually something legal, occasionally an edge."""
    if rng.random() < 0.12:
        return rng.choice(EDGE_NAMES)
    return rng.choice(NAME_POOL)


class Generator:
    """Builds programs against a starting image, and mutates them.

    `tree` is the set of relative paths the image already holds (from
    model.tree_from_image, rooted at ""), so generation can create inside
    directories that exist rather than only at the root.
    """

    def __init__(self, rng: random.Random, base_paths=None, base_kinds=None,
                 operators=None):
        self.rng = rng
        self.base_paths = list(base_paths or ["", "lost+found"])
        # path -> FO_* for what the image actually holds, when the caller
        # parsed it. See _image_objects for why the fallback is worse.
        self.base_kinds = dict(base_kinds or {})
        # Read once, here. ci/operators.json is the only channel through which
        # a reading of the kernel reaches this loop, and a file read inside a
        # mutation would be the one thing that made the hot loop slow. Passing
        # None loads the committed file; pass Operators() to run deliberately
        # blind to it, which is what the A/B comparison wants.
        self.operators = ops_mod.load() if operators is None else operators

    # --- path pool -----------------------------------------------------------
    def _known_paths(self, p: Program):
        """Every path the program can name: from the image plus what the
        program's own file objects and mutations introduced."""
        out = set(self.base_paths)
        for fo in p.file_objects:
            out.add(fo.rel_path.lstrip("/"))
        for idx, path in p.var_paths.items():
            if isinstance(path, str):
                out.add(path.lstrip("/"))
        return sorted(x for x in out if x != "")

    def _existing_paths(self, p: Program):
        """Names the generator believes exist in the filesystem.

        Narrower than `_known_paths`, and deliberately so: that one also counts
        every string variable the program happens to hold, and a program that
        has just minted a fresh name for an `openat` holds it as a variable.
        Asking `_known_paths` whether that name exists answers yes, and the
        reconcile pass then concludes the open needs no O_CREAT.
        """
        out = {b for b in self.base_paths}
        out |= {fo.rel_path.lstrip("/") for fo in p.file_objects}
        return out

    def _known_dirs(self, p: Program):
        """Paths that are known *directories*, so a new name can be placed
        inside one.

        Only directories qualify. Appending a name to a file gives ENOENT with
        ENOTDIR behind it, and drawing from files was the single largest
        source of dead ops before this was split out: a generated path whose
        parent never existed makes every syscall that names it an instant
        ENOENT, and a program where 90% of ops fail at the first path
        component reaches almost nothing.
        """
        dirs = set()
        for path in self.base_paths:
            parts = path.strip("/").split("/")
            for i in range(1, len(parts) + 1):
                sub = "/".join(parts[:i])
                if any(q.startswith(sub + "/") for q in self.base_paths):
                    dirs.add(sub)
        dirs |= {fo.rel_path.strip("/") for fo in p.file_objects
                 if fo.type == FO_DIR}
        return sorted(dirs)

    def _rand_path(self, p: Program, must_not_exist=False):
        """Draw a relative path whose parent directory really exists.

        Half the time it lands in a directory the image already has, and half
        at the root, but in both cases the parent is known to be a directory
        -- so the op is testing the operation rather than failing on a lookup
        that never had a chance.
        """
        rng = self.rng
        dirs = self._known_dirs(p)
        base = rng.choice(dirs) if dirs and rng.random() < 0.75 else ""
        name = _rand_name(rng)
        path = f"{base}/{name}" if base else name
        existing = self._known_paths(p)
        if not must_not_exist and path in existing and rng.random() < 0.8:
            # Colliding with an existing name is a real and useful case
            # (EEXIST on mkdir, truncation on open) but it should be a
            # minority, or most of the program is spent re-opening f1.
            path = f"{base}/{_rand_name(rng)}" if base else _rand_name(rng)
        return path or "n"

    # --- argument construction ----------------------------------------------
    def _fd_arg(self, p: Program, kind, before=None):
        """A descriptor argument: always a variable reference.

        Hydra's rule, and the reason the model can keep a descriptor table --
        a raw integer would be indistinguishable from any other literal, so
        there would be nothing to track between one syscall and the next.

        `before` is the position in the program the argument is being built
        for. Without it the choice is drawn from the descriptors the program
        ends up with, which for a call in the middle means a descriptor it
        opens dozens of calls later -- a reference to something that does not
        exist yet at the point the call runs. With it, only the descriptors
        open *before* that position are eligible.
        """
        cands = p.fds(kind) if kind != FD_NONE else p.any_fds()
        if before is not None:
            live = self._fds_open_at(p, before)
            cands = [c for c in cands if c[0] in live]
        if not cands:
            return None, None
        var_index, path, k = self.rng.choice(cands)
        return Arg.var(var_index), (var_index, path, k)

    def _fds_open_at(self, p: Program, pos: int):
        """The descriptor variables open right before call `pos`.

        Replaying the prefix is the honest way to answer this: the program's
        own calls say which descriptors exist at which point, and the only
        way to know is to walk them. The walk is O(n) with n bounded by
        MAX_SYSCALLS and keeps no state, which is the same thing the oracle's
        fd table does.
        """
        live = set()
        for sc in p.syscalls[:pos]:
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            if sc.ret_index >= 0 and spec.ret in ("fd_any", "fd_file",
                                                  "fd_dir"):
                live.add(sc.ret_index)
            elif sc.name == "close":
                for j, a in enumerate(sc.args):
                    if j < len(spec.args) and a.is_variable \
                            and spec.args[j].kind in ("FD_ANY", "FD_FILE",
                                                      "FD_DIR"):
                        live.discard(a.index)
                        break
        return live

    def _drop_fd_var(self, p: Program, var_index: int) -> int:
        """Re-point the users of a descriptor variable that no longer exists.

        A call that produced a descriptor was removed, so every call that
        named that descriptor now names something nothing opened. Each such
        user is re-pointed at another descriptor that is open *at that
        user's position*.

        When there is no such descriptor, the call is removed instead. The
        alternative -- the literal -1 -- would leave a descriptor argument
        with no descriptor behind it, and a literal is exactly what the
        mutator must never produce for one: it names a number, not a file,
        so the call would answer EBADF every time and test nothing.
        """
        n = 0
        drop = set()
        for k, sc in enumerate(p.syscalls):
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            for j, a in enumerate(sc.args):
                if j >= len(spec.args) or not a.is_variable \
                        or a.index != var_index:
                    continue
                kind = spec.args[j].kind
                if kind not in ("FD_ANY", "FD_FILE", "FD_DIR"):
                    continue
                fd_kind = {"FD_FILE": FD_FILE, "FD_DIR": FD_DIR}.get(
                    kind, FD_NONE)
                fresh, _ = self._fd_arg(p, fd_kind, before=k)
                if fresh is None:
                    drop.add(k)
                    continue
                sc.args[j] = fresh
                n += 1
        if drop:
            p.syscalls = [sc for k, sc in enumerate(p.syscalls)
                          if k not in drop]
        return n

    def _forget_fd(self, p: Program, sc: Syscall):
        """Forget a call's descriptor: the call is gone from the program.

        The generator's belief about which descriptors are live is a list
        that only `track()` adds to, so a deleted call has to be taken out
        of it explicitly. Otherwise the generator keeps building on a
        descriptor the program no longer opens, and the next edit compounds
        it.
        """
        if sc.ret_index < 0:
            return
        spec = S.SYSCALLS.get(sc.name)
        if spec is None or spec.ret not in ("fd_any", "fd_file", "fd_dir"):
            return
        p.close_fd(sc.ret_index)
        self._drop_fd_var(p, sc.ret_index)

    def _draw_uid(self, rng):
        """Most ids are ordinary roles; sometimes probe the unsigned boundary.

        `ROLES` alone cannot reach #4106: every value fits in a positive i32, so
        a signed cast in the kernel has nothing to get wrong. The high values are
        rare enough that most programs still exercise root/uid-1000 permissions.
        """
        if rng.random() < 0.15:
            return rng.choice(S.HIGH_UIDS)
        return rng.choice(S.ROLES)

    def _operand(self, p: Program, spec, before=None):
        """Build one argument from an ArgSpec, or None if a
        precondition is unmet (no live fd of that class, no usable path).

        `before` is the position the call will sit at. A descriptor argument
        built for it may only name a descriptor that is open at that
        position -- otherwise the call refers to something the program has
        not opened yet.

        Returning None is Hydra's `createTarget() -> NULL`: the caller drops
        this syscall rather than inventing a plausible-looking 0.
        """
        rng = self.rng
        kind = spec.kind
        if kind == "CONST":
            return Arg.lit(spec.value)
        if kind == "BUF":
            return Arg.var(p.src8192 if rng.random() < 0.5 else p.dest8192)
        if kind == "STATXBUF":
            # A dedicated buffer rather than one of the shared 8 KiB ones:
            # sizeof(struct statx) is 256 bytes, and reusing src8192 meant
            # every statx overwrote the same scratch that read/write/pread
            # use, so a later read saw whatever statx left behind.
            return Arg.var(p.new_var(None, PUCHAR, 256, bytes(256)))
        if kind == "FD_FILE":
            a, _ = self._fd_arg(p, FD_FILE, before=before)
            return a
        if kind == "FD_DIR":
            a, _ = self._fd_arg(p, FD_DIR, before=before)
            return a
        if kind == "FD_ANY":
            a, _ = self._fd_arg(p, FD_NONE, before=before)
            return a
        if kind == "DIRFD":
            # Mostly AT_FDCWD, as Hydra does.
            #
            # A descriptor base is the only thing here that exercises
            # dirfd-relative path resolution, and it is not worth what it
            # costs: whether a given open actually succeeded is the kernel's
            # answer, not the generator's, so a descriptor handed to a later
            # `*at` call may well name a file that was never created. Drawing
            # dirfd from the live-descriptor pool sent 88% of generated opens
            # at a descriptor the model had no record of, and each of those
            # returned EBADF before reaching a path lookup.
            dirs = p.fds(FD_DIR)
            if dirs and rng.random() < 0.15:
                return Arg.var(rng.choice(dirs)[0])
            return Arg.lit(S.AT_FDCWD)
        if kind == "PATH":
            # PATH means "a path bound to an object the symbolic state knows
            # about", so it is drawn from the existing tree. Inventing a name
            # here is what PATH_NEW is for. Getting this wrong is why two
            # thirds of a generated program was ENOENT: every unlink, every
            # xattr op and every truncate was aimed at a name that had never
            # existed, and none of them reached a filesystem code path.
            existing = self._known_paths(p)
            if existing and rng.random() < 0.9:
                return Arg.var(p.new_path_str(rng.choice(existing)))
            return Arg.var(p.new_path_str(self._rand_path(p)))
        if kind == "PATH_EXIST":
            # Mostly an existing name, sometimes a fresh one. openat is the
            # only syscall that legitimately does both, so it gets its own
            # kind rather than being forced onto one side of the choice.
            existing = self._known_paths(p)
            if existing and rng.random() < 0.6:
                return Arg.var(p.new_path_str(rng.choice(existing)))
            return Arg.var(p.new_path_str(self._rand_path(p, True)))
        if kind == "PATH_NEW":
            return Arg.var(p.new_path_str(self._rand_path(p, True)))
        if kind == "LEN":
            # Hydra draws lengths in [1, 2*PAGE+1]. The low end matters as much
            # as the high end: a zero-length write is a pure no-op, while a
            # write that fills a buffer is what exercises the block
            # allocator, and a length past the buffer exercises the
            # short-transfer path.
            return Arg.lit(rng.choice([rng.randint(0, 16),
                                       rng.randint(1, S.MAX_LEN),
                                       S.PAGE, S.MAX_LEN, S.MAX_LEN + 4096]))
        if kind == "IOVEC_CNT":
            # A count of iovec structures, not a byte length. It has to stay
            # small because the kernel reads count * sizeof(struct iovec) from
            # the buffer: a "length" drawn from the usual 0..16 KiB range means
            # 128 KiB of iovec read out of a 16 KiB buffer, which is EINVAL on
            # every single call and teaches the run nothing. The oversized
            # values that remain are the interesting ones -- they are past the
            # buffer on purpose, so the kernel's bounds check is what runs.
            return Arg.lit(rng.choice([1, 1, 2, rng.randint(1, 8),
                                       8, 64, 4096]))
        if kind == "OFF":
            return Arg.lit(rng.choice([0, rng.randint(0, S.MAX_LEN), S.PAGE,
                                       2 ** 31, 2 ** 32 - 1, 2 ** 63 - 1]))
        if kind == "MODE":
            return Arg.lit(S.mode_from_selector(rng.randrange(1 << 12)))
        if kind == "FLAGS":
            return Arg.lit(self._flag_word(spec.table))
        if kind == "TABLE":
            return Arg.lit(self._flag_word(spec.table))
        if kind in ("UID", "GID"):
            return Arg.lit(self._draw_uid(rng))
        if kind == "TIMES":
            sec, nsec = rng.choice(S.TIMES)
            # 32 bytes, not 16. utimensat reads a *pair* of timespecs, and
            # sysexec backs a PUCHAR variable with a pattern-filled page whose
            # bytes past the declared size are the allocator's, not the
            # program's. With only 16 bytes declared the second timespec was
            # always pattern fill, whose nsec is a large negative number, so
            # every single utimensat came back EINVAL and the model -- which
            # could only see the 16 declared bytes -- called it a divergence.
            # Declaring both halves keeps the argument the generator means.
            return Arg.var(p.new_var(None, PUCHAR, 32,
                                     _timespec_bytes(sec, nsec) +
                                     _timespec_bytes(0, 0)))
        if kind == "XATTR_NAME":
            return Arg.var(p.new_str(self._xattr_name()))
        if kind == "XATTR_VAL":
            return Arg.var(p.new_str(self._xattr_value()))
        return Arg.lit(rng.randrange(0, 256))

    def _flag_word(self, table_name):
        """A value for a TABLE argument.

        Two shapes, because the tables are two kinds of thing. Most are
        flag lists where any subset is meaningful, so a selector over the
        list is right. But some are *exclusive choices* -- a `whence` of
        SEEK_SET|SEEK_END is not two whences, it is an invalid number -- so
        those must be drawn one at a time or the op dies in argument
        validation before it reaches the filesystem.
        """
        rng = self.rng
        tbl = S._TABLES[table_name]
        if table_name in VALUE_TABLES:
            return rng.choice([v for _, v in tbl])
        if table_name == "O_FLAGS":
            # O_ACCMODE is three bits where only one may be set, so the access
            # mode is drawn on its own and the rest of the word by selector.
            acc = rng.choice([0, 0o1, 0o2])
            rest = [v for _, v in tbl if v > 7]
            return acc | _or(rng.sample(rest, k=min(rng.randint(0, 2),
                                                    len(rest))))
        if table_name in EXCLUSIVE_TABLES:
            return rng.choice([v for _, v in tbl])
        n = min(rng.randint(0, 3), len(tbl))
        return _or(rng.sample([v for _, v in tbl], k=n)) if n else 0

    def _xattr_name(self):
        rng = self.rng
        if rng.random() < 0.5:
            return rng.choice(S.XATTR_REAL)
        return rng.choice(S.XATTR_PREFIXES) + "".join(
            rng.choice("abcdefghijklmnopqrstuvwxyz0123456789")
            for _ in range(8))

    def _xattr_value(self):
        """Value sizes that reach the EA-storage boundaries.

        The old set topped out at 64 bytes — inside every inline EA region
        and every single-block EA area — so the writer never met the paths
        that move a value into its own block or refuse an oversized one. S0
        measured the cost of that absence: a five-value probe (8..4000 B)
        took ext2's xattr.rs from 4.3% to 70.5% in one boot. 4064 is a
        4096-byte block minus the EA header; 4096 is exactly one block.
        """
        rng = self.rng
        n = rng.choice([0, 1, 4, 8, 16, 64, 100, 200, 500, 1000, 2000,
                        4000, 4064, 4096])
        return "".join(rng.choice("abcdefghijklmnopqrstuvwxyzABCDEF0123456789")
                       for _ in range(n))

    # --- syscall construction ------------------------------------------------
    def _draw_name(self, p: Program) -> str:
        """The syscall to try next, given what the program currently holds.

        Uniform over KNOWN otherwise, which is Hydra's behaviour. The one
        departure is the reopen: a program of 40 syscalls that opens once and
        then reuses that descriptor is one `close` away from being entirely
        EBADF, and the sequence-level mutations (delete, reorder, split) move
        the close around freely, so a head-open is not even reliably still in
        front. Reopening mid-sequence keeps a live descriptor available for
        the descriptor-consuming ops -- read, write, lseek, ftruncate, fchmod
        -- instead of leaving them to collide with each other.

        Capped so this does not degenerate into a program that is mostly
        openat: the interesting coverage is in what gets done to descriptors,
        not in acquiring them.
        """
        rng = self.rng
        live = p.fds(FD_FILE) + p.fds(FD_DIR)
        if live and len(live) < MAX_LIVE_FDS and rng.random() < P_REOPEN:
            return "openat"
        return rng.choice(S.KNOWN)

    def make_syscall(self, p: Program, name=None, ret_index=-1):
        """One syscall with arguments drawn from the per-argument models.

        Returns None when a required operand is unavailable, so a caller can
        simply try another name rather than emitting a call whose descriptor
        argument is a literal 0 (which is stdin: a real descriptor, of the
        wrong kind, and the source of a whole family of meaningless EFAULTs
        and EAGAINs).
        """
        name = name or self._draw_name(p)
        spec = S.SYSCALLS.get(name)
        if spec is None:
            return None
        if name in S.NEEDS_OPERAND and not self._has_operand(p, spec):
            return None
        args = []
        for i, a in enumerate(spec.args):
            if a.kind == "CONST":
                # A CONST argument whose value is a dirfd still participates:
                # the generator has no reason to vary it, but the model reads
                # it, so it must be present and correct.
                args.append(Arg.lit(a.value))
                continue
            arg = self._operand(p, a, before=len(p.syscalls))
            if arg is None:
                return None
            # openat's mode is only meaningful with O_CREAT; passing it anyway
            # is harmless on Linux and the model ignores it, so it stays.
            args.append(arg)
        if name == "openat":
            args = self._reconcile_openat(p, args)
        if name in ("setxattr", "lsetxattr", "fsetxattr"):
            args = self._reconcile_xattr(p, args)
        if spec.ret in ("fd_any", "fd_file", "fd_dir"):
            if ret_index < 0:
                ret_index = p.new_long(0)
        sc = Syscall(spec.nr, name, args, ret_index)
        self.track(p, sc)
        return sc

    def _reconcile_xattr(self, p: Program, args):
        """Make the declared value size agree with the value it names.

        Value and size are drawn independently -- the value is a string
        variable whose length comes from `_xattr_value`, the size a separate
        LEN draw -- and when they disagree the kernel stores `size` bytes
        read past the end of the declared variable. Those bytes exist (the
        executor backs every variable with a full page) but they are
        allocator pattern, so the kernel and the model are judging different
        values: the model only sees the declared bytes. Coupling them is
        what makes a 4000-byte setxattr mean what it says, and the S0 xattr
        probe (sizes 8..4000, one boot, xattr.rs 4.3% -> 70.5%) is the shape
        this buys. Left alone when the size is already a variable, for the
        same reason as openat's flags: that is mutation's doing, not ours.
        """
        val = args[2] if len(args) > 3 else None
        if val is not None and val.is_variable and not args[3].is_variable:
            size = p.variables[val.index].size
            args[3] = Arg.lit(max(0, size - 1))     # the string's NUL is not value
        return args

    def _reconcile_openat(self, p: Program, args):
        """Make openat's flags agree with which name it was handed.

        openat is the one syscall here whose arguments constrain each other:
        O_CREAT is what makes a fresh name reachable at all. Drawn
        independently, the two cancel: 40% of openat paths are new names and
        only about a quarter of openat flag words carry O_CREAT, so 86% of
        every open in a generated program came back ENOENT. That empties the
        descriptor table, and each subsequent read, write, fsync, fdatasync,
        ftruncate, fallocate, sendfile, readv, writev and close in the program
        then predicts EBADF and executes a no-op -- 36% of all calls, all of
        them dead, none of them reaching a filesystem.

        Symmetrically O_EXCL over a name already in the tree is EEXIST. That
        is a real answer, but not one worth 5% of the program's budget: the
        create syscalls (mkdirat, symlinkat, mknodat) have no such conflict
        and already cover EEXIST, and they cover it on a path the generator
        chose.

        Left alone if the flags argument is a variable -- an argument-mutation
        pass can turn it into one, and rewriting it would be undoing the
        mutation that the coverage feedback is being asked to judge.
        """
        flags = args[2]
        if flags.is_variable or not args[1].is_variable:
            out = args
        else:
            path = p.path_of_var(args[1].index) or ""
            if path.lstrip("/") in self._existing_paths(p):
                out = args[:2] + [Arg.lit(flags.value & ~O_EXCL)] + args[3:]
            else:
                out = args[:2] + [Arg.lit(flags.value | O_CREAT)] + args[3:]

        # O_NONBLOCK is forced onto every open, for the same reason the rest of
        # this function exists: the flag word and the name it is handed have to
        # agree. The image carries FIFOs, and a FIFO opened O_RDONLY or
        # O_WRONLY without O_NONBLOCK blocks until a peer opens the other end.
        # A generated program never opens one, so the guest wedged there for
        # the whole boot timeout and the engine booked it as a kernel hang --
        # five of them in v6b's first fifteen iterations, 150s each. Linux
        # blocks identically, so Asterinas was right and the corpus was wrong.
        # Forcing the bit costs nothing on a regular file or a directory.
        f = out[2]
        if not f.is_variable:
            out = out[:2] + [Arg.lit(f.value | O_NONBLOCK)] + out[3:]
        return out

    def _has_operand(self, p: Program, spec: S.SyscallSpec):
        for a in spec.args:
            # `FD_ANY` must consult `any_fds()`, not `fds(FD_NONE)`: `fds` is
            # an equality filter and no descriptor is ever tagged FD_NONE, so
            # the FD_NONE spelling made every FD_ANY call (lseek, fchmod,
            # fchown, flock, the four f* xattr calls) fail this check and
            # vanish from every seed the generator ever produced. The depth
            # audit of 2026-10-12 found it by census: zero lseek across a
            # whole hour of kept corpus. `_fd_arg` already reads FD_NONE the
            # intended way; this now agrees with it.
            if a.kind == "FD_ANY":
                if not p.any_fds():
                    return False
            elif a.kind in ("FD_FILE", "FD_DIR") and not p.fds(
                    {"FD_FILE": FD_FILE, "FD_DIR": FD_DIR}[a.kind]):
                return False
            if a.kind == "PATH" and not self._known_paths(p):
                return False
        return True

    def track(self, p: Program, sc: Syscall):
        """Update the generator's belief about what is live.

        Deliberately separate from the model's: this is what the *generator*
        thinks so it can build on its own output, while the model independently
        replays the program. If they shared state a divergence could never be
        observed, and every finding in this run has come from the two
        disagreeing.
        """
        spec = S.SYSCALLS.get(sc.name)
        if spec is None:
            return
        if sc.name == "openat":
            path = self._path_arg(p, sc, 1)
            flags = sc.literal(2) or 0
            kind = FD_DIR if (flags & 0o200000) else FD_FILE
            if sc.ret_index >= 0:
                p.active_fds.append((sc.ret_index, path, kind))
        elif sc.name == "close":
            for i, a in enumerate(sc.args):
                if a.is_variable and i < len(spec.args) and \
                        spec.args[i].kind in ("FD_ANY", "FD_FILE", "FD_DIR"):
                    p.close_fd(a.index)
                    break
        elif spec.namespace and self._namespace_effect(sc.name) is not None:
            self._update_objects(p, sc)

    def _namespace_effect(self, name):
        """(op, index) if this syscall adds/removes/moves a name."""
        return {"mkdirat": ("add", "dir"),
                "symlinkat": ("add", "symlink"),
                "mknodat": ("add", "fifo"),
                "unlinkat": ("del", None),
                "renameat2": ("move", None),
                "linkat": ("add", "file")}.get(name)

    def _update_objects(self, p: Program, sc: Syscall):
        rel = {"mkdirat": 1, "symlinkat": 2, "mknodat": 1,
               "unlinkat": 1, "renameat2": (1, 3), "linkat": (1, 3)}.get(sc.name)
        eff = self._namespace_effect(sc.name)
        if rel is None:
            return
        idxs = (rel,) if isinstance(rel, int) else rel
        # Every named path argument must still be a variable. Mutation can
        # turn one into a bare literal -- an "arbitrary value" havoc draw --
        # and then there is no path to track, so the generator's belief about
        # the tree simply does not move. Half-updating it (dropping the
        # missing side of a rename) is worse than not updating: the generator
        # would go on building on a name the kernel never moved.
        if any(i >= len(sc.args) or not sc.args[i].is_variable for i in idxs):
            return
        paths = [p.path_of_var(sc.args[i].index) or "" for i in idxs]
        if eff[0] == "del":
            # unlinkat's flags decide whether this removes anything at all.
            # AT_REMOVEDIR is the interesting one: it makes the call unlink a
            # *directory*, which on a name holding a regular file is EINVAL,
            # and it removes nothing. Recording the delete anyway means every
            # later call naming that path is predicted ENOENT while the kernel
            # still has the file -- the model is then judged against a
            # filesystem that never existed.
            flags = sc.args[2]
            if not flags.is_variable and flags.value & 0x200:      # AT_REMOVEDIR
                tgt = next((fo for fo in p.file_objects
                            if fo.rel_path == paths[0]), None)
                if tgt is None or tgt.type != FO_DIR:
                    return
            p.file_objects = [fo for fo in p.file_objects
                              if fo.rel_path != paths[0]]
            return
        if eff[0] == "move":
            src, dst = paths[0], paths[1]
            if src == dst:
                return                  # rename(x, x) is a no-op, not a move
            if sc.name == "renameat2":
                flags = sc.args[4]
                if not flags.is_variable and flags.value & 1:
                    # RENAME_NOREPLACE against a name that exists fails with
                    # EEXIST. Bookkeeping it as a move builds the rest of the
                    # program on a name the kernel never moved, which is how a
                    # run ends up reporting the resulting ENOENTs as
                    # findings.
                    if dst in {fo.rel_path for fo in p.file_objects}:
                        return
            # A rename onto an existing name *replaces* it. Leaving the old
            # destination object in place gives the generator two objects at
            # one path -- and it keeps whichever type it happened to record
            # first, so every later getdents64 on that name aims at the wrong
            # file type for the rest of the program.
            moved = [fo for fo in p.file_objects if fo.rel_path == src]
            if not moved:
                return
            p.file_objects = [fo for fo in p.file_objects
                              if fo.rel_path != dst]
            moved[0].rel_path = dst
            # Re-point the object's path variable at the new name so show()
            # keeps annotating it, but leave every other variable alone: a
            # program may legitimately still hold the old name, and naming it
            # is how later calls get an ENOENT the model can predict.
            dst_vars = [i for i, path in p.var_paths.items() if path == dst]
            if dst_vars:
                moved[0].path_var = dst_vars[0]
            return
        _, ftype = eff
        tmap = {"dir": FO_DIR, "symlink": FO_SYMLINK, "file": FO_FILE,
                "fifo": FO_FIFO}
        if paths[0] not in {fo.rel_path for fo in p.file_objects}:
            p.add_file_object(paths[0], tmap[ftype], origin="derived")

    def _path_arg(self, p: Program, sc: Syscall, i):
        if i < len(sc.args) and sc.args[i].is_variable:
            return p.path_of_var(sc.args[i].index) or ""
        return ""

    # --- generation ----------------------------------------------------------
    def generate(self, n_ops=None, uid=0, base_image_paths=None):
        """A fresh program: Hydra's GENERATE stage.

        Starts by opening something, because almost every interesting syscall
        needs a live descriptor and a program that opens nothing degenerates
        into a stream of ENOENTs at the root.
        """
        rng = self.rng
        n = n_ops if n_ops is not None else rng.randint(MIN_SYSCALLS, 24)
        p = Program()
        if base_image_paths:
            self.base_paths = list(base_image_paths)
        p.uid = uid
        for fo in self._image_objects():
            p.add_file_object(fo[0], fo[1], origin="image")
        self._seed_open(p)
        tries = 0
        while len(p.syscalls) < n and tries < n * 8:
            tries += 1
            if rng.random() < 0.12 and self.base_paths:
                self._append_role_switch(p)
                continue
            sc = self.make_syscall(p)
            if sc is not None:
                p.syscalls.append(sc)
        return p

    def _image_objects(self):
        """What the image holds, as file objects.

        Kept separate from `base_paths` because a generator needs to know
        *types* to decide whether a `getdents64` on a path makes sense, and
        because the file-object section of the wire format has to be filled
        from somewhere for a seed that came off the corpus.

        A path that is a prefix of another path is a directory, whatever its
        own last component looks like: `d1` and `d1/x` both being typed "file"
        makes every generated `getdents64` on d1 predict ENOTDIR, and the
        model then learns the wrong thing about the image it is meant to
        describe.

        That rule is a fallback. It cannot know a leaf is a directory (nothing
        is prefixed by it) nor that a leaf is a symlink or a fifo, and on a
        realistic seed that is most of them: an empty directory typed as a
        regular file, lost+found typed as a regular file, every symlink typed
        as a regular file. Each of those makes the generator aim an op at the
        wrong file type and the model answer ENOTDIR or ELOOP forever. When
        the caller parsed the image -- which main.py does, with the very same
        parser the model uses -- its answer is authoritative and this function
        does no guessing at all.
        """
        if self.base_kinds:
            return [(path, kind) for path, kind in self.base_kinds.items()
                    if path]
        out = []
        for path in self.base_paths:
            if not path:
                continue
            parts = path.split("/")
            for i in range(len(parts)):
                sub = "/".join(parts[:i + 1])
                if any(o[0] == sub for o in out):
                    continue
                is_dir = any(p.startswith(sub + "/") for p in self.base_paths)
                out.append((sub, FO_DIR if is_dir else FO_FILE))
        return out

    def _seed_open(self, p: Program):
        """Open or create something, so the program has a descriptor.

        Preferring an existing path over a fresh one matters: opening a path
        that is already there exercises the lookup path, while opening a new
        one mostly exercises create.

        O_EXCL goes only with a fresh name. Against an existing one it is
        EEXIST by construction, and this is the *first* call in the program,
        so spending it on an answer already known before the call is made
        wastes a syscall and teaches the model nothing about the filesystem.
        """
        existing = self._known_paths(p)
        attempts = []
        # O_NONBLOCK here for the same reason _reconcile_openat forces it: this
        # is the other place the generator builds an openat, and a chosen path
        # can be a FIFO. These two already carry O_RDWR, which does not block
        # on a FIFO, so the bit is belt and braces -- but the invariant is
        # worth having in one piece: no generated open can wedge the guest.
        if existing:
            attempts.append((self.rng.choice(existing),
                             0o2 | 0o100 | O_NONBLOCK))
        attempts.append((self._rand_path(p, True),
                         0o2 | 0o100 | 0o1000 | O_NONBLOCK))
        for path, flags in attempts:
            var = p.new_path_str(path)
            fd = p.new_long(0)
            sc = Syscall(S.NR["openat"], "openat",
                         [Arg.lit(S.AT_FDCWD), Arg.var(var),
                          Arg.lit(flags), Arg.lit(0o644)], fd)
            p.syscalls.append(sc)
            p.active_fds.append((fd, path,
                                 FD_DIR if flags & 0o200000 else FD_FILE))
            return

    def _append_role_switch(self, p: Program):
        rng = self.rng
        name = rng.choice(["setresuid", "setresgid", "setreuid", "setregid"])
        spec = S.SYSCALLS[name]
        args = [Arg.lit(self._draw_uid(rng)) for _ in spec.args]
        p.syscalls.append(Syscall(spec.nr, name, args, -1))

    # --- mutation: SEQUENCE --------------------------------------------------
    def mutate_sequence(self, p: Program):
        """One structural edit. Returns a label for the coverage log."""
        rng = self.rng
        if not p.syscalls:
            self._append(p, self.make_syscall(p))
            return "add"
        w = [W_ADD, W_DELETE, W_SPLIT, W_DUP, W_REORDER]
        pick = rng.choices(["add", "delete", "split", "dup", "reorder"],
                           weights=w)[0]
        if pick == "add":
            # Hydra appends a small run of fresh syscalls, not one. A single
            # appended op usually cannot be generated (no usable operand) and
            # a run of them reaches much deeper. The run is capped at 6 so
            # one edit cannot double a 30-call program; the old 2-32 range
            # was the main source of the upward drift.
            n = rng.randint(1, 6)
            added = 0
            for _ in range(n * 4):
                if added >= n or len(p.syscalls) >= MAX_SYSCALLS:
                    break
                sc = self.make_syscall(p)
                if sc is not None:
                    p.syscalls.append(sc)
                    added += 1
            return f"add+{added}"
        if pick == "delete":
            if len(p.syscalls) <= MIN_SYSCALLS:
                return "delete-skipped"
            # Remove a fraction of the program, not one call: one delete
            # must be able to undo one add on average, or the length drifts.
            # Keep at least MIN_SYSCALLS so the child stays a program.
            k = max(1, round(len(p.syscalls) * DELETE_FRACTION))
            k = min(k, len(p.syscalls) - MIN_SYSCALLS)
            for _ in range(k):
                i = rng.randrange(len(p.syscalls))
                popped = p.syscalls.pop(i)
                # A call that produced a descriptor is gone, and so is the
                # descriptor it produced. Every call that named that
                # descriptor now names something nothing opened, so they are
                # re-pointed -- and the generator's own belief about what is
                # live is corrected too.
                self._forget_fd(p, popped)
            return f"delete-{k}"
        if pick == "split":
            return self._split(p, rng.randrange(len(p.syscalls)))
        if pick == "dup":
            i = rng.randrange(len(p.syscalls))
            sc = p.syscalls[i]
            # Duplicating a call that produces a descriptor would give two
            # calls the same `ret_index`: the second descriptor overwrites
            # the first, the first leaks in the guest and vanishes from the
            # model's table. The clone copies `ret_index` verbatim, so the
            # call is skipped instead.
            if sc.ret_index >= 0:
                return "dup-skip"
            self._insert(p, i + 1, sc.clone())
            return "dup"
        return self._reorder(p)

    def _split(self, p: Program, i):
        """Split one syscall into two, the operator the old mutator lacked.

        Two shapes, both useful:
          * duplicate with a *different* argument in the second half, which
            is how "create then unlink the same name twice" or "chmod then
            chmod again with a different mode" gets built;
          * truncate a large `write` into two smaller ones, which is how a
            single buffer overflow of size N becomes two of size N/2 -- and
            the second write's offset arithmetic is exactly where partial
            state shows up.
        """
        sc = p.syscalls[i]
        spec = S.SYSCALLS.get(sc.name)
        if spec is None:
            return "split-skip"
        # Splitting a call that produces a descriptor would leave two calls
        # with the same `ret_index` -- the clone copies it verbatim. The
        # call is skipped instead.
        if sc.ret_index >= 0:
            return "split-skip"
        for j, a in enumerate(spec.args):
            if a.kind in ("LEN", "OFF") and not sc.args[j].is_variable:
                half = max(0, sc.args[j].value // 2)
                if half == sc.args[j].value:
                    continue
                second = sc.clone()
                second.args[j] = Arg.lit(half)
                sc.args[j] = Arg.lit(sc.args[j].value - half)
                self._insert(p, i + 1, second)
                return f"split:len@{j}"
        # Otherwise the same op with re-drawn arguments.
        second = sc.clone()
        ok = False
        for j, a in enumerate(spec.args):
            if a.kind == "CONST":
                continue
            fresh = self._operand(p, a, before=i + 1)
            if fresh is not None and repr(fresh) != repr(sc.args[j]):
                second.args[j] = fresh
                ok = True
                break
        if ok:
            self._insert(p, i + 1, second)
            return f"split:arg@{j}"
        return "split-skip"

    def _reorder(self, p: Program):
        """Swap two adjacent syscalls.

        Only adjacent: a general permutation of a 40-syscall program almost
        always produces a prefix that cannot execute (a write before its
        open), and the seed becomes a run of EBADF. Adjacent swaps can only
        break one dependency, so most of them stay executable, and the ones
        that do not are themselves interesting.
        """
        rng = self.rng
        if len(p.syscalls) < 2:
            return "reorder-skip"
        i = rng.randrange(len(p.syscalls) - 1)
        p.syscalls[i], p.syscalls[i + 1] = p.syscalls[i + 1], p.syscalls[i]
        return "reorder"

    def _append(self, p: Program, sc):
        if sc is not None and len(p.syscalls) < MAX_SYSCALLS:
            p.syscalls.append(sc)

    def _insert(self, p: Program, i, sc):
        if len(p.syscalls) >= MAX_SYSCALLS:
            return
        p.syscalls.insert(i, sc)

    # --- mutation: ARGUMENT --------------------------------------------------
    def _out_of_range(self, name, j):
        """A value with no model behind it, drawn from the widest pool available.

        The generic pool is five literals and two random draws. The knowledge
        base adds values somebody derived from reading the kernel, weighted
        against it, and covers only the (syscall, argument) pairs somebody has
        actually thought about -- for everything else this is the old behaviour,
        which is the point: the file must be able to grow without changing what
        a run that does not use it does.
        """
        rng = self.rng
        known = self.operators.pick(rng, name, j)
        if known is not None:
            return known
        return rng.choice([
            0, 1, -1, -100, 0xFFFFFFFFFFFFFFFF, rng.randrange(0, 1 << 32),
            rng.randrange(0, 1 << 64)])

    def mutate_argument(self, p: Program, within_range=None):
        """Havoc one argument, the Hydra MUTATE stage.

        `within_range` decides whether the new value comes from the argument's
        own model or from nowhere in particular. The default is mostly
        in-range, because an arbitrary 64-bit literal is almost always
        rejected by argument validation before it reaches filesystem code --
        so a havoc that is mostly arbitrary spends most of its draws on
        EINVAL and EFAULT and very few on the kernel paths that matter.

        Note what the argument that the knowledge base improves: it is the
        `any` branch only. An in-range value comes from the argument's own
        model, which already knows which values are plausible; the knowledge
        base is for the draws that model has no opinion on at all.
        """
        rng = self.rng
        if not p.syscalls:
            return None
        if within_range is None:
            within_range = rng.random() < ARG_WITHIN_RANGE_P
        for _ in range(8):
            pos = rng.randrange(len(p.syscalls))
            sc = p.syscalls[pos]
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            candidates = [i for i, a in enumerate(spec.args)
                          if a.kind != "CONST"]
            if not candidates:
                continue
            j = rng.choice(candidates)
            kind = spec.args[j].kind
            if kind in ("FD_ANY", "FD_FILE", "FD_DIR"):
                # A descriptor argument is never a literal. There is nothing
                # to havoc about it -- what it names is the whole point --
                # and a literal here would be a descriptor number with no
                # descriptor behind it. It is re-pointed at another
                # descriptor that is open *at this call's position*, which
                # is what the argument is supposed to name.
                fd_kind = {"FD_FILE": FD_FILE, "FD_DIR": FD_DIR}.get(
                    kind, FD_NONE)
                fresh, _ = self._fd_arg(p, fd_kind, before=pos)
                if fresh is None:
                    continue
                sc.args[j] = fresh
                return (sc.name, j, "fd")
            if within_range:
                fresh = self._operand(p, spec.args[j], before=pos)
                if fresh is None:
                    continue
                # A fresh path argument allocates a new variable; the old one
                # stays in the table because another syscall may name it.
                sc.args[j] = fresh
            else:
                sc.args[j] = Arg.lit(self._out_of_range(sc.name, j))
            self.track(p, sc)
            return (sc.name, j, "range" if within_range else "any")
        return None

    # --- mutation: ROLE ------------------------------------------------------
    def mutate_role(self, p: Program):
        """Insert a role switch.

        Placed at a random position rather than only at the front, because
        "do things as root, drop to uid 1000, do more things" is the shape
        that reaches the permission checks -- a switch at the front only ever
        tests the unprivileged paths.
        """
        rng = self.rng
        name = rng.choice(["setresuid", "setresgid", "setreuid", "setregid"])
        spec = S.SYSCALLS[name]
        sc = Syscall(spec.nr, name,
                     [Arg.lit(self._draw_uid(rng)) for _ in spec.args], -1)
        i = rng.randrange(len(p.syscalls) + 1)
        self._insert(p, i, sc)
        return name

    # --- the weighted driver -------------------------------------------------
    def mutate(self, p: Program, n_edits=None):
        """Apply a few edits, each class drawn with its own weight.

        Returns the labels, for the coverage log -- knowing which operator
        produced an interesting round is the difference between a run that
        can be tuned and one that cannot.
        """
        rng = self.rng
        n = n_edits if n_edits is not None else rng.randint(1, 4)
        labels = []
        for _ in range(n):
            kind = rng.choices(["seq", "arg", "role"],
                               weights=[W_ADD + W_DELETE + W_SPLIT + W_DUP +
                                        W_REORDER, W_ARG, W_ROLE])[0]
            if kind == "seq":
                labels.append("seq:" + str(self.mutate_sequence(p)))
            elif kind == "arg":
                r = self.mutate_argument(p)
                labels.append(f"arg:{r[0]}#{r[1]}:{r[2]}" if r else "arg:none")
            else:
                labels.append("role:" + self.mutate_role(p))
        self._repair_fds(p)
        return labels

    def _repair_fds(self, p: Program) -> int:
        """Re-point every descriptor argument that names a dead descriptor.

        A descriptor dies when the program closes it, and the calls after
        that `close` still name it. The kernel answers EBADF for each of
        them, so the program spends its later calls testing nothing -- and
        the run cannot tell that from a program that meant to test a
        missing descriptor.

        Each such argument is re-pointed at a descriptor that is open at
        that call's position. When there is none, the call is dropped: a
        descriptor argument is never a literal.
        """
        drop = set()
        for k, sc in enumerate(p.syscalls):
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            live = self._fds_open_at(p, k)
            for j, a in enumerate(sc.args):
                if j >= len(spec.args) or not a.is_variable:
                    continue
                kind = spec.args[j].kind
                if kind not in ("FD_ANY", "FD_FILE", "FD_DIR"):
                    continue
                if a.index in live:
                    continue
                fd_kind = {"FD_FILE": FD_FILE, "FD_DIR": FD_DIR}.get(
                    kind, FD_NONE)
                fresh, _ = self._fd_arg(p, fd_kind, before=k)
                if fresh is None:
                    drop.add(k)
                    continue
                sc.args[j] = fresh
        if drop:
            p.syscalls = [sc for k, sc in enumerate(p.syscalls)
                          if k not in drop]
        return len(drop)


# --- mutation: CROSSOVER ----------------------------------------------------
    def splice(self, p: Program, donor: Program):
        """Copy a run of syscalls from `donor` into `p`. AFL's SpliceMutator.

        Distinct from the other two classes in what it reaches: a sequence
        edit rearranges calls the program already has, and an argument edit
        changes a value. This introduces *shapes* of call sequence that the
        run has never issued, built out of syscalls the run has
        already found reachable -- which is how a libAFL-style corpus gets
        further than one grown purely by local edits.

        The donor's calls are copied whole, with their arguments rewritten to
        name the receiver's variables. That rewrite is the whole difficulty
        and the reason it is worth saying out loud: the donor's argument
        indices point into the donor's variable table, and pasting them in
        unchanged produces calls that read the receiver's unrelated variables
        -- a `write` whose buffer is a `LONG` holding a descriptor number. The
        desynchronised result is a valid program, so nothing rejects it; it
        just quietly becomes EFAULT and EFAULT everywhere.
        """
        rng = self.rng
        if len(donor.syscalls) < 2 or len(p.syscalls) >= MAX_SYSCALLS:
            return "splice-skip"
        n = rng.randint(2, min(8, len(donor.syscalls)))
        i = rng.randrange(len(donor.syscalls) - n + 1)
        at = rng.randrange(len(p.syscalls) + 1)
        room = MAX_SYSCALLS - len(p.syscalls)
        n = min(n, room)
        if n <= 0:
            return "splice-full"
        run = donor.syscalls[i:i + n]
        # A `close` in the pasted run would close a descriptor the receiver
        # opened, and the receiver's own state would not know. The run is
        # dropped instead of pasted.
        if any(sc.name == "close" for sc in run):
            return "splice-skip"

        # Map every donor variable this run actually mentions onto a receiver
        # variable of the same type. A type mismatch would make the executor
        # read a buffer variable's address where a long belongs, which is a
        # syscall bug the run would then report as a kernel bug.
        need = {}
        for sc in run:
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            for k, a in enumerate(sc.args):
                if not a.is_variable:
                    continue
                kind = spec.args[k].kind if k < len(spec.args) else None
                need.setdefault(a.index, kind)

        # A descriptor the run opens needs a variable of its own, because the
        # receiver's descriptors are the receiver's: pasting the run's
        # `openat` into a variable that already holds one would overwrite
        # it. The variable is allocated up front, so the calls that use it
        # and the call that produces it agree.
        fd_vars = {}
        for sc in run:
            spec = S.SYSCALLS.get(sc.name)
            if spec is None or sc.ret_index < 0:
                continue
            if spec.ret not in ("fd_any", "fd_file", "fd_dir"):
                continue
            fd_vars[sc.ret_index] = p.new_long(0)

        mapping = {}
        for dvi, kind in need.items():
            if dvi >= len(donor.variables):
                continue
            dvar = donor.variables[dvi]
            target = self._same_typed_var(p, dvar, kind, at=at)
            if target is not None:
                mapping[dvi] = target
        # A donor descriptor variable that the run produces maps to the
        # variable allocated for it above.
        for dvi, target in fd_vars.items():
            mapping[dvi] = target

        inserted = []
        for sc in run:
            spec = S.SYSCALLS.get(sc.name)
            if spec is None:
                continue
            if not all((not a.is_variable) or a.index in mapping
                       for a in sc.args):
                continue        # would reference a donor variable we could not
                                # place; drop the call rather than corrupt it
            new = sc.clone()
            for a in new.args:
                if a.is_variable:
                    a.index = mapping[a.index]
            if new.ret_index >= 0:
                new.ret_index = fd_vars.get(new.ret_index, new.ret_index)
            inserted.append(new)

        if not inserted:
            return "splice-nomap"
        p.syscalls[at:at] = inserted
        # The receiver's own bookkeeping has to catch up: the pasted calls
        # name variables and create names, and a generator that does not know
        # that keeps building on a tree the kernel never grew.
        for sc in inserted:
            self.track(p, sc)
        return f"splice+{len(inserted)}@{at}"

    def _same_typed_var(self, p: Program, dvar, kind, at=None):
        """An existing receiver variable that can stand in for `dvar`.

        `at` is the position the call will sit at. A descriptor substituted
        here has to be open *at that position*: the receiver's descriptors
        are the whole program's, and one that opens later is not there yet.
        """
        if kind in ("FD_ANY", "FD_FILE", "FD_DIR"):
            fd_kind = {"FD_FILE": FD_FILE, "FD_DIR": FD_DIR}.get(kind, FD_NONE)
            live = p.fds(fd_kind)
            if at is not None:
                open_at = self._fds_open_at(p, at)
                live = [f for f in live if f[0] in open_at]
            if live:
                return self.rng.choice(live)[0]
            return None
        if kind == "PATH" or kind == "PATH_EXIST" or kind == "PATH_NEW":
            existing = self._known_paths(p)
            return p.new_path_str(rng_choice(self.rng, existing)) \
                if existing else None
        if kind == "BUF":
            return p.src8192
        if kind == "TIMES":
            return None
        # A long: any scalar the program already has is as good as a fresh one.
        for idx, v in enumerate(p.variables):
            if v.type == dvar.type and v.type != STRING:
                return idx
        return p.new_var(None, dvar.type, 8,
                         dvar.value if dvar.type == LONG and dvar.value
                         else b"\0" * 8)


def rng_choice(rng, seq):
    return seq[rng.randrange(len(seq))] if seq else None


# --- small helpers -----------------------------------------------------------
def _or(values):
    out = 0
    for v in values:
        out |= v
    return out


def _timespec_bytes(sec, nsec):
    return (int(sec).to_bytes(8, "little", signed=False) +
            int(nsec).to_bytes(8, "little", signed=False))
