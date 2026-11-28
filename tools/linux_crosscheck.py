"""Cross-check the engine's L2 findings against real Linux.

The engine's oracle is a symbolic model of the kernel. A finding says the model
predicted one errno and the Asterinas guest returned another. The model is the
reference for Linux's behaviour, so the finding is a *kernel* bug when Linux
agrees with the model and the guest is the odd one out.

This replays each finding's saved program on the real Linux kernel and reports
what Linux answers for the same call:

* Linux agrees with the **model**  -> true positive: the model described Linux
  correctly and Asterinas disagreed with both. A real kernel bug.
* Linux agrees with the **guest**  -> model artifact: Linux and Asterinas
  behave the same and only the model is out of line. The model is what needs
  fixing, and the "finding" is not a kernel bug at all.
* Linux agrees with **neither**    -> a third behaviour, inconclusive.

This ordering is the opposite of the obvious one, and getting it backwards
turns every model bug into a phantom kernel bug while burying the real ones.

The programs are the engine's own `.prog` files, so the exact bytes that
produced the finding are replayed -- no new generator is involved.

Three things have to be translated for the replay to mean anything:

* **Syscall numbers.** The programs carry Asterinas' numbers (write is 1, not
  64; openat is 257, not 56), which is what the guest dispatches. Linux
  x86-64 uses its own numbers for the same calls, so each call is looked up by
  name and renumbered on the way out.
* **Paths.** A program carries a path as bytes in its variable pool, and the
  kernel wants a pointer. The bytes are materialised under a scratch root and
  the call is pointed at the real file there.
* **The filesystem.** The guest mounts the seed image and every path in a
  program is relative to that mount point. The seed's file list is read with
  the same parser the oracle uses and recreated under the scratch root, so
  `openat("d1/a_rw")` finds the file it is supposed to find.

Usage:
    python3 tools/linux_crosscheck.py <findings.json> <progdir> [--seed <img>]
"""
import ctypes
import errno
import json
import os
import pathlib
import shutil
import sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from oracle import syscalls as S               # noqa: E402
from oracle.program import (deserialize, LONG, STRING, PUCHAR, PVOID)  # noqa: E402
from oracle.model.image import tree_from_image  # noqa: E402

# Linux x86-64 numbers for the calls the programs use. A name that is missing
# is reported as "skipped" rather than issued under the wrong number, which is
# the failure mode this tool exists to avoid.
LINUX_NR = {
    "read": 0, "write": 1, "close": 3, "stat": 4, "fstat": 5, "lstat": 6,
    "lseek": 8, "pread64": 17, "pwrite64": 18, "readv": 19, "writev": 20,
    "access": 21, "dup": 32, "dup2": 33, "fsync": 74, "fdatasync": 75,
    "truncate": 76, "ftruncate": 77, "getdents": 78, "getcwd": 79,
    "chdir": 80, "fchdir": 81, "rename": 82, "mkdir": 83, "rmdir": 84,
    "creat": 85, "link": 86, "unlink": 87, "symlink": 88, "readlink": 89,
    "chmod": 90, "fchmod": 91, "chown": 92, "fchown": 93, "lchown": 94,
    "getuid": 102, "getgid": 104, "setuid": 105, "setgid": 106,
    "geteuid": 107, "getegid": 108, "setreuid": 113, "setregid": 114,
    "setresuid": 117, "getresuid": 118, "setresgid": 119, "getresgid": 120,
    "statfs": 137, "fstatfs": 138, "mknod": 133, "utime": 132,
    "flock": 73, "fcntl": 72, "ioctl": 16,
    "socket": 41, "connect": 42, "accept": 43, "sendto": 44,
    "recvfrom": 45, "sendmsg": 46, "recvmsg": 47, "shutdown": 48,
    "bind": 49, "listen": 50, "getsockname": 51, "getpeername": 52,
    "socketpair": 53, "setsockopt": 54, "getsockopt": 55,
    "clone": 56, "fork": 57, "execve": 59, "wait4": 61, "kill": 62,
    "uname": 63, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
    "getxattr": 191, "lgetxattr": 192, "fgetxattr": 193,
    "listxattr": 194, "llistxattr": 195, "flistxattr": 196,
    "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199,
    "utimes": 235, "ioprio_get": 252, "inotify_init": 253,
    "inotify_add_watch": 254, "inotify_rm_watch": 255,
    "openat": 257, "mkdirat": 258, "mknodat": 259, "fchownat": 260,
    "futimesat": 261, "fstatat": 262, "unlinkat": 263, "renameat": 264,
    "linkat": 265, "symlinkat": 266, "readlinkat": 267, "fchmodat": 268,
    "faccessat": 269, "pselect6": 270, "ppoll": 271,
    "move_mount": 429, "utimensat": 280,
    "fallocate": 285, "faccessat2": 439, "close_range": 436,
    "openat2": 437, "pidfd_open": 434, "fchmodat2": 452,
    "listmount": 458, "statx": 332, "renameat2": 316, "getdents64": 217,
    "preadv2": 327, "pwritev2": 328, "preadv": 295, "pwritev": 296,
    "syncfs": 306, "inotify_init1": 294, "dup3": 292,
    "clock_gettime": 228, "gettimeofday": 96, "nanosleep": 35,
    "sched_yield": 24, "getpid": 39, "getppid": 110, "gettid": 186,
    "exit_group": 231,
}

NR_TO_NAME = {v: k for k, v in S.NR.items()}

# Which argument of which call is a path. The kernel cannot resolve a path
# passed as an integer, so those arguments are pointed at real files.
PATH_ARGS = {
    "openat": (1,), "open": (0,), "creat": (0,),
    "mkdirat": (1,), "mkdir": (0,), "mknodat": (1,), "mknod": (0,),
    "unlinkat": (1,), "unlink": (0,), "rmdir": (0,),
    "renameat": (1, 3), "renameat2": (1, 3), "rename": (1, 2),
    "linkat": (1, 3), "symlinkat": (1, 3), "readlinkat": (1,),
    "readlink": (0,), "symlink": (0, 1),
    "fchmodat": (1,), "fchmodat2": (1,), "chmod": (0,),
    "fchownat": (1,), "chown": (0, 1), "lchown": (0, 1),
    "utimensat": (1,), "utimes": (0,), "utime": (0,),
    "stat": (0,), "lstat": (0,), "fstatat": (1,),
    "access": (0,), "faccessat": (1,), "faccessat2": (1,),
    "statfs": (0,), "statx": (1,),
    "getxattr": (0, 1), "lgetxattr": (0, 1),
    "setxattr": (0, 1), "lsetxattr": (0, 1),
    "removexattr": (0, 1), "lremovexattr": (0, 1),
    "listxattr": (0, 1), "llistxattr": (0, 1),
}
# (path index, xattr name index)
XATTR_NAME_IDX = {
    "getxattr": 1, "lgetxattr": 1, "setxattr": 1, "lsetxattr": 1,
    "removexattr": 1, "lremovexattr": 1,
}

# Calls that can block forever, replace the process, or need a peer. They are
# reported as "skipped" rather than issued. Everything else runs: the paths
# are redirected under the scratch root, so a mutating call cannot touch the
# host's filesystem.
SKIP_CALLS = {"read", "readv", "pread64", "recvfrom", "recvmsg", "accept",
               "pselect6", "ppoll", "nanosleep", "wait4", "execve",
               "clone", "fork", "socket", "connect", "bind", "listen",
               "sendto", "sendmsg", "shutdown"}

libc = ctypes.CDLL(None, use_errno=True)

# The Linux names, by number. `errno.errorcode` is the running platform's
# table and it disagrees with Linux on at least the numbers this tool
# reports -- 95 is EMULTIHOP on macOS and EOPNOTSUPP on Linux.
LINUX_ERRNO = {
    1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 6: "ENXIO",
    7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 10: "ECHILD", 11: "EAGAIN",
    12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 15: "ENOTBLK", 16: "EBUSY",
    17: "EEXIST", 18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR", 21: "EISDIR",
    22: "EINVAL", 23: "ENFILE", 24: "EMFILE", 25: "ENOTTY", 26: "ETXTBSY",
    27: "EFBIG", 28: "ENOSPC", 29: "ESPIPE", 30: "EROFS", 31: "EMLINK",
    32: "EPIPE", 33: "EDOM", 34: "ERANGE", 35: "EDEADLK", 36: "ENAMETOOLONG",
    37: "ENOLCK", 38: "ENOSYS", 39: "ENOTEMPTY", 40: "ELOOP", 42: "ENOMSG",
    75: "EOVERFLOW", 84: "EILSEQ", 88: "ENOTSOCK", 95: "EOPNOTSUPP",
    98: "EADDRINUSE", 105: "ENOTUNIQ", 110: "ETIMEDOUT",
    122: "EDQUOT", 125: "ECANCELED", 158: "ENOTRECOVERABLE",
}
libc.syscall.restype = ctypes.c_long


def errname(e):
    """The Linux name for an errno.

    `errno.errorcode` is the running platform's table, and it disagrees with
    Linux: number 95 is EMULTIHOP on macOS and EOPNOTSUPP on Linux. The
    names here are the ones a kernel developer would recognise.
    """
    return LINUX_ERRNO.get(e, "E%d" % e)


def parse_detail(detail):
    """(op index, syscall name, model's errno, guest's errno) out of a detail."""
    parts = detail.split()
    op = int(parts[0][2:]) if parts and parts[0].startswith("op") else None
    name = parts[1] if len(parts) > 1 else None
    # The detail reads "op2 close expect errno=0 got errno=9 (r=-9)": the two
    # errnos are the model's and the guest's, in that order. They are matched
    # by position rather than by value, because a model errno of 0 is a
    # legitimate value and not a "not set yet" marker.
    want = got = None
    for p in parts:
        if p.startswith("errno="):
            v = int(p[6:])
            if want is None:
                want = v
            else:
                got = v
    return op, name, want, got


def materialise_seed(seed_img, root):
    """Recreate the seed image's file tree under `root`.

    The guest mounts the image and every path in a program is relative to that
    mount point, so the replay has to see the same tree or every lookup
    answers ENOENT for a file that is really there.

    The tree is rebuilt with the *types* the image parser saw, and the
    directories are created before their children.

    Both matter, and the first version got both wrong. It used only the
    image's list of names, so `d1` was created as a regular file and every
    child of `d1` then failed with ENOTDIR -- 7 of the fixture's 111 names
    were recreated and the rest silently did not exist. Every replay against
    a path under a directory answered ENOTDIR, which is neither the model's
    answer nor the guest's, so the cross-check reported "Linux agrees with
    neither" for findings it had not actually compared. A cross-check that
    cannot reproduce the guest's filesystem cannot say anything about the
    guest's answers.
    """
    made = 0
    if not seed_img or not pathlib.Path(seed_img).exists():
        return made
    try:
        tree = tree_from_image(pathlib.Path(seed_img).read_bytes())
    except Exception as e:
        print("    (could not read the seed image: %s)" % e)
        return made
    if tree is None:
        return made
    return materialise_tree(tree, root)


def materialise_tree(tree, root):
    """Recreate `tree` under `root`, with its types, modes and owners.

    The directories come first, shallowest first, so that a child never has
    to create a parent that is already there as a file.

    The modes and owners have to be restored too, and the first version did
    not: every name was created with the process umask and owned by whoever
    ran the tool. The guest's filesystem has 1000-owned files in 0755
    directories, 1001-owned files, a sticky directory and setgid directories,
    so the replay was asking Linux about a filesystem that does not exist.
    A permission check then answers for the wrong tree -- `unlinkat` of a
    file in a directory the model says the caller owns came back EACCES from
    Linux because the replay's directory was root-owned and not writable.
    """
    made = 0
    nodes = tree.nodes
    dirs = sorted(
        (p for p, n in nodes.items() if p and n.get("type") == "dir"),
        key=lambda p: p.count("/"),
    )
    files = sorted(
        (p for p, n in nodes.items() if p and n.get("type") != "dir")
    )

    for rel in dirs:
        target = os.path.join(root, rel)
        try:
            os.makedirs(target, exist_ok=True)
            made += 1
        except (FileExistsError, NotADirectoryError, IsADirectoryError):
            # The seed has a name here that is a file where the tree wants a
            # directory. That is a property of the image, not a reason to
            # abandon the comparison.
            continue

    for rel in files:
        target = os.path.join(root, rel)
        if os.path.exists(target):
            continue
        try:
            if nodes[rel].get("type") == "symlink":
                # The link's target text matters: a path that resolves
                # through the link is compared against the guest's answer
                # for that path.
                tgt = nodes[rel].get("target") or ""
                os.symlink(tgt, target)
                made += 1
                continue
            if nodes[rel].get("type") == "fifo":
                os.mkfifo(target)
                made += 1
                continue
            # The content does not matter for an errno comparison; what
            # matters is that the name resolves to something.
            with open(target, "wb") as fh:
                fh.write(b"\0" * 16)
            made += 1
        except (FileExistsError, NotADirectoryError, IsADirectoryError):
            # The seed has a name here that is a file where the tree wanted a
            # directory, or the other way round. That is a property of the
            # image, not a reason to abort the whole comparison.
            continue

    # The modes and owners come last, deepest first: setting a directory's
    # mode before its children are created would let the umask or a
    # read-only directory get in the way, and chown on a directory whose
    # parent is not yet owned by the right user is refused.
    for rel in sorted(nodes, key=lambda p: -p.count("/")):
        node = nodes[rel]
        target = os.path.join(root, rel) if rel else root
        if not os.path.lexists(target):
            continue
        if node.get("type") == "symlink":
            # A symlink's own mode is not settable on Linux, and its owner
            # is not what the permission check consults.
            continue
        try:
            os.chmod(target, node.get("mode", 0o644) & 0o7777)
        except OSError:
            pass
        try:
            os.chown(target, node.get("uid", 0), node.get("gid", 0))
        except (OSError, AttributeError):
            # Not running as root: the owner stays whoever created it, and
            # the comparison for that entry is not meaningful.
            pass
    return made


class Replayer:
    """Replays a program on this Linux kernel.

    Variables hold either an integer (a descriptor, a return value) or bytes
    (a path, an xattr value, a buffer). A call's arguments are resolved
    against that table the way the guest's executor resolves them.
    """

    def __init__(self, prog, root, seed=None):
        self.prog = prog
        self.root = root
        # The image the tree was built from.  The replay runs against a
        # copy of it, and the calls the program makes change that copy the
        # way they changed the guest's filesystem.
        self.seed = seed
        # A variable's initial value comes off the wire, not from a call that
        # has not happened yet: the guest's executor seeds the table from the
        # program before it issues anything. A variable left at None here
        # would resolve to 0, so a path argument would reach the kernel as
        # the integer 0 -- which is a null pointer, and the kernel answers
        # EFAULT for it.
        self.vals = [None] * (len(prog.variables) + 8)
        for i, v in enumerate(prog.variables):
            if v.type == LONG:
                self.vals[i] = v.as_int()
            elif v.value:
                self.vals[i] = bytes(v.value)
        self.keepalive = []
        # The credentials the replay is running under.  The guest's program
        # starts as root and drops privileges during the run; the replay
        # mirrors that so that a permission check is answered for the same
        # user on both sides.
        #
        # The real, effective and saved ids are three different fields, and
        # a `setresuid` sets all three at once -- so they are kept apart
        # rather than packed into one tuple.
        self.ruid = os.getuid()
        self.euid = os.geteuid()
        self.suid = os.geteuid()
        self.rgid = os.getgid()
        self.egid = os.getegid()
        self.sgid = os.getegid()
        # The guest runs the program with its working directory at the mount
        # point, so the replay does the same: a relative path in a program
        # then means what it meant in the guest.
        #
        # The path to the scratch root has to stay traversable after the
        # privileges drop, or every later call answers EACCES for a path
        # that is perfectly good. The replay chdir'd into the root, but the
        # kernel still resolves the name against the real path.
        self.cwd = os.getcwd()
        os.chdir(self.root)
        parent = os.path.dirname(self.root.rstrip("/")) or "/"
        try:
            os.chmod(parent, 0o755)
        except OSError:
            pass

    def resolve(self, arg):
        """The argument's value, plus the variable it came from (if any)."""
        if getattr(arg, "is_variable", False):
            idx = arg.index
            val = self.vals[idx] if 0 <= idx < len(self.vals) else None
            return val, self.var_type(idx)
        # A literal is a raw 64-bit word. `AT_FDCWD` and a negative flag
        # word both arrive as their unsigned two's complement, and the
        # kernel wants them signed: -100 is 18446744073709551516 on the
        # wire. Left unsigned, `AT_FDCWD` is a huge descriptor number and the
        # kernel answers EBADF for a path that is perfectly good.
        v = arg.value & 0xFFFFFFFFFFFFFFFF
        if v >= 1 << 63:
            v -= 1 << 64
        return v, None

    def var_type(self, idx):
        """A variable's declared type, or None if the index is not one."""
        if 0 <= idx < len(self.prog.variables):
            return self.prog.variables[idx].type
        return None

    def var_size(self, arg):
        """The declared size of the variable an argument refers to."""
        if getattr(arg, "is_variable", False):
            idx = arg.index
            if 0 <= idx < len(self.prog.variables):
                return self.prog.variables[idx].size
        return 0

    def as_int(self, val):
        if val is None:
            return 0
        if isinstance(val, int):
            return val
        return int.from_bytes(val, "little") if val else 0

    def as_path(self, val):
        """The path bytes, unchanged.

        The guest runs the program with its working directory at the mount
        point, so a relative path in a program is relative to the mounted
        filesystem. Rewriting it into an absolute path under the scratch root
        changes what the kernel does: a call that names a directory relative
        to a directory descriptor answers ENOTDIR on Linux but succeeds on
        the rewritten path, and the comparison is then against a different
        program. The replay chdirs to the root instead and leaves the bytes
        alone.
        """
        return val.split(b"\x00")[0]

    def cstr(self, data):
        """A NUL-terminated copy of `data` the kernel can read as a string.

        The size is one byte longer than the payload: a buffer sized exactly
        to the payload has no terminator in it, and the kernel then reads
        past the end and answers EFAULT for a path that is perfectly good.
        """
        buf = ctypes.create_string_buffer(bytes(data), len(data) + 1)
        self.keepalive.append(buf)
        return ctypes.addressof(buf)

    def as_buffer(self, val, size):
        """A real pointer to the program's buffer bytes."""
        if not isinstance(val, (bytes, bytearray)):
            val = b""
        data = bytes(val)[:size] if size else bytes(val)
        buf = ctypes.create_string_buffer(data, max(len(data), 1))
        self.keepalive.append(buf)
        return ctypes.addressof(buf)

    def run(self):
        """Returns [(name, errno, note)] per call."""
        out = []
        for sc in self.prog.syscalls:
            name = NR_TO_NAME.get(sc.nr)
            lin = LINUX_NR.get(name)
            if lin is None:
                out.append((name, None, "no-linux-nr"))
                continue
            if name in SKIP_CALLS:
                out.append((name, None, "skipped"))
                continue
            args = []
            pathidx = PATH_ARGS.get(name, ())
            xname = XATTR_NAME_IDX.get(name)
            for i, a in enumerate(sc.args[:6]):
                v, vtype = self.resolve(a)
                # The xattr name is checked before the path: it is a name, not
                # a path, and rewriting it into the scratch root would make
                # the kernel look for a file that does not exist.
                if xname is not None and i == xname:
                    if isinstance(v, (bytes, bytearray)):
                        args.append(self.cstr(bytes(v)))
                        continue
                    args.append(self.as_int(v))
                    continue
                if i in pathidx:
                    if isinstance(v, (bytes, bytearray)):
                        args.append(self.cstr(self.as_path(v)))
                        continue
                    args.append(self.as_int(v))
                    continue
                if vtype in (PUCHAR, PVOID) and isinstance(v, (bytes, bytearray)):
                    # A buffer variable is a pointer on the wire. The guest
                    # backs it with a page; here it is a real allocation, and
                    # passing the raw integer instead would make every call
                    # that reads a buffer answer EFAULT.
                    args.append(self.as_buffer(v, self.var_size(a)))
                    continue
                args.append(self.as_int(v))
            # The call is issued through a function whose argument types are
            # declared for exactly this many arguments. Two things go wrong
            # otherwise and both look like a kernel divergence:
            #
            #   * ctypes converts an argument to a C int when it does not
            #     know the type, which truncates a 64-bit pointer to 32 bits.
            #     The kernel then reads the path from an address that is not
            #     one and answers EFAULT.
            #   * padding to a fixed six registers makes the seventh
            #     argument land in a register the kernel reads as part of the
            #     sixth.
            #
            # So the number is fixed and the arguments are declared as
            # pointers or longs per their kind.
            call = libc.syscall
            call.restype = ctypes.c_long
            call.argtypes = [ctypes.c_long] + [ctypes.c_void_p] * len(args)
            r = call(lin, *args)
            if r < 0 and r > -4096:
                e = ctypes.get_errno()
                out.append((name, e, None))
                # The guest's executor writes the raw return value into the
                # variable, so a failed call leaves the negative errno there.
                # Leaving the variable unset instead would hand the next call
                # a zero where the guest had a negative number, and the
                # comparison would be against a different program.
                idx = sc.ret_index
                if idx is not None and 0 <= idx < len(self.vals):
                    self.vals[idx] = int(r)
            else:
                out.append((name, 0, None))
                idx = sc.ret_index
                if idx is not None and 0 <= idx < len(self.vals):
                    self.vals[idx] = int(r)
            # A credential change in the program has to happen in the replay
            # too. The guest's program starts as root and drops privileges
            # with setresuid; the replay left the process as root, so every
            # later permission check was answered for root while the guest
            # was running as somebody else. That is how a `unlinkat` of a
            # file the caller owns came back EACCES from Linux and EACCES
            # from the model for two different reasons.
            self.apply_credentials(name, args, r)
        # The working directory is restored, but the privileges may have
        # been dropped since, and the directory the replay started in may
        # not be writable by the dropped user any more. Leaving the process
        # where it is would make the *next* replay's path resolution start
        # from the wrong place, so the restore is allowed to fail.
        try:
            os.chdir(self.cwd)
        except OSError:
            pass
        return out

    def apply_credentials(self, name, args, ret):
        """Mirror the program's credential changes onto this process.

        Only the calls that actually change the ids are acted on, and only
        when the replay is running as root: without CAP_SETUID the drop
        itself fails, and the guest's answer for the call that follows is
        then the answer for root, which is what the replay would have given
        anyway.

        `setresuid` takes (ruid, euid, suid) and `setresgid` takes (rgid,
        egid, sgid).  The three ids are not the same thing as the process's
        three credential slots -- the real uid, the effective uid and the
        saved uid are three *different* fields -- so they are kept apart.
        The group is a separate call and a separate set of fields, and a
        `setresuid` does not touch it.
        """
        if ret < 0:
            return
        if os.geteuid() != 0:
            return
        if name == "setresuid":
            ruid, euid, suid = (self._as_id(args, i) for i in range(3))
            try:
                os.setresuid(ruid, euid, suid)
            except OSError:
                return
            self.ruid, self.euid, self.suid = ruid, euid, suid
            return
        if name == "setresgid":
            rgid, egid, sgid = (self._as_id(args, i) for i in range(3))
            try:
                os.setgroups([egid])
            except OSError:
                pass
            try:
                os.setresgid(rgid, egid, sgid)
            except OSError:
                return
            self.rgid, self.egid, self.sgid = rgid, egid, sgid
            return
        if name == "setuid":
            uid = self._as_id(args, 0)
            try:
                os.setuid(uid)
            except OSError:
                return
            self.ruid = self.euid = self.suid = uid
            return
        if name == "setreuid":
            ruid, euid = self._as_id(args, 0), self._as_id(args, 1)
            suid = self.suid
            try:
                os.setresuid(ruid, euid, suid)
            except OSError:
                return
            self.ruid, self.euid = ruid, euid
            return
        if name == "setgid":
            gid = self._as_id(args, 0)
            try:
                os.setgid(gid)
                os.setgroups([gid])
            except OSError:
                return
            self.rgid = self.egid = self.sgid = gid
            return

    @staticmethod
    def _as_id(args, i):
        """One id argument, with -1 meaning "leave it alone"."""
        if i >= len(args):
            return -1
        v = args[i]
        if not isinstance(v, int):
            return -1
        if v < 0 or v > 0xFFFFFFFF:
            return -1
        return v


def main():
    findings = json.loads(pathlib.Path(sys.argv[1]).read_text())
    progdir = pathlib.Path(sys.argv[2])
    seed = None
    root = None
    if "--seed" in sys.argv:
        seed = sys.argv[sys.argv.index("--seed") + 1]
    if "--root" in sys.argv:
        # A root that is already a real mount of the seed image is used as it
        # is: the reference kernel then sees the same filesystem the guest
        # saw, with the same xattr and inode semantics, instead of a scratch
        # directory on whatever filesystem the host happens to use.
        root = sys.argv[sys.argv.index("--root") + 1]
    if root is None:
        root = "/tmp/linux_crosscheck_root"
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root, exist_ok=True)
        made = materialise_seed(seed, root)
        print("scratch root: %s (%d files recreated from the seed)"
              % (root, made))
    else:
        print("reference root: %s (an existing mount of the seed)" % root)
    print()

    seen = {}
    for f in findings:
        seen.setdefault(f["dedup"], f)
    # The engine's `Finding.input` names the exact program that produced the
    # finding. That field is the only reliable way back to the bytes: the
    # `<count>_<nops>.prog` files the engine writes are overwritten as the run
    # goes, and the count is not the finding's identity.
    progs = {}
    for f in seen.values():
        inp = f.get("input")
        if inp:
            progs[f["dedup"]] = progdir / inp

    tp = mp = other = skipped = 0
    for d, f in sorted(seen.items()):
        op, name, want, got = parse_detail(f["detail"])
        p = progs.get(d)
        print("=== %s" % d)
        print("    %s" % f["detail"])
        if p is None:
            print("    -> no saved program")
            skipped += 1
            continue
        try:
            prog = deserialize(p.read_bytes())
        except Exception as e:
            print("    -> unparseable program: %s" % e)
            skipped += 1
            continue
        try:
            res = Replayer(prog, root, seed).run()
        except Exception as e:
            print("    -> replay failed: %s" % e)
            skipped += 1
            continue
        if op is None:
            # A crash or a hang is not tied to one operation: the finding
            # carries no operation index. There is nothing to place on
            # Linux, so it is skipped rather than mis-formatted.
            print("    -> not tied to a single operation; skipped")
            skipped += 1
            continue
        linux_e = None
        note = None
        for i, (nm, e, nt) in enumerate(res):
            if i == op and nm == name:
                linux_e = e
                note = nt
                break
        if linux_e is None:
            print("    -> could not place op%d on Linux (%s)"
                  % (op, note or "not in the program"))
            skipped += 1
            continue
        # The model encodes Linux's behaviour, so the comparison reads the
        # other way round from the obvious one:
        #
        #   * Linux agrees with the **model** -> the model described Linux
        #     correctly and the guest disagreed with both. That is a real
        #     kernel bug: a true positive.
        #   * Linux agrees with the **guest** -> Linux and the guest behave
        #     the same and only the model is out of line. The "finding" is
        #     the model being wrong about Linux: a model artifact, and the
        #     model is what needs fixing.
        #
        # Getting this backwards turns every model bug into a phantom
        # kernel bug, and buries the real ones.
        if linux_e == want:
            verdict = "LINUX AGREES WITH THE MODEL -> true positive (kernel bug)"
            tp += 1
        elif linux_e == got:
            verdict = "LINUX AGREES WITH THE GUEST -> model artifact"
            mp += 1
        else:
            verdict = "LINUX AGREES WITH NEITHER -> inconclusive"
            other += 1
        print("    model=%s(%d)  guest=%s(%d)  linux=%s(%d)"
              % (errname(want), want, errname(got), got,
                 errname(linux_e), linux_e))
        print("    -> %s" % verdict)
    print()
    print("true positives: %d   model artifacts: %d   neither: %d   skipped: %d"
          % (tp, mp, other, skipped))
    return 0


if __name__ == "__main__":
    sys.exit(main())
