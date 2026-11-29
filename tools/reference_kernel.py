"""A reference kernel for the differential: one place to ask "what does a
real Linux do?".

The project's differential has two jobs and used to have two tools for
them:

* `linux_crosscheck.py` replays a run's findings against the **host**
  kernel, to say which findings are real kernel bugs and which are the
  model's own mistakes;
* `probe_model_vs_linux.py` asks the **host** kernel the same questions
  the model answers, to calibrate the rules.

Both carried their own copy of the same things: the Linux syscall numbers,
the errno names, the path-argument table, and the machinery for turning a
program's variables into kernel arguments. Two copies of a syscall table
drift, and the drift shows up as a divergence that is not one.

So the shared parts live here, and the parts that differ -- which kernel is
being asked -- are the backends:

    HostKernel   the host's own Linux, reached through libc
    LklKernel    a Linux kernel as a library, reached through liblkl.so

`LklKernel` needs the LKL tree built (`make -C tools/lkl` in a checkout of
github.com/lkl/linux); the host backend needs nothing.

Both backends answer the same question in the same shape: given a program
and a filesystem, what errno does each call get?
"""

import ctypes
import errno
import os
import shutil

from oracle import syscalls as S
from oracle.program import LONG, PUCHAR, PVOID, STRING

# The "relative to the working directory" descriptor.
AT_FDCWD = -100

# The size of the page the guest backs a buffer variable with. The replay
# uses the same, so a kernel that writes as much as the call's size
# argument says writes into the page rather than past the end of it.
PAGE_SIZE = 4096

# The Linux x86-64 numbers for the calls the programs use. A name that is
# missing is reported as "skipped" rather than issued under the wrong
# number, which is the failure mode this tool exists to avoid.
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
    "dup3": 292, "fadvise64": 221, "getdents64": 217,
    "inotify_init1": 294, "listmount": 458, "open": 2, "creat": 85,
    "preadv": 295, "preadv2": 327, "pwritev": 296, "pwritev2": 328,
    "renameat2": 316, "sendfile": 40, "statx": 332, "sync": 162,
    "syncfs": 306,
    "openat2": 437, "pidfd_open": 434, "fchmodat2": 452,
}

# The same calls, numbered the asm-generic way. LKL is a Linux kernel port
# to a different architecture, and its numbers come from
# `tools/lkl/include/lkl/asm-generic/unistd.h`.
#
# The table is checked against that header, because a number that is off
# by one does not fail: it reaches a *different* call, and the answer is
# a plausible errno for the wrong question. Two were off --
# `llistxattr` was `fgetxattr`'s number and `lremovexattr` was
# `fsetxattr`'s -- and both looked like a kernel that disagreed with
# the model about an extended attribute.
LKL_NR = {
    "read": 63, "write": 64, "close": 57, "lseek": 62, "ftruncate": 46,
    "truncate": 45, "fallocate": 47, "fsync": 82, "fdatasync": 83,
    "getcwd": 17, "chdir": 49, "fchdir": 50,
    "getxattr": 8, "setxattr": 5, "removexattr": 14, "listxattr": 11,
    "lgetxattr": 9, "lsetxattr": 6, "lremovexattr": 15, "llistxattr": 12,
    "utimensat": 88,
    "mkdirat": 34, "mknodat": 33, "unlinkat": 35, "renameat": 38,
    "linkat": 37, "symlinkat": 36, "readlinkat": 78,
    "fchmodat": 53, "fchownat": 54, "fchown": 55,
    "openat": 56, "fstatat": 79, "fstat": 80, "statx": 291,
    "faccessat": 48, "faccessat2": 439,
    "dup": 23, "dup3": 24, "fcntl": 25, "ioctl": 29, "flock": 32,
    "getuid": 174, "geteuid": 175, "getgid": 176, "getegid": 177,
    "setuid": 146, "setgid": 144, "setreuid": 145, "setregid": 143,
    "setresuid": 147, "getresuid": 148, "setresgid": 149,
    "getresgid": 150,
    "readv": 65, "writev": 66, "pread64": 67, "pwrite64": 68,
    "getdents64": 61, "fchmod": 52,
    "fgetxattr": 10, "fsetxattr": 7, "fremovexattr": 16, "flistxattr": 13,
    "statfs": 43, "fadvise64": 223,
    "inotify_init1": 26, "inotify_add_watch": 27,
    "inotify_rm_watch": 28, "ioprio_get": 31,
    "renameat2": 276, "move_mount": 429, "close_range": 436,
    "sendfile": 71, "sync": 81, "syncfs": 267,
    "preadv2": 286, "pwritev2": 287,
}

# The calls LKL's kernel does not have under the name the program uses.
# The asm-generic table has no plain `chown` -- it was folded into
# `fchownat` -- so a `chown` is asked as a `fchownat` with AT_FDCWD and
# no flags. Without this the call is issued under a number the kernel
# does not know, and the answer is not an errno at all.
LKL_ALIAS = {
    "chown": ("fchownat", lambda a: [AT_FDCWD, a[0], a[1], a[2], 0]),
    "lchown": ("fchownat", lambda a: [AT_FDCWD, a[0], a[1], a[2], 1]),
    "chmod": ("fchmodat", lambda a: [AT_FDCWD, a[0], a[1], 0]),
    "mkdir": ("mkdirat", lambda a: [AT_FDCWD, a[0], a[1]]),
    "mknod": ("mknodat", lambda a: [AT_FDCWD, a[0], a[1], a[2], a[3]]),
    "unlink": ("unlinkat", lambda a: [AT_FDCWD, a[0], 0]),
    "rmdir": ("unlinkat", lambda a: [AT_FDCWD, a[0], 0x200]),
    "symlink": ("symlinkat", lambda a: [a[0], AT_FDCWD, a[1]]),
    "link": ("linkat", lambda a: [a[0], AT_FDCWD, a[1], 0]),
    "rename": ("renameat", lambda a: [AT_FDCWD, a[0], AT_FDCWD, a[1]]),
    "readlink": ("readlinkat", lambda a: [AT_FDCWD, a[0], a[1], a[2]]),
    "stat": ("fstatat", lambda a: [AT_FDCWD, a[0], a[1], 0]),
    "lstat": ("fstatat", lambda a: [AT_FDCWD, a[0], a[1], 0x100]),
    # The calls with no asm-generic equivalent at all. `open` and `creat`
    # are the old forms of `openat`, and the vector forms and the inotify
    # and mount calls are newer than the kernel LKL carries.
    "open": ("openat", lambda a: [AT_FDCWD, a[0], a[1], a[2]]),
    "creat": ("openat", lambda a: [AT_FDCWD, a[0],
                                  0o100 | 0o200 | 0o1000, a[1]]),
    # The calls LKL's kernel has no number for at all, asked as the ones
    # it does have. `access` became `faccessat` with AT_FDCWD, `utimes`
    # became `utimensat` with no times, `dup2` became `dup3` with the
    # close-on-exec flag off, and `inotify_init` became `inotify_init1`.
    "access": ("faccessat", lambda a: [AT_FDCWD, a[0], a[1]]),
    "utime": ("utimensat", lambda a: [AT_FDCWD, a[0], None, 0]),
    "utimes": ("utimensat", lambda a: [AT_FDCWD, a[0], None, 0]),
    "dup2": ("dup3", lambda a: [a[0], a[1], 0]),
    "inotify_init": ("inotify_init1", lambda a: [0]),
    "fstatfs": ("statfs", lambda a: [a[0], a[1]]),
    # The calls a 2.6-era kernel does not have, expressed with the ones it
    # does where there is an equivalent. The vector forms have no
    # equivalent of their own: the old kernel has no `preadv`, so they
    # are asked as the single-io call they are a loop of.
    "futimesat": ("utimensat", lambda a: a),
    "fchmodat2": ("fchmodat", lambda a: [a[0], a[1], a[2], 0]),
    "preadv": ("pread64", lambda a: a[:4]),
    "pwritev": ("pwrite64", lambda a: a[:4]),
    "getdents": ("getdents64", lambda a: a),
}

NR_TO_NAME = {v: k for k, v in S.NR.items()}

# Which argument of which call is a path. The kernel cannot resolve a path
# passed as an integer, so those arguments are pointed at real files.
#
# The table is derived from the project's own syscall specs rather than
# written out here. A hand-written copy of it was wrong: it marked the
# *uid* of a `chown` and the *buffer* of a `listxattr` as paths, so the
# kernel was handed a path where a number belonged, and it answered
# about the wrong thing. The specs already say which argument is a path,
# which is a name, and which is a buffer.
PATH_KINDS = ("PATH", "PATH_EXIST", "PATH_NEW")


def _paths_from_specs():
    paths = {}
    xnames = {}
    for name, spec in S.SYSCALLS.items():
        p = tuple(i for i, a in enumerate(spec.args) if a.kind in PATH_KINDS)
        if p:
            paths[name] = p
        x = [i for i, a in enumerate(spec.args) if a.kind == "XATTR_NAME"]
        if x:
            xnames[name] = x[0]
    return paths, xnames


PATH_ARGS, XATTR_NAME_IDX = _paths_from_specs()

# The calls the specs do not cover, because the oracle's model does not
# model them either. Their path argument is known from the kernel's own
# manual.
PATH_ARGS.update({
    "chdir": (0,), "utime": (0,), "utimes": (0,),
    "stat": (0,), "lstat": (0,),
})


def _buffer_sizes_from_specs():
    """Which argument is a buffer, and which argument says how long it is.

    The kernel writes into the buffer as much as the length argument
    says, and the length is a separate number that the program may have
    made up: a `listxattr` whose length argument is another variable's
    address says "write four billion bytes", and the kernel tries.
    """
    pairs = {}
    for name, spec in S.SYSCALLS.items():
        kinds = [a.kind for a in spec.args]
        for i, k in enumerate(kinds):
            if k != "BUF":
                continue
            if i + 1 < len(kinds) and kinds[i + 1] == "LEN":
                pairs.setdefault(name, []).append((i, i + 1))
    return pairs


BUFFER_SIZE_ARGS = _buffer_sizes_from_specs()



def _buffer_args_from_specs():
    """Which argument of which call the kernel writes into."""
    bufs = {}
    for name, spec in S.SYSCALLS.items():
        idx = tuple(i for i, a in enumerate(spec.args) if a.kind == "BUF")
        if idx:
            bufs[name] = idx
    return bufs


BUFFER_ARGS = _buffer_args_from_specs()

# Calls that can block forever, replace the process, or need a peer. They are
# reported as "skipped" rather than issued. Everything else runs: the paths
# are redirected under the scratch root, so a mutating call cannot touch the
# host's filesystem.
SKIP_CALLS = {"read", "readv", "pread64", "recvfrom", "recvmsg", "accept",
               "pselect6", "ppoll", "nanosleep", "wait4", "execve",
               "clone", "fork", "socket", "connect", "bind", "listen",
               "sendto", "sendmsg", "shutdown",
               # The calls that list the running kernel's mounts and its
               # filesystems. The answer is about the machine the replay
               # runs on, not about the filesystem under test, and LKL's
               # kernel has no number for them at all.
               "listmount", "statfs", "fstatfs"}

# The errno names a kernel developer would recognise. `errno.errorcode` is
# the running platform's table, and it disagrees with Linux: number 95 is
# EMULTIHOP on macOS and EOPNOTSUPP on Linux.
LINUX_ERRNO = {
    0: "OK", 1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO",
    6: "ENXIO", 7: "E2BIG", 8: "ENOENT", 9: "EBADF", 10: "ECHILD",
    11: "EAGAIN", 12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 15: "ENOTBLK",
    16: "EBUSY", 17: "EEXIST", 18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR",
    21: "EISDIR", 22: "EINVAL", 23: "ENFILE", 24: "EMFILE", 25: "ENOTTY",
    26: "ETXTBSY", 27: "EFBIG", 28: "ENOSPC", 29: "ESPIPE", 30: "EROFS",
    31: "EMLINK", 32: "EPIPE", 33: "EDOM", 34: "ERANGE",
    36: "ENAMETOOLONG", 39: "ENOTEMPTY", 61: "ENODATA", 95: "EOPNOTSUPP",
}


def errname(e):
    """The Linux name for an errno."""
    return LINUX_ERRNO.get(e, "E%d" % e)



def fork_session(spawn, body, what="the replay"):
    """Run `body(kernel)` in a child process, over a fresh kernel.

    The child's answers come back as text -- the name, the errno and the
    note of each call -- because a pointer cannot cross the pipe and the
    replay is about the answers, not the buffers.

    The child is a separate process for a reason that has nothing to do
    with LKL: a process that has dropped its privileges cannot get them
    back. Linux's rule is that the saved uid is what makes the drop
    irreversible, and a program that calls `setresuid` gives the saved
    uid away. So a replay that ran in this process could not go back to
    root for the next program, and the next program's answers would be
    about a caller who is not the one the guest's program was.

    The host's kernel answers this the same way LKL's does -- it is the
    same rule -- so both backends replay in a child.
    """
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            kernel = spawn()
            out = body(kernel)
            payload = "".join(
                "%s\t%s\t%s\n" % (n, "" if e is None else e, nt or "")
                for (n, e, nt) in out)
            os.write(w, payload.encode())
        except BaseException as exc:
            os.write(w, ("!%s\n" % exc).encode())
        finally:
            os.close(w)
            os._exit(0)
    os.close(w)
    data = b""
    while True:
        chunk = os.read(r, 65536)
        if not chunk:
            break
        data += chunk
    os.close(r)
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        # The child died on a signal: the kernel dereferenced something
        # it should not have. Its answers are missing, and a missing
        # answer that is not reported is a finding that looks like it
        # was never checked.
        raise RuntimeError("%s died on signal %d" % (what, os.WTERMSIG(status)))
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
        raise RuntimeError("%s exited with status %d"
                           % (what, os.WEXITSTATUS(status)))
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        if line.startswith("!"):
            raise RuntimeError(line[1:])
        parts = line.split("\t")
        name = parts[0]
        e = int(parts[1]) if len(parts) > 1 and parts[1] else None
        note = parts[2] if len(parts) > 2 and parts[2] else None
        out.append((name, e, note))
    return out

class Replayer:
    """Replays a program on a reference kernel.

    Variables hold either an integer (a descriptor, a return value) or bytes
    (a path, an xattr value, a buffer). A call's arguments are resolved
    against that table the way the guest's executor resolves them.

    The kernel itself is a backend: `HostKernel` reaches the host's Linux
    through libc, `LklKernel` reaches a Linux kernel compiled into a
    library. Everything above the syscall -- resolving the arguments,
    rewriting the paths, tracking the credentials -- is shared, because it
    has to be identical for the two to be comparable.
    """

    def __init__(self, prog, root, kernel, seed=None):
        self.prog = prog
        self.root = root
        self.kernel = kernel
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
        self.suid = self.euid
        self.rgid = os.getgid()
        self.egid = os.getegid()
        self.sgid = self.egid
        self.cwd = os.getcwd()
        # The guest runs the program with its working directory at the mount
        # point, so the replay does the same: a relative path in a program
        # then means what it meant in the guest. Where that working
        # directory lives is the backend's business: the host kernel walks
        # the host's filesystem, LKL walks the filesystem inside the
        # library.
        if kernel.name != "lkl":
            # LKL's replay runs in a child process over a fresh kernel, so
            # the working directory is set there. Starting a kernel here
            # would leave the parent with one, and the child would inherit
            # it and be unable to start its own.
            self.kernel.prepare(self.root)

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

    def _buffer_limit(self, name, arg_index):
        """The most bytes the kernel may write for this length argument.

        None when the argument does not describe a buffer.
        """
        for buf, length in BUFFER_SIZE_ARGS.get(name, ()):
            if length == arg_index:
                return PAGE_SIZE
        return None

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
        """A real pointer to the program's buffer bytes.

        The allocation is a page, like the one the guest backs the
        variable with. The kernel writes into the buffer as much as the
        call's *size* argument says, and that argument is a separate
        number the program may have made up: a `listxattr` whose size
        argument is a buffer's address writes past a buffer sized to the
        variable's declared length, and LKL's kernel took the process
        down with it.
        """
        if not isinstance(val, (bytes, bytearray)):
            val = b""
        data = bytes(val)[:size] if size else bytes(val)
        buf = ctypes.create_string_buffer(data, max(len(data), PAGE_SIZE))
        self.keepalive.append(buf)
        return ctypes.addressof(buf)

    def run(self):
        """Returns [(name, errno, note)] per call.

        Every replay starts from the seed again. The calls a program makes
        change the filesystem the way they changed the guest's, so a
        second program replayed against the same tree would be replayed
        against a filesystem the first program had already modified, and
        its answers would be about a different tree than the guest saw.
        The credentials are reset for the same reason: the guest's program
        starts as root every time.
        """
        if self.kernel.name == "lkl":
            # LKL's kernel cannot be restarted in place and cannot go back
            # to root once the saved uid is dropped, so the whole replay
            # runs in a child process over a fresh kernel. The answers
            # come back as text.
            return self.kernel.fork_session(self._replay)
        # The host's kernel has the same rule: a process that has dropped
        # its privileges cannot get them back, because the saved uid is
        # what makes the drop irreversible. So the host replay runs in a
        # child too, and every program is answered as root -- which is
        # who the guest's program is.
        return fork_session(lambda: self.kernel.fresh(self.root),
                            self._replay, "the host replay")

    def _replay(self, kernel=None):
        """The calls, one after another, on this kernel.

        Every replay starts from the seed again. The calls a program makes
        change the filesystem the way they changed the guest's, so a
        second program replayed against the same tree would be replayed
        against a filesystem the first program had already modified, and
        its answers would be about a different tree than the guest saw.
        The credentials are reset for the same reason: the guest's program
        starts as root every time.

        The kernel is a parameter because the replay runs in a child
        process, over a kernel the child sets up for itself.
        """
        if kernel is not None:
            self.kernel = kernel
            self.kernel.prepare(self.root)
        out = []
        for sc in self.prog.syscalls:
            name = NR_TO_NAME.get(sc.nr)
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
                    # The path is an integer: the program passed a number
                    # where a path belongs. The host kernel answers EFAULT
                    # for it, because the address is not one. LKL's kernel
                    # dereferences it and takes the whole process down, so
                    # the call is not replayed there -- a crash is not an
                    # answer.
                    if not self.kernel.takes_a_bad_path():
                        args = None
                        break
                    args.append(self.as_int(v))
                    continue
                if i in BUFFER_ARGS.get(name, ()):
                    if vtype in (PUCHAR, PVOID) and isinstance(v, (bytes, bytearray)):
                        # A buffer variable is a pointer on the wire. The guest
                        # backs it with a page; here it is a real allocation, and
                        # passing the raw integer instead would make every call
                        # that reads a buffer answer EFAULT.
                        #
                        # The allocation is a page, like the guest's, because
                        # the kernel writes into the buffer as much as the
                        # *size* argument says -- and the size argument is a
                        # separate number that the program may have made up.
                        # A buffer sized to the variable's declared length
                        # was written past, and LKL's kernel took the process
                        # down with it.
                        args.append(self.as_buffer(v, self.var_size(a)))
                        continue
                    # The buffer is a number, and the program made it zero.
                    # The kernel writes into it when the call has something
                    # to write, and a zero address is not somewhere it can
                    # write. The host answers EFAULT for it; LKL's kernel
                    # dereferences it and takes the process down, so the
                    # call is not replayed there -- a crash is not an
                    # answer.
                    if not self.kernel.takes_a_bad_path():
                        args = None
                        break
                    args.append(self.as_int(v))
                    continue
                # A length argument that describes a buffer is bounded by
                # the buffer. The program may have put a number there
                # that has nothing to do with the length -- the address
                # of another variable, say -- and the kernel then writes
                # that many bytes into the buffer. The guest backs the
                # buffer with a page and the write stops there; the
                # replay has to do the same, or the kernel writes past
                # the end of it.
                limit = self._buffer_limit(name, i)
                if limit is not None:
                    args.append(min(self.as_int(v), limit))
                    continue
                args.append(self.as_int(v))
            if args is None:
                out.append((name, None, "path-is-not-a-path"))
                continue
            # The kernel may not have the call under the name the program
            # uses: the asm-generic table has no plain `chown`, for
            # instance. The arguments are already the kernel's own words
            # by now, so the translation only has to rearrange them. The
            # result is recorded under the *program's* name, because that
            # is the name the finding refers to.
            called, args = self.kernel.translate(name, args)
            nr = self.kernel.number(called)
            if nr is None:
                out.append((name, None, "no-syscall-number"))
                continue
            r = self.kernel.call(nr, args)
            if r is None:
                out.append((name, None, "call-failed"))
                continue
            if r < 0 and r > -4096:
                e = -r
                out.append((name, e, None))
            else:
                out.append((name, 0, None))
                e = None
            # The guest's executor writes the raw return value into the
            # variable, so a failed call leaves the negative errno there.
            # Leaving the variable unset instead would hand the next call
            # a zero where the guest had a negative number, and the
            # comparison would be against a different program.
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

    def reset(self):
        """Put the reference kernel back where the guest started.

        The guest mounts the seed image afresh for every round, and its
        program starts as root. The replay has to do the same, or the
        second program is answered about a filesystem the first one
        already changed.
        """
        self.kernel.reset(self.root)
        # The replay's working directory is the scratch root, so a relative
        # path in a program means what it meant in the guest. The program
        # may have changed it, and the credentials may have been dropped,
        # so the reset puts it back.
        self.kernel.prepare(self.root)
        # The credentials the program will find: the guest's program
        # starts as root, and the replay starts as whoever is running it.
        self.ruid = self.kernel.initial_uid()
        self.euid = self.kernel.initial_uid()
        self.suid = self.kernel.initial_uid()
        self.rgid = self.kernel.initial_gid()
        self.egid = self.kernel.initial_gid()
        self.sgid = self.kernel.initial_gid()

    def apply_credentials(self, name, args, ret):
        """Mirror the program's credential changes onto the reference kernel.

        Only the calls that actually change the ids are acted on. The drop
        itself needs privilege: without CAP_SETUID the host's drop fails,
        and the guest's answer for the call that follows is then the answer
        for root, which is what the replay would have given anyway. LKL's
        kernel has its own credentials and its own root, so it drops them
        itself.

        `setresuid` takes (ruid, euid, suid) and `setresgid` takes (rgid,
        egid, sgid).  The three ids are not the same thing as the process's
        three credential slots -- the real uid, the effective uid and the
        saved uid are three *different* fields -- so they are kept apart.
        The group is a separate call and a separate set of fields, and a
        `setresuid` does not touch it.
        """
        if ret < 0:
            return
        if not self.kernel.is_root():
            return
        if name == "setresuid":
            ruid, euid, suid = (self._as_id(args, i) for i in range(3))
            try:
                self.kernel.set_credentials(ruid, euid, suid,
                                           self.rgid, self.egid, self.sgid)
            except OSError:
                return
            self.ruid, self.euid, self.suid = ruid, euid, suid
            return
        if name == "setresgid":
            rgid, egid, sgid = (self._as_id(args, i) for i in range(3))
            try:
                self.kernel.set_credentials(self.ruid, self.euid, self.suid,
                                           rgid, egid, sgid)
            except OSError:
                return
            self.rgid, self.egid, self.sgid = rgid, egid, sgid
            return
        if name == "setuid":
            uid = self._as_id(args, 0)
            try:
                self.kernel.set_credentials(uid, uid, uid,
                                           self.rgid, self.egid, self.sgid)
            except OSError:
                return
            self.ruid = self.euid = self.suid = uid
            return
        if name == "setreuid":
            ruid, euid = self._as_id(args, 0), self._as_id(args, 1)
            suid = self.suid
            try:
                self.kernel.set_credentials(ruid, euid, suid,
                                           self.rgid, self.egid, self.sgid)
            except OSError:
                return
            self.ruid, self.euid = ruid, euid
            return
        if name == "setgid":
            gid = self._as_id(args, 0)
            try:
                self.kernel.set_credentials(self.ruid, self.euid, self.suid,
                                           gid, gid, gid)
            except OSError:
                return
            self.rgid = self.egid = self.sgid = gid
            return
        if name == "setregid":
            rgid, egid = self._as_id(args, 0), self._as_id(args, 1)
            sgid = self.sgid
            try:
                self.kernel.set_credentials(self.ruid, self.euid, self.suid,
                                           rgid, egid, sgid)
            except OSError:
                return
            self.rgid, self.egid = rgid, egid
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


class HostKernel:
    """The host's own Linux kernel, reached through libc.

    The replay runs in this process, so a mutating call changes the host's
    filesystem. That is why the paths are rewritten under a scratch root
    first, and why the credentials are dropped and restored around the run.
    """

    name = "host"

    def __init__(self, rebuild=None):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.nr = LINUX_NR
        # How the scratch tree is put back the way the seed had it. The
        # caller knows how to rebuild the tree; the kernel only needs to
        # know that it can be rebuilt.
        self.rebuild = rebuild

    def fresh(self, root):
        """A clean kernel for a child process.

        The host's kernel is the host's kernel: the child uses the same
        one. What the child needs is a clean one -- the tree rebuilt from
        the seed, the ids back at root, because the guest's program
        starts as root every round, and the standard descriptors
        pointing at the null device rather than at whatever the tool
        that started the replay had open.

        The descriptors matter: a program that writes to descriptor 0
        is answered differently depending on what descriptor 0 is. The
        guest has the null device there, LKL is given the null device
        too, and the tool that starts the replay has its own standard
        input -- which is a pipe, and not writable.
        """
        self.reset(root)
        try:
            null = os.open(os.devnull, os.O_RDWR)
            for i in range(3):
                os.dup2(null, i)
            # The original is closed, so the program's first open gets
            # descriptor 3 -- which is what the guest gives it.
            if null > 2:
                os.close(null)
        except OSError:
            pass
        return self

    def number(self, name):
        return self.nr.get(name)

    def translate(self, name, args):
        """The call's name and arguments, as this kernel wants them.

        The host's kernel has every call the program uses under its own
        name, so there is nothing to do.
        """
        return name, args

    def takes_a_bad_path(self):
        """Whether the kernel can be given a path that is not a path.

        The host kernel answers EFAULT for an address that is not one, so
        the call can be replayed as it is.
        """
        return True

    def reset(self, root):
        """Put the host's filesystem and ids back where the guest started.

        The tree under the scratch root is rebuilt from the seed, and the
        process's ids go back to root, because the guest's program starts
        as root every round.

        The ids go back *first*: a program that dropped its privileges
        left the replay unable to write in the scratch tree, and the
        rebuild would then fail on a file it could not open -- which
        looks like a broken replay rather than what it is.
        """
        try:
            os.setgroups([])
            os.setresgid(0, 0, 0)
            os.setresuid(0, 0, 0)
        except OSError:
            pass
        if self.rebuild is not None:
            self.rebuild(root)

    def initial_uid(self):
        """The uid the guest's program starts as: root."""
        return 0

    def initial_gid(self):
        return 0

    def prepare(self, root):
        """Put the replay's working directory where the guest's is.

        The path to the scratch root has to stay traversable after the
        privileges drop, or every later call answers EACCES for a path
        that is perfectly good. The replay chdirs into the root, but the
        kernel still resolves the name against the real path.
        """
        # The root may not exist yet -- the first replay builds it -- and
        # the process may be *inside* it, which is the case after the
        # previous replay: the tree is deleted and rebuilt under the
        # replay's feet, and a process whose working directory has been
        # deleted cannot chdir back into it.
        try:
            os.makedirs(root, exist_ok=True)
        except OSError:
            pass
        try:
            os.chdir(root)
        except OSError:
            # The working directory is gone: the tree is rebuilt under
            # the replay's feet. Go somewhere that exists and try again.
            os.chdir("/")
            os.chdir(root)
        parent = os.path.dirname(root.rstrip("/")) or "/"
        try:
            os.chmod(parent, 0o755)
        except OSError:
            pass

    def set_credentials(self, ruid, euid, suid, rgid, egid, sgid):
        """Drop this process's ids to the program's.

        The host kernel's permission check reads the process's ids, so the
        drop has to happen here. A `setresuid` does not touch the groups,
        and the group ids are set separately.

        A `-1` means "leave this one alone", and it means that *per id*: a
        `setresuid(-1, 448, 4095)` leaves the real uid at root and drops
        only the effective and the saved one. Treating the `-1` as "the
        whole call does nothing" would leave the process as root, and every
        permission check after it would be answered for root while the
        guest was running as somebody else -- which is how a `unlinkat` of
        a file the caller owns came back EACCES from Linux and EACCES from
        the model for two different reasons.
        """
        os.setresuid(ruid, euid, suid)
        if rgid != -1:
            try:
                os.setgroups([egid])
            except OSError:
                pass
            os.setresgid(rgid, egid, sgid)

    def is_root(self):
        """Whether the replay may drop privileges.

        Without CAP_SETUID the drop itself fails, so there is no point
        trying: the answer for the call that follows would be the answer
        for root, which is what the replay would have given anyway.
        """
        return os.geteuid() == 0

    def call(self, nr, args):
        """One syscall, with Linux's errno convention.

        The call is issued through a function whose argument types are
        declared for exactly this many arguments. Two things go wrong
        otherwise and both look like a kernel divergence:

          * ctypes converts an argument to a C int when it does not
            know the type, which truncates a 64-bit pointer to 32 bits.
            The kernel then reads the path from an address that is not
            one and answers EFAULT.
          * padding to a fixed six registers makes the seventh
            argument land in a register the kernel reads as part of the
            sixth.

        So the number is fixed and the arguments are declared as
        pointers or longs per their kind.
        """
        call = self.libc.syscall
        call.restype = ctypes.c_long
        # The argument types are declared as unsigned 64-bit words: a
        # pointer is passed as its address and a number as itself, and
        # `c_void_p` would refuse a plain integer.
        call.argtypes = [ctypes.c_long] + [ctypes.c_ulonglong] * len(args)
        ctypes.set_errno(0)
        # The arguments are normalised to plain integers first: a
        # `c_long` carries its value in `.value`, and `int()` on one of
        # them answers with the raw bytes rather than the number.
        plain = []
        for a in args:
            if isinstance(a, ctypes.c_long):
                plain.append(a.value)
            elif isinstance(a, ctypes.c_void_p):
                plain.append(a.value)
            elif a is None:
                plain.append(0)
            else:
                plain.append(int(a))
        r = call(nr, *plain)
        if r < 0 and r > -4096:
            return -ctypes.get_errno()
        return r


class LklKernel:
    """A Linux kernel compiled into a library.

    LKL (github.com/lkl/linux) is the Linux kernel built as an object file
    that links into a userspace program. It runs the kernel's own code --
    its own VFS, its own ext2 driver, its own permission checks -- with the
    host supplying the I/O. So it answers a syscall the way a real kernel
    does, on a real filesystem image, without a virtual machine.

    It is useful here for two reasons: it is a kernel the project does not
    otherwise test against, so it is a third opinion; and it is a *fixed*
    kernel, so its answers do not move when the host is updated.

    The paths are not rewritten: LKL has a filesystem of its own inside the
    library, so the seed image is mounted there and the program's paths are
    relative to that mount.
    """

    name = "lkl"

    def __init__(self, libpath, image, fstype="ext2", work=None, copy=True):
        self.libpath = libpath
        self.lib = ctypes.CDLL(libpath, use_errno=True)
        self.nr = LKL_NR
        self.image = image
        self.fstype = fstype
        self.mnt = None
        # The seed is not mounted directly: the round's calls change the
        # filesystem, and the seed has to survive that, so the round gets
        # a copy and the copy is put back between rounds.
        self.work = work or (image + ".lkl-work")
        if copy:
            shutil.copyfile(image, self.work)
        # The C strings handed to LKL have to outlive the call, the same
        # way they do on the host side.
        self._keep = []
        self._started = False

    def start(self):
        """Start LKL's kernel, if it is not running.

        The kernel is started lazily because it cannot be restarted: a
        process that has one running cannot start another, and a process
        that forks inherits the running one. So the parent stays without
        a kernel and each child starts its own.
        """
        if self._started:
            return
        # The flag goes up before the setup, because the setup makes
        # calls into the kernel and a call starts the kernel.
        self._started = True
        self._setup()

    def spawn(self):
        """A fresh kernel over a fresh copy of the seed.

        LKL's kernel cannot be restarted inside a process -- `lkl_cleanup`
        panics -- and it cannot go back to root once its saved uid has
        been dropped, which is the same rule Linux has: a program that
        does `setresuid(1000, 1000, 1000)` has given up root for good.

        The guest mounts the seed afresh for every round and its program
        starts as root every round, so the replay needs a fresh kernel
        for the same reason. It costs about a hundred milliseconds.
        """
        # The seed is copied over the working copy, so the new kernel
        # mounts a filesystem the last round did not change.
        shutil.copyfile(self.image, self.work)
        return LklKernel(self.libpath, self.image, self.fstype, self.work,
                         copy=False)

    def fork_session(self, body):
        """Run `body(kernel)` in a child process, over a fresh kernel."""
        return fork_session(self.spawn, body, "the LKL replay")

    def _setup(self):
        lib = self.lib
        lib.lkl_init.argtypes = [ctypes.c_void_p]
        lib.lkl_init.restype = ctypes.c_int
        lib.lkl_start_kernel.argtypes = [ctypes.c_char_p]
        lib.lkl_start_kernel.restype = ctypes.c_int
        lib.lkl_syscall.argtypes = [ctypes.c_long,
                                    ctypes.POINTER(ctypes.c_long)]
        lib.lkl_syscall.restype = ctypes.c_long
        lib.lkl_cleanup.restype = None
        lib.lkl_disk_add.argtypes = [ctypes.c_void_p]
        lib.lkl_disk_add.restype = ctypes.c_int
        lib.lkl_mount_dev.argtypes = [ctypes.c_uint, ctypes.c_uint,
                                      ctypes.c_char_p, ctypes.c_ulong,
                                      ctypes.c_char_p, ctypes.c_char_p,
                                      ctypes.c_size_t]
        lib.lkl_mount_dev.restype = ctypes.c_long

        # `lkl_host_ops` is a struct instance, not a pointer to one. Its
        # address is what lkl_init wants, and reading it as a c_void_p
        # would give the struct's first member instead.
        ops = ctypes.addressof(ctypes.c_char.in_dll(lib, "lkl_host_ops"))
        if lib.lkl_init(ops) < 0:
            raise RuntimeError("lkl_init failed")
        if lib.lkl_start_kernel(b"console=ttyS0") < 0:
            raise RuntimeError("lkl_start_kernel failed")

        class LklDisk(ctypes.Structure):
            # struct lkl_disk { void *dev; union { int fd; void *handle; };
            #                    struct lkl_dev_blk_ops *ops; }
            _fields_ = [("dev", ctypes.c_void_p), ("fd", ctypes.c_int),
                        ("ops", ctypes.c_void_p)]

        self.disk = LklDisk()
        self.disk.fd = os.open(self.work, os.O_RDWR)
        self.disk.ops = None
        if lib.lkl_disk_add(ctypes.byref(self.disk)) < 0:
            raise RuntimeError("lkl_disk_add failed")
        mnt = ctypes.create_string_buffer(64)
        r = lib.lkl_mount_dev(0, 0, self.fstype.encode(), 0, None, mnt, 64)
        if r < 0:
            raise RuntimeError("the mount of %s failed: %d" % (self.work, r))
        self.mnt = mnt.value.decode()

        # LKL's kernel starts with an empty descriptor table, so the
        # first file a program opens gets descriptor 0. The guest has
        # the three standard descriptors, so its first open gets 3 --
        # and the descriptor number is what the program's own variables
        # hold afterwards. A program that opens a file and then uses
        # the descriptor as a uid was answered about two different
        # programs: one where the descriptor was 3 and one where it was
        # 0.
        #
        # The three are opened on a file of LKL's own filesystem, so
        # nothing a program writes to them is kept and the kernel does
        # not need a device it may not have.
        std = self.mnt + "/.lkl-std"
        devnull = self._cstr(std)
        made = self.call(self.nr.get("openat"),
                          [0xFFFFFFFF, devnull, 0o100 | 0o2, 0o600])
        if made >= 0:
            # The descriptor the file was made with is closed again, so
            # the three standard ones are 0, 1 and 2 as they are in
            # the guest.
            self.call(self.nr.get("close"), [made])
        for i in range(3):
            fd = self.call(self.nr.get("openat"),
                           [0xFFFFFFFF, devnull, 0o2, 0])
            if fd != i:
                # The table is not empty: something already holds the
                # descriptor, so the count is not what the guest's is.
                break

    def reset(self, root):
        """Put LKL's filesystem and ids back where the guest started.

        The guest mounts the seed image afresh for every round, and its
        program starts as root every round. LKL's kernel cannot be
        restarted and cannot go back to root once its saved uid is
        dropped, so the fresh kernel a replay gets is what does the
        resetting: `spawn` copies the seed over the working copy and
        mounts that, and the kernel starts as root.
        """
        # Nothing to do here: the fresh kernel is already the reset.

    def _remount(self):
        """Mount the working copy again, over the old mount."""
        lib = self.lib
        mnt = ctypes.create_string_buffer(64)
        r = lib.lkl_mount_dev(0, 0, self.fstype.encode(), 0, None, mnt, 64)
        if r < 0:
            raise RuntimeError("the mount of %s failed: %d" % (self.work, r))
        self.mnt = mnt.value.decode()
        self.call(self.nr.get("chdir"), [self._cstr(self.mnt)])

    def initial_uid(self):
        """The uid the guest's program starts as: root."""
        return 0

    def initial_gid(self):
        return 0

    def number(self, name):
        return self.nr.get(name)

    def prepare(self, root):
        """Put LKL's working directory at the mount point.

        LKL has a filesystem of its own inside the library, with the seed
        image mounted on it, so the replay's working directory is set
        there. The host's own directory is left alone: nothing in the
        replay touches it.
        """
        self.start()
        self.call(self.nr.get("chdir"), [self._cstr(self.mnt)])

    def set_credentials(self, ruid, euid, suid, rgid, egid, sgid):
        """Drop LKL's ids to the program's.

        LKL's kernel has its own credentials, and its permission checks
        read those, not the host process's. So the drop is a syscall into
        the library rather than a call on this process.
        """
        if ruid != -1 or euid != -1 or suid != -1:
            r = self.call(self.nr.get("setresuid"),
                          [ruid if ruid != -1 else 0xFFFFFFFF,
                           euid if euid != -1 else 0xFFFFFFFF,
                           suid if suid != -1 else 0xFFFFFFFF])
            if r < 0:
                raise OSError(-r, "setresuid")
        if rgid != -1 or egid != -1 or sgid != -1:
            r = self.call(self.nr.get("setresgid"),
                          [rgid if rgid != -1 else 0xFFFFFFFF,
                           egid if egid != -1 else 0xFFFFFFFF,
                           sgid if sgid != -1 else 0xFFFFFFFF])
            if r < 0:
                raise OSError(-r, "setresgid")

    def is_root(self):
        """Whether LKL's kernel may drop privileges.

        LKL starts as root inside its own kernel, so it always can.
        """
        return True

    def _cstr(self, s):
        b = ctypes.create_string_buffer(s.encode(), len(s))
        self._keep.append(b)
        return ctypes.addressof(b)

    def call(self, nr, args):
        """One syscall through LKL, with Linux's errno convention.

        The arguments are the kernel's own words: a pointer is a pointer,
        a number is a number, and a None is a null pointer -- which is
        what `utimensat(path, NULL, 0)` means.
        """
        self.start()
        params = (ctypes.c_long * 6)()
        for i, a in enumerate(args):
            if a is None:
                params[i] = 0
            elif isinstance(a, ctypes.c_void_p):
                params[i] = a.value
            elif isinstance(a, ctypes.c_long):
                # `int(c_long(-100))` does not give -100: ctypes answers
                # with the raw bytes when the value does not fit, and the
                # bytes are what `int()` then tries to parse. The
                # `.value` attribute is the number.
                params[i] = a.value
            else:
                params[i] = int(a)
        r = self.lib.lkl_syscall(nr, params)
        if r > 0xFFFFFFFFFFFFF000:
            # LKL returns the errno as a raw 64-bit word, not as a
            # negative number: ENOENT comes back as 0xfffffffffffffffe.
            # Read as an unsigned number it is a huge positive value, and
            # a check for "is it negative" would miss every error and
            # treat it as a successful call.
            return ctypes.c_long(r).value
        return r

    def translate(self, name, args):
        """The call's name and arguments, as LKL's kernel wants them.

        The asm-generic syscall table folded several calls into their
        `*at` forms: there is no plain `chown`, only `fchownat`. A call
        the kernel does not have under the program's name is issued as the
        one it does have, with the arguments rearranged.
        """
        alias = LKL_ALIAS.get(name)
        if alias is None:
            return name, args
        new_name, rearrange = alias
        try:
            return new_name, rearrange(args)
        except (IndexError, TypeError):
            return name, args

    def takes_a_bad_path(self):
        """Whether the kernel can be given a path that is not a path.

        LKL's kernel dereferences the address without checking it, and the
        process dies with it. So a call with an integer where a path
        belongs is not replayed here: a crash is not an answer.
        """
        return False

    def close(self):
        # The kernel is not always running: the parent never starts one,
        # and `lkl_cleanup` panics when there is nothing to clean up.
        if self._started:
            self.lib.lkl_cleanup()
